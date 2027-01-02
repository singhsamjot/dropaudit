package audit

import (
	"fmt"
	"sort"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

// logFate is what prefix replay found for one capture record.
type logFate struct {
	Capture       capture.LogRecord
	Current       capture.LogRecord
	Rewriters     []string
	DropProcessor string
	Ambiguous     bool
	Deduped       bool
	Seen          bool
}

func followLogFates(records []capture.LogRecord, prefixes [][]capture.LogRecord, processors []string) []logFate {
	fates := make([]logFate, len(records))
	for i, record := range records {
		fates[i] = logFate{Capture: record, Current: record}
	}
	if len(prefixes) == 0 {
		return fates
	}
	used := map[string]int{}
	start := countLogs(prefixes[0])
	for i := range fates {
		id := fates[i].Capture.Identity
		if used[id] < start[id] {
			fates[i].Seen = true
			fates[i].Current = recordWithIdentity(prefixes[0], id, used[id])
			used[id]++
		}
	}
	for p, proc := range processors {
		if p+1 >= len(prefixes) {
			break
		}
		applyLogPrefix(&fates, prefixes[p+1], proc)
	}
	return fates
}

func applyLogPrefix(fates *[]logFate, next []capture.LogRecord, processor string) {
	if isLogDedupProcessor(processor) {
		applyLogDedupPrefix(fates, next, processor)
		return
	}
	followDedupedLogs(fates, next, processor)
	remain := countLogs(next)
	consumeDedupedSurvivors(*fates, remain)
	var goneIdx []int
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous || fate.Deduped {
			continue
		}
		id := fate.Current.Identity
		if remain[id] > 0 {
			remain[id]--
			continue
		}
		goneIdx = append(goneIdx, i)
	}
	born := leftoverRecords(next, remain)
	gone := make([]capture.LogRecord, len(goneIdx))
	for i, idx := range goneIdx {
		gone[i] = (*fates)[idx].Current
	}
	pairs, ambiguous := pairRewritten(gone, born)
	usedBorn := map[int]bool{}
	for _, bi := range pairs {
		usedBorn[bi] = true
	}
	leftoverBorn := len(born) - len(usedBorn)
	for gi, idx := range goneIdx {
		fate := &(*fates)[idx]
		if bi, ok := pairs[gi]; ok {
			fate.Current = born[bi]
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		if ambiguous && leftoverBorn > 0 {
			fate.Ambiguous = true
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		fate.DropProcessor = processor
	}
}

func leftoverRecords(records []capture.LogRecord, remain map[string]int) []capture.LogRecord {
	total := countLogs(records)
	skip := map[string]int{}
	for id, n := range total {
		skip[id] = n - remain[id]
	}
	seen := map[string]int{}
	var out []capture.LogRecord
	for _, record := range records {
		seen[record.Identity]++
		if seen[record.Identity] > skip[record.Identity] {
			out = append(out, record)
		}
	}
	return out
}

func recordWithIdentity(records []capture.LogRecord, identity string, n int) capture.LogRecord {
	seen := 0
	for _, record := range records {
		if record.Identity != identity {
			continue
		}
		if seen == n {
			return record
		}
		seen++
	}
	if len(records) == 0 {
		return capture.LogRecord{}
	}
	return records[0]
}

// pairRewritten pairs capture records whose identity left a prefix export
// with leftover records that prefix wrote. Pairing prefers a span id when
// both records carry one, then body and time when those can be told apart.
// When a processor rewrites body and time, pairing uses fields the capture
// still carries when those can be told apart. When a processor rewrites a
// span id, pairing uses fields the capture still carries when those can be
// told apart. When a processor rewrites body, time, and attributes, pairing
// uses remaining fields those records still carry when those can be told
// apart. When a processor rewrites body, time, attributes, and resource,
// or those fields and observed time, pairing uses remaining fields those
// records still carry when those can be told apart. Identical leftovers
// can stay a group. The command does not invent a log identity.
func pairRewritten(gone, born []capture.LogRecord) (map[int]int, bool) {
	pairs := map[int]int{}
	if len(gone) == 0 || len(born) == 0 {
		return pairs, false
	}
	usedGone := make([]bool, len(gone))
	usedBorn := make([]bool, len(born))
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logSpanPairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logBodyTimePairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logTimePairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logBodyPairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logKeptPairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logRemainingPairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logAttributesPairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logResourcePairKey)
	pairUniquePartial(gone, born, usedGone, usedBorn, pairs, logCoarserKeptPairKey)
	pairRemainingLogGroups(gone, born, usedGone, usedBorn, pairs)
	pairRemainingKeptGroups(gone, born, usedGone, usedBorn, pairs)
	pairRemainingRemainingGroups(gone, born, usedGone, usedBorn, pairs)
	pairRemainingCoarseGroups(gone, born, usedGone, usedBorn, pairs)
	pairRemainingCoarserGroups(gone, born, usedGone, usedBorn, pairs)

	remainGone := unusedLogIndexes(usedGone)
	remainBorn := unusedLogIndexes(usedBorn)
	if len(remainGone) == 0 {
		return pairs, false
	}
	if len(remainGone) == 1 && len(remainBorn) == 1 {
		pairs[remainGone[0]] = remainBorn[0]
		return pairs, false
	}
	if len(remainGone) == len(remainBorn) && sameLogIdentity(recordsAt(gone, remainGone)) && sameLogIdentity(recordsAt(born, remainBorn)) {
		for i, gi := range remainGone {
			pairs[gi] = remainBorn[i]
		}
		return pairs, false
	}
	if len(remainGone) == len(remainBorn) && len(remainBorn) > 0 && sameLogIdentity(recordsAt(born, remainBorn)) {
		for i, gi := range remainGone {
			pairs[gi] = remainBorn[i]
		}
		return pairs, false
	}
	if len(remainBorn) == 0 {
		return pairs, false
	}
	return pairs, true
}

func logSpanPairKey(record capture.LogRecord) string {
	return record.SpanID
}

func logBodyTimePairKey(record capture.LogRecord) string {
	if record.Body == "" || record.TimeUnixNano == "" {
		return ""
	}
	return record.Body + "\x00" + record.TimeUnixNano
}

func logTimePairKey(record capture.LogRecord) string {
	return record.TimeUnixNano
}

func logBodyPairKey(record capture.LogRecord) string {
	return record.Body
}

// logKeptPairKey is the fields a body-and-time rewrite can leave in place.
// Empty kept fields are not a pairing key. The command does not invent a
// log identity.
func logKeptPairKey(record capture.LogRecord) string {
	attrs := canonicalAttrs(record.Attributes)
	resource := canonicalAttrs(record.ResourceAttributes)
	if record.SpanID == "" && record.TraceID == "" && record.ObservedTimeUnixNano == "" && record.SeverityNumber == "" && record.SeverityText == "" && record.Flags == "" && record.EventName == "" && record.ScopeName == "" && record.ScopeVersion == "" && attrs == "" && resource == "" {
		return ""
	}
	return strings.Join([]string{
		record.SpanID,
		record.TraceID,
		record.ObservedTimeUnixNano,
		record.SeverityNumber,
		record.SeverityText,
		record.Flags,
		record.EventName,
		record.ScopeName,
		record.ScopeVersion,
		attrs,
		resource,
	}, "\x00")
}

// logRemainingPairKey is the fields a span-id rewrite can leave in place.
// Empty remaining fields are not a pairing key. The command does not invent
// a log identity.
func logRemainingPairKey(record capture.LogRecord) string {
	attrs := canonicalAttrs(record.Attributes)
	resource := canonicalAttrs(record.ResourceAttributes)
	if record.Body == "" && record.TimeUnixNano == "" && record.TraceID == "" && record.ObservedTimeUnixNano == "" && record.SeverityNumber == "" && record.SeverityText == "" && record.Flags == "" && record.EventName == "" && record.ScopeName == "" && record.ScopeVersion == "" && attrs == "" && resource == "" {
		return ""
	}
	return strings.Join([]string{
		record.Body,
		record.TimeUnixNano,
		record.TraceID,
		record.ObservedTimeUnixNano,
		record.SeverityNumber,
		record.SeverityText,
		record.Flags,
		record.EventName,
		record.ScopeName,
		record.ScopeVersion,
		attrs,
		resource,
	}, "\x00")
}

func logAttributesPairKey(record capture.LogRecord) string {
	return canonicalAttrs(record.Attributes)
}

func logResourcePairKey(record capture.LogRecord) string {
	return canonicalAttrs(record.ResourceAttributes)
}

// logCoarseKeptPairKey is the fields a body, time, and attribute rewrite can
// leave in place. Empty kept fields are not a pairing key. The command does
// not invent a log identity.
func logCoarseKeptPairKey(record capture.LogRecord) string {
	resource := canonicalAttrs(record.ResourceAttributes)
	if record.SpanID == "" && record.TraceID == "" && record.ObservedTimeUnixNano == "" && record.SeverityNumber == "" && record.SeverityText == "" && record.Flags == "" && record.EventName == "" && record.ScopeName == "" && record.ScopeVersion == "" && resource == "" {
		return ""
	}
	return strings.Join([]string{
		record.SpanID,
		record.TraceID,
		record.ObservedTimeUnixNano,
		record.SeverityNumber,
		record.SeverityText,
		record.Flags,
		record.EventName,
		record.ScopeName,
		record.ScopeVersion,
		resource,
	}, "\x00")
}

// logCoarserKeptPairKey is the fields a body, time, attribute, resource,
// and observed-time rewrite can leave in place. Empty kept fields are not
// a pairing key. The command does not invent a log identity.
func logCoarserKeptPairKey(record capture.LogRecord) string {
	if record.SpanID == "" && record.TraceID == "" && record.SeverityNumber == "" && record.SeverityText == "" && record.Flags == "" && record.EventName == "" && record.ScopeName == "" && record.ScopeVersion == "" {
		return ""
	}
	return strings.Join([]string{
		record.SpanID,
		record.TraceID,
		record.SeverityNumber,
		record.SeverityText,
		record.Flags,
		record.EventName,
		record.ScopeName,
		record.ScopeVersion,
	}, "\x00")
}

func logRewriteGroupKey(record capture.LogRecord) string {
	return record.Body + "\x00" + record.TimeUnixNano + "\x00" + record.SpanID + "\x00" + record.TraceID
}

func pairUniquePartial(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int, key func(capture.LogRecord) string) {
	goneKeys := map[string][]int{}
	bornKeys := map[string][]int{}
	for i, record := range gone {
		if usedGone[i] {
			continue
		}
		k := key(record)
		if k == "" {
			continue
		}
		goneKeys[k] = append(goneKeys[k], i)
	}
	for i, record := range born {
		if usedBorn[i] {
			continue
		}
		k := key(record)
		if k == "" {
			continue
		}
		bornKeys[k] = append(bornKeys[k], i)
	}
	for k, gis := range goneKeys {
		bis := bornKeys[k]
		if len(gis) != 1 || len(bis) != 1 {
			continue
		}
		pairs[gis[0]] = bis[0]
		usedGone[gis[0]] = true
		usedBorn[bis[0]] = true
	}
}

func pairRemainingLogGroups(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int) {
	pairRemainingGroupsByKey(gone, born, usedGone, usedBorn, pairs, logRewriteGroupKey)
}

func pairRemainingKeptGroups(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int) {
	pairRemainingGroupsByKey(gone, born, usedGone, usedBorn, pairs, logKeptPairKey)
}

func pairRemainingRemainingGroups(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int) {
	pairRemainingGroupsByKey(gone, born, usedGone, usedBorn, pairs, logRemainingPairKey)
}

func pairRemainingCoarseGroups(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int) {
	pairRemainingGroupsByKey(gone, born, usedGone, usedBorn, pairs, logCoarseKeptPairKey)
}

func pairRemainingCoarserGroups(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int) {
	pairRemainingGroupsByKey(gone, born, usedGone, usedBorn, pairs, logCoarserKeptPairKey)
}

func pairRemainingGroupsByKey(gone, born []capture.LogRecord, usedGone, usedBorn []bool, pairs map[int]int, key func(capture.LogRecord) string) {
	goneGroups := map[string][]int{}
	bornGroups := map[string][]int{}
	for i, record := range gone {
		if usedGone[i] {
			continue
		}
		k := key(record)
		if k == "" {
			continue
		}
		goneGroups[k] = append(goneGroups[k], i)
	}
	for i, record := range born {
		if usedBorn[i] {
			continue
		}
		k := key(record)
		if k == "" {
			continue
		}
		bornGroups[k] = append(bornGroups[k], i)
	}
	for k, gis := range goneGroups {
		bis := bornGroups[k]
		if len(gis) == 0 || len(gis) != len(bis) {
			continue
		}
		for i, gi := range gis {
			pairs[gi] = bis[i]
			usedGone[gi] = true
			usedBorn[bis[i]] = true
		}
	}
}

func unusedLogIndexes(used []bool) []int {
	var out []int
	for i, taken := range used {
		if !taken {
			out = append(out, i)
		}
	}
	return out
}

func recordsAt(records []capture.LogRecord, idxs []int) []capture.LogRecord {
	out := make([]capture.LogRecord, len(idxs))
	for i, idx := range idxs {
		out[i] = records[idx]
	}
	return out
}

func sameLogIdentity(records []capture.LogRecord) bool {
	if len(records) == 0 {
		return true
	}
	id := records[0].Identity
	for _, record := range records[1:] {
		if record.Identity != id {
			return false
		}
	}
	return true
}

func rewrittenDetail(before, after capture.LogRecord) string {
	var parts []string
	if before.Body != after.Body {
		parts = append(parts, "body="+after.Body)
	}
	if before.TimeUnixNano != after.TimeUnixNano {
		parts = append(parts, "time="+after.TimeUnixNano)
	}
	if before.ObservedTimeUnixNano != after.ObservedTimeUnixNano {
		parts = append(parts, "observed="+after.ObservedTimeUnixNano)
	}
	if before.SeverityNumber != after.SeverityNumber || before.SeverityText != after.SeverityText {
		parts = append(parts, "severity="+after.SeverityNumber+"/"+after.SeverityText)
	}
	if before.TraceID != after.TraceID {
		parts = append(parts, "trace="+after.TraceID)
	}
	if before.SpanID != after.SpanID {
		parts = append(parts, "span="+after.SpanID)
	}
	if before.Flags != after.Flags {
		parts = append(parts, "flags="+after.Flags)
	}
	if before.EventName != after.EventName {
		parts = append(parts, "event="+after.EventName)
	}
	if canonicalAttrs(before.Attributes) != canonicalAttrs(after.Attributes) {
		parts = append(parts, "attributes="+canonicalAttrs(after.Attributes))
	}
	if canonicalAttrs(before.ResourceAttributes) != canonicalAttrs(after.ResourceAttributes) {
		parts = append(parts, "resource="+canonicalAttrs(after.ResourceAttributes))
	}
	if before.ScopeName != after.ScopeName || before.ScopeVersion != after.ScopeVersion {
		parts = append(parts, "scope="+after.ScopeName+"/"+after.ScopeVersion)
	}
	return strings.Join(parts, " ")
}

func rewriteProcessors(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return strings.Join(ids, ",")
}

func canonicalAttrs(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", key, m[key]))
	}
	return strings.Join(parts, ",")
}

func fateByIndex(fates []logFate, i int) logFate {
	if i < 0 || i >= len(fates) {
		return logFate{}
	}
	return fates[i]
}

func countFinalIdentity(fates []logFate, identity string) int {
	n := 0
	for _, fate := range fates {
		if fate.Seen && fate.DropProcessor == "" && !fate.Ambiguous && fate.Current.Identity == identity {
			n++
		}
	}
	return n
}
