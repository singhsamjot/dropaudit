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
	for gi, idx := range goneIdx {
		fate := &(*fates)[idx]
		if bi, ok := pairs[gi]; ok {
			fate.Current = born[bi]
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		if ambiguous && len(born) > 0 {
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

func pairRewritten(gone, born []capture.LogRecord) (map[int]int, bool) {
	pairs := map[int]int{}
	if len(gone) == 0 || len(born) == 0 {
		return pairs, false
	}
	if pairByUniqueKey(gone, born, pairs, func(r capture.LogRecord) string { return r.SpanID }) {
		return pairs, false
	}
	if pairByUniqueKey(gone, born, pairs, func(r capture.LogRecord) string { return r.TimeUnixNano }) {
		return pairs, false
	}
	if pairByUniqueKey(gone, born, pairs, func(r capture.LogRecord) string { return r.Body }) {
		return pairs, false
	}
	if len(gone) == len(born) && sameLogIdentity(gone) && sameLogIdentity(born) {
		for i := range gone {
			pairs[i] = i
		}
		return pairs, false
	}
	if len(gone) == 1 && len(born) == 1 {
		pairs[0] = 0
		return pairs, false
	}
	return pairs, true
}

func pairByUniqueKey(gone, born []capture.LogRecord, pairs map[int]int, key func(capture.LogRecord) string) bool {
	goneKeys := map[string]int{}
	bornKeys := map[string][]int{}
	for _, record := range gone {
		k := key(record)
		if k == "" {
			return false
		}
		goneKeys[k]++
	}
	for i, record := range born {
		k := key(record)
		if k == "" {
			return false
		}
		bornKeys[k] = append(bornKeys[k], i)
	}
	for k, n := range goneKeys {
		if n != 1 || len(bornKeys[k]) != 1 {
			return false
		}
	}
	if len(goneKeys) != len(gone) {
		return false
	}
	for i, record := range gone {
		pairs[i] = bornKeys[key(record)][0]
	}
	return len(pairs) == len(gone)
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
