package audit

import (
	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/config"
)

func isLogDedupProcessor(id string) bool {
	switch config.ComponentType(id) {
	case "log_dedup", "logdedup":
		return true
	default:
		return false
	}
}

func processorsRanLogDedup(ids []string) bool {
	for _, id := range ids {
		if isLogDedupProcessor(id) {
			return true
		}
	}
	return false
}

// followDedupedDestLogFates follows an input-pipeline log_dedup survivor onto
// a destination. Each replay remints the aggregated timestamp, so the dest
// prefixes are followed by the fields that survivor kept. A destination
// rewrite of those fields is paired to the leftover this dest prefix
// exported. The command does not invent a log identity.
func followDedupedDestLogFates(records []capture.LogRecord, prefixes [][]capture.LogRecord, processors []string) []logFate {
	if len(prefixes) == 0 {
		return followLogFates(records, prefixes, processors)
	}
	fates := followLogFates(records, prefixes[:1], nil)
	for i := range fates {
		if fates[i].Seen {
			fates[i].Deduped = true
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

// applyLogDedupPrefix records what this Collector did in the log_dedup prefix
// export. log_dedup remints the timestamp on each replay, so survivors are
// paired by body, resource, scope, severity, kept attributes, and a span or
// trace id when both records carry one. A record whose distinguishable span
// id is not on the survivor was omitted. The command does not invent a log
// identity and does not reimplement the processor.
func applyLogDedupPrefix(fates *[]logFate, next []capture.LogRecord, processor string) {
	remain := countLogs(next)
	var goneIdx []int
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous {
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
	for _, idx := range goneIdx {
		fate := &(*fates)[idx]
		if survivor, ok := logDedupSurvivor(born, fate.Current); ok {
			fate.Current = survivor
			fate.Deduped = true
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		if survivor, ok := logDedupSurvivor(born, fate.Capture); ok {
			fate.Current = survivor
			fate.Deduped = true
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		fate.DropProcessor = processor
	}
}

// followDedupedLogs keeps a log_dedup survivor on later prefixes. Each replay
// remints the aggregated timestamp, so later prefixes are followed by the
// fields that survivor kept, not by a timestamp from an earlier prefix.
// A later rewrite of those fields is paired to the leftover this prefix
// exported. The command does not invent a log identity.
func followDedupedLogs(fates *[]logFate, next []capture.LogRecord, processor string) {
	matched := make([]bool, len(next))
	var goneIdx []int
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || !fate.Deduped || fate.DropProcessor != "" || fate.Ambiguous {
			continue
		}
		if idx, survivor, ok := findLogDedupSurvivor(next, matched, fate.Current, true); ok {
			fate.Current = survivor
			matched[idx] = true
			continue
		}
		if idx, survivor, ok := findLogDedupSurvivor(next, matched, fate.Capture, true); ok {
			fate.Current = survivor
			matched[idx] = true
			continue
		}
		if _, survivor, ok := findLogDedupSurvivor(next, matched, fate.Current, false); ok {
			fate.Current = survivor
			continue
		}
		if _, survivor, ok := findLogDedupSurvivor(next, matched, fate.Capture, false); ok {
			fate.Current = survivor
			continue
		}
		goneIdx = append(goneIdx, i)
	}
	if len(goneIdx) == 0 {
		return
	}
	var born []capture.LogRecord
	for i, record := range next {
		if !matched[i] {
			born = append(born, record)
		}
	}
	groups := groupDedupedGone(*fates, goneIdx)
	gone := make([]capture.LogRecord, len(groups))
	for i, group := range groups {
		gone[i] = group.record
	}
	pairs, ambiguous := pairRewritten(gone, born)
	usedBorn := map[int]bool{}
	for _, bi := range pairs {
		usedBorn[bi] = true
	}
	leftoverBorn := len(born) - len(usedBorn)
	for gi, group := range groups {
		for _, idx := range group.idxs {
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
}

func findLogDedupSurvivor(candidates []capture.LogRecord, matched []bool, record capture.LogRecord, unusedOnly bool) (int, capture.LogRecord, bool) {
	for i, candidate := range candidates {
		if unusedOnly && i < len(matched) && matched[i] {
			continue
		}
		if logDedupSurvivorMatch(record, candidate) {
			return i, candidate, true
		}
	}
	return 0, capture.LogRecord{}, false
}

type dedupedGoneGroup struct {
	idxs   []int
	record capture.LogRecord
}

func groupDedupedGone(fates []logFate, goneIdx []int) []dedupedGoneGroup {
	var groups []dedupedGoneGroup
	index := map[string]int{}
	for _, idx := range goneIdx {
		key := dedupedGoneKey(fates[idx])
		if i, ok := index[key]; ok {
			groups[i].idxs = append(groups[i].idxs, idx)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, dedupedGoneGroup{idxs: []int{idx}, record: fates[idx].Current})
	}
	return groups
}

func dedupedGoneKey(fate logFate) string {
	if fate.Current.Identity != "" {
		return "id:" + fate.Current.Identity
	}
	return "body:" + fate.Current.Body + "\x00" + fate.Current.SpanID + "\x00" + fate.Current.TraceID + "\x00" + canonicalAttrs(fate.Current.Attributes)
}

func logDedupSurvivor(candidates []capture.LogRecord, record capture.LogRecord) (capture.LogRecord, bool) {
	for _, candidate := range candidates {
		if logDedupSurvivorMatch(record, candidate) {
			return candidate, true
		}
	}
	return capture.LogRecord{}, false
}

func logDedupSurvivorMatch(original, candidate capture.LogRecord) bool {
	if original.Body == "" || original.Body != candidate.Body {
		return false
	}
	if original.ScopeName != candidate.ScopeName || original.ScopeVersion != candidate.ScopeVersion {
		return false
	}
	if original.SeverityNumber != candidate.SeverityNumber || original.SeverityText != candidate.SeverityText {
		return false
	}
	if original.EventName != candidate.EventName {
		return false
	}
	if canonicalAttrs(original.ResourceAttributes) != canonicalAttrs(candidate.ResourceAttributes) {
		return false
	}
	if !logAttributesKept(original.Attributes, candidate.Attributes) {
		return false
	}
	if original.SpanID != "" && candidate.SpanID != "" && original.SpanID != candidate.SpanID {
		return false
	}
	if original.TraceID != "" && candidate.TraceID != "" && original.TraceID != candidate.TraceID {
		return false
	}
	return true
}

func logDedupSurvivorExported(exported []capture.LogRecord, fate logFate, record capture.LogRecord) bool {
	if _, ok := logDedupSurvivor(exported, fate.Current); ok && fate.Current.Body != "" {
		if record.SpanID == "" || fate.Current.SpanID == "" || record.SpanID == fate.Current.SpanID {
			return true
		}
	}
	_, ok := logDedupSurvivor(exported, record)
	return ok
}

func logDedupAddedAttribute(key string) bool {
	switch key {
	case "log_count", "first_observed_timestamp", "last_observed_timestamp", "first_event_timestamp", "last_event_timestamp":
		return true
	default:
		return false
	}
}

func consumeDedupedSurvivors(fates []logFate, remain map[string]int) {
	seen := map[string]int{}
	for _, fate := range fates {
		if !fate.Seen || !fate.Deduped || fate.DropProcessor != "" || fate.Current.Identity == "" {
			continue
		}
		if seen[fate.Current.Identity] > 0 {
			continue
		}
		if remain[fate.Current.Identity] > 0 {
			remain[fate.Current.Identity]--
			seen[fate.Current.Identity]++
		}
	}
}

func logRecordInExport(exported []capture.LogRecord, record capture.LogRecord) bool {
	if record.Identity != "" && countLogs(exported)[record.Identity] > 0 {
		return true
	}
	_, ok := logDedupSurvivor(exported, record)
	return ok
}

// rewrittenLogStillExported reports whether this export still carried a
// rewritten form of the record. Pairing prefers a span id when both records
// carry one, then the body, then fields the capture still carries. The
// command does not invent a log identity.
func rewrittenLogStillExported(exported []capture.LogRecord, fate logFate, record capture.LogRecord) bool {
	if logRecordInExport(exported, fate.Current) || logRecordInExport(exported, record) {
		return true
	}
	for _, candidate := range exported {
		if rewrittenLogExportMatch(record, candidate) || rewrittenLogExportMatch(fate.Current, candidate) {
			return true
		}
	}
	return false
}

func rewrittenLogExportMatch(original, candidate capture.LogRecord) bool {
	if original.SpanID != "" && candidate.SpanID != "" {
		return original.SpanID == candidate.SpanID
	}
	if original.Body != "" && original.Body == candidate.Body {
		return true
	}
	if original.TimeUnixNano != "" && original.TimeUnixNano == candidate.TimeUnixNano {
		return true
	}
	if key := logKeptPairKey(original); key != "" && key == logKeptPairKey(candidate) {
		return true
	}
	if key := logCoarseKeptPairKey(original); key != "" && key == logCoarseKeptPairKey(candidate) {
		return true
	}
	if key := logCoarserKeptPairKey(original); key != "" && key == logCoarserKeptPairKey(candidate) {
		return true
	}
	return false
}

func omittedLogDetail() string {
	return "this Collector omitted the original log record"
}
