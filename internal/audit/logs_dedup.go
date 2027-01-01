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
func followDedupedLogs(fates *[]logFate, next []capture.LogRecord, processor string) {
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || !fate.Deduped || fate.DropProcessor != "" || fate.Ambiguous {
			continue
		}
		if survivor, ok := logDedupSurvivor(next, fate.Current); ok {
			fate.Current = survivor
			continue
		}
		if survivor, ok := logDedupSurvivor(next, fate.Capture); ok {
			fate.Current = survivor
			continue
		}
		fate.DropProcessor = processor
	}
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

func omittedLogDetail() string {
	return "this Collector omitted the original log record"
}
