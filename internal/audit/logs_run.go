package audit

import (
	"context"
	"fmt"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/collector"
	"github.com/singhsamjot/dropaudit/internal/config"
)

func runLogs(ctx context.Context, opt Options, pipe *config.Pipeline, payloads [][]byte, records []capture.LogRecord) (*Report, error) {
	if len(opt.SpanIDs) > 0 {
		return nil, fmt.Errorf("a log record has no span-id equivalent; --span-id applies to a traces audit")
	}
	full, err := collector.Replay(ctx, opt.Collector, pipe, len(pipe.Processors), payloads)
	if err != nil {
		return nil, err
	}
	fullScan := scanLogs(full.Logs)
	if refusedMemory(full) {
		fullScan.MemoryPressure = true
	}

	prefixExport := make([]map[string]int, len(pipe.Processors)+1)
	prefixExport[len(pipe.Processors)] = countLogs(full.ExportedLogs)
	needIsolate := false
	fullCounts := prefixExport[len(pipe.Processors)]
	for _, record := range records {
		if fullCounts[record.Identity] < countIdentity(records, record.Identity) {
			needIsolate = true
			break
		}
	}
	if needIsolate {
		for n := 0; n < len(pipe.Processors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, pipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay with %d processors: %w", n, err)
			}
			prefixExport[n] = countLogs(run.ExportedLogs)
		}
	}

	report := &Report{Collector: opt.Collector.Version, Logs: []LogResult{}, signal: config.SignalLogs}
	groups := groupLogs(records)
	for _, record := range records {
		report.Logs = append(report.Logs, attributeLog(record, groups[record.Identity], pipe, prefixExport, full, fullScan))
	}
	return report, nil
}

func attributeLog(record capture.LogRecord, group logGroup, pipe *config.Pipeline, prefixExport []map[string]int, full *collector.Result, scan logScan) LogResult {
	out := LogResult{
		Body:              record.Body,
		TimeUnixNano:      record.TimeUnixNano,
		TraceID:           record.TraceID,
		SpanID:            record.SpanID,
		Indistinguishable: group.Count > 1,
	}
	exported := 0
	if prefixExport[len(pipe.Processors)] != nil {
		exported = prefixExport[len(pipe.Processors)][record.Identity]
	}
	if exported >= group.Count {
		out.Result = ResultExported
		if out.Indistinguishable {
			out.Detail = indistinguishableDetail()
		}
		return out
	}
	if exported > 0 && exported < group.Count {
		out.Result = ResultPartial
		out.Detail = indistinguishableDetail()
		return out
	}
	out.Result = ResultDropped
	out.Cause = CauseUnknown
	out.Detail = "unknown"
	if out.Indistinguishable {
		out.Detail = indistinguishableDetail()
	}
	processor := droppingLogProcessor(record.Identity, pipe, prefixExport)
	if processor == "" {
		if scan.MemoryPressure || refusedMemory(full) {
			out.Processor = memoryProcessor(pipe)
			out.Cause = CausePressure
			out.Detail = withIndistinguishable(out.Indistinguishable, "pressure")
			return out
		}
		if scan.QueuePressure || refusedQueue(full) {
			out.Processor = scan.QueueComponent
			out.Cause = CausePressure
			out.Detail = withIndistinguishable(out.Indistinguishable, "pressure")
			return out
		}
		return out
	}
	out.Processor = processor
	switch config.ComponentType(processor) {
	case "filter":
		out.Cause = CauseFilter
		if cond := matchingLogCondition(scan, processor, record.Identity); cond != "" {
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		} else {
			out.Cause = CauseUnknown
			out.Detail = withIndistinguishable(out.Indistinguishable, "unknown")
		}
	case "probabilistic_sampler":
		out.Cause = CauseDecision
		out.Detail = withIndistinguishable(out.Indistinguishable, "probabilistic decision")
	case "memory_limiter":
		out.Cause = CausePressure
		out.Detail = withIndistinguishable(out.Indistinguishable, "pressure")
	default:
		if scan.QueuePressure {
			out.Cause = CausePressure
			out.Detail = withIndistinguishable(out.Indistinguishable, "pressure")
		} else {
			out.Cause = CauseUnknown
			out.Detail = withIndistinguishable(out.Indistinguishable, "unknown")
		}
	}
	return out
}

func droppingLogProcessor(identity string, pipe *config.Pipeline, prefixExport []map[string]int) string {
	if len(prefixExport) == 0 || prefixExport[0] == nil {
		return ""
	}
	if prefixExport[0][identity] == 0 {
		return ""
	}
	for i, id := range pipe.Processors {
		exported := prefixExport[i+1]
		if exported == nil {
			return ""
		}
		if exported[identity] < prefixExport[i][identity] {
			return id
		}
	}
	return ""
}

type logGroup struct {
	Count int
}

func groupLogs(records []capture.LogRecord) map[string]logGroup {
	out := map[string]logGroup{}
	for _, record := range records {
		group := out[record.Identity]
		group.Count++
		out[record.Identity] = group
	}
	return out
}

func countLogs(records []capture.LogRecord) map[string]int {
	out := map[string]int{}
	for _, record := range records {
		out[record.Identity]++
	}
	return out
}

func countIdentity(records []capture.LogRecord, identity string) int {
	n := 0
	for _, record := range records {
		if record.Identity == identity {
			n++
		}
	}
	return n
}

func indistinguishableDetail() string {
	return "these log records cannot be told apart"
}

func withIndistinguishable(flag bool, detail string) string {
	if !flag {
		return detail
	}
	if detail == "" {
		return indistinguishableDetail()
	}
	return detail + "; " + indistinguishableDetail()
}
