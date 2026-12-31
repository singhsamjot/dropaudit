package audit

import (
	"context"
	"fmt"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/collector"
	"github.com/singhsamjot/dropaudit/internal/config"
)

const (
	ResultExported     = "exported"
	ResultDropped      = "dropped"
	ResultNotInCapture = "not_in_capture"
	CauseFilter        = "filter"
	CauseTailSampling  = "tail_sampling"
	CauseDecision      = "decision"
	CausePressure      = "pressure"
	CauseUnknown       = "unknown"
)

// SpanResult is the audit answer for one span id.
type SpanResult struct {
	TraceID   string `json:"traceId,omitempty"`
	SpanID    string `json:"spanId"`
	Name      string `json:"name,omitempty"`
	Result    string `json:"result"`
	Processor string `json:"processor,omitempty"`
	Cause     string `json:"cause,omitempty"`
	Condition string `json:"condition,omitempty"`
	Policy    string `json:"policy,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Report is the full command output.
type Report struct {
	Collector string       `json:"collector"`
	Spans     []SpanResult `json:"spans"`
}

// Options selects the config, capture, and optional span ids to explain.
type Options struct {
	ConfigPath  string
	CapturePath string
	SpanIDs     []string
	Collector   *collector.Binary
}

// Run replays the capture through the pinned Collector and attributes each span.
func Run(ctx context.Context, opt Options) (*Report, error) {
	pipe, err := config.Load(opt.ConfigPath)
	if err != nil {
		return nil, err
	}
	docs, spans, err := capture.Load(opt.CapturePath)
	if err != nil {
		return nil, err
	}
	byID := map[string]capture.Span{}
	for _, span := range spans {
		byID[span.SpanID] = span
	}

	payloads := make([][]byte, len(docs))
	for i, doc := range docs {
		payloads[i] = doc
	}
	full, err := collector.Replay(ctx, opt.Collector, pipe, len(pipe.Processors), payloads)
	if err != nil {
		return nil, err
	}
	fullScan := scanLogs(full.Logs)
	if refusedMemory(full) {
		fullScan.MemoryPressure = true
	}

	prefixExport := make([]map[string]capture.Span, len(pipe.Processors)+1)
	prefixExport[len(pipe.Processors)] = full.Exported
	needIsolate := false
	for _, span := range spans {
		if _, ok := full.Exported[key(span)]; !ok {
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
			prefixExport[n] = run.Exported
		}
	}

	report := &Report{Collector: opt.Collector.Version}
	wanted := spans
	if len(opt.SpanIDs) > 0 {
		wanted = nil
		for _, raw := range opt.SpanIDs {
			id, err := capture.NormalizeID(raw)
			if err != nil {
				return nil, err
			}
			if span, ok := byID[id]; ok {
				wanted = append(wanted, span)
				continue
			}
			report.Spans = append(report.Spans, SpanResult{
				SpanID: id,
				Result: ResultNotInCapture,
				Detail: "this span id is not in the capture; the Collector is not blamed",
			})
		}
	}

	for _, span := range wanted {
		if _, ok := full.Exported[key(span)]; ok {
			report.Spans = append(report.Spans, SpanResult{
				TraceID: span.TraceID,
				SpanID:  span.SpanID,
				Name:    span.Name,
				Result:  ResultExported,
			})
			continue
		}
		report.Spans = append(report.Spans, attribute(span, pipe, prefixExport, full, fullScan))
	}
	return report, nil
}

func attribute(span capture.Span, pipe *config.Pipeline, prefixExport []map[string]capture.Span, full *collector.Result, scan logScan) SpanResult {
	out := SpanResult{
		TraceID: span.TraceID,
		SpanID:  span.SpanID,
		Name:    span.Name,
		Result:  ResultDropped,
		Cause:   CauseUnknown,
		Detail:  "unknown",
	}
	processor := droppingProcessor(span, pipe, prefixExport)
	if processor == "" {
		if scan.MemoryPressure || refusedMemory(full) {
			out.Processor = memoryProcessor(pipe)
			out.Cause = CausePressure
			out.Detail = "pressure"
			return out
		}
		if scan.QueuePressure || refusedQueue(full) {
			out.Processor = scan.QueueComponent
			out.Cause = CausePressure
			out.Detail = "pressure"
			return out
		}
		return out
	}
	out.Processor = processor
	switch config.ComponentType(processor) {
	case "filter":
		out.Cause = CauseFilter
		if cond := matchingCondition(scan, processor, span.TraceID, span.SpanID); cond != "" {
			out.Condition = cond
			out.Detail = cond
		} else {
			out.Cause = CauseUnknown
			out.Detail = "unknown"
		}
	case "tail_sampling":
		out.Cause = CauseTailSampling
		if policy := scan.PolicyByTrace[span.TraceID]; policy != "" {
			out.Policy = policy
			out.Detail = policy
		} else {
			out.Detail = "tail-sampling decision"
		}
	case "probabilistic_sampler":
		out.Cause = CauseDecision
		out.Detail = "probabilistic decision"
	case "memory_limiter":
		out.Cause = CausePressure
		out.Detail = "pressure"
	default:
		if scan.QueuePressure {
			out.Cause = CausePressure
			out.Detail = "pressure"
		} else {
			out.Cause = CauseUnknown
			out.Detail = "unknown"
		}
	}
	return out
}

func droppingProcessor(span capture.Span, pipe *config.Pipeline, prefixExport []map[string]capture.Span) string {
	k := key(span)
	if len(prefixExport) == 0 || prefixExport[0] == nil {
		return ""
	}
	if _, ok := prefixExport[0][k]; !ok {
		return ""
	}
	for i, id := range pipe.Processors {
		exported := prefixExport[i+1]
		if exported == nil {
			return ""
		}
		if _, ok := exported[k]; !ok {
			return id
		}
	}
	return ""
}

func refusedMemory(run *collector.Result) bool {
	for _, body := range run.HTTPBody {
		if strings.Contains(strings.ToLower(body), "high memory usage") || strings.Contains(strings.ToLower(body), "memory usage") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(run.Logs), "refusing data")
}

func refusedQueue(run *collector.Result) bool {
	for i, status := range run.HTTPStatus {
		if status == 429 || status == 503 {
			body := ""
			if i < len(run.HTTPBody) {
				body = strings.ToLower(run.HTTPBody[i])
			}
			if strings.Contains(body, "queue") {
				return true
			}
		}
	}
	return false
}

func memoryProcessor(pipe *config.Pipeline) string {
	for _, id := range pipe.Processors {
		if config.ComponentType(id) == "memory_limiter" {
			return id
		}
	}
	return "memory_limiter"
}

func key(span capture.Span) string {
	return span.TraceID + "/" + span.SpanID
}
