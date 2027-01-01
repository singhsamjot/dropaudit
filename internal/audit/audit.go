package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/collector"
	"github.com/singhsamjot/dropaudit/internal/config"
)

const (
	ResultExported     = "exported"
	ResultDropped      = "dropped"
	ResultPartial      = "partial"
	ResultNotInCapture = "not_in_capture"
	ResultRewritten    = "rewritten"
	CauseFilter        = "filter"
	CauseTailSampling  = "tail_sampling"
	CauseDecision      = "decision"
	CausePressure      = "pressure"
	CauseRouting       = "routing"
	CauseRewrite       = "rewrite"
	CauseUnknown       = "unknown"
)

// DestResult is the audit answer for one span on one routed pipeline.
type DestResult struct {
	Pipeline  string `json:"pipeline"`
	Result    string `json:"result"`
	Processor string `json:"processor,omitempty"`
	Cause     string `json:"cause,omitempty"`
	Condition string `json:"condition,omitempty"`
	Policy    string `json:"policy,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// SpanResult is the audit answer for one span id.
type SpanResult struct {
	TraceID      string       `json:"traceId,omitempty"`
	SpanID       string       `json:"spanId"`
	Name         string       `json:"name,omitempty"`
	Result       string       `json:"result"`
	Processor    string       `json:"processor,omitempty"`
	Cause        string       `json:"cause,omitempty"`
	Condition    string       `json:"condition,omitempty"`
	Policy       string       `json:"policy,omitempty"`
	Detail       string       `json:"detail,omitempty"`
	Destinations []DestResult `json:"destinations,omitempty"`
}

// LogResult is the audit answer for one log record.
type LogResult struct {
	Body              string       `json:"body,omitempty"`
	TimeUnixNano      string       `json:"timeUnixNano,omitempty"`
	TraceID           string       `json:"traceId,omitempty"`
	SpanID            string       `json:"spanId,omitempty"`
	Result            string       `json:"result"`
	Processor         string       `json:"processor,omitempty"`
	Cause             string       `json:"cause,omitempty"`
	Condition         string       `json:"condition,omitempty"`
	Policy            string       `json:"policy,omitempty"`
	Detail            string       `json:"detail,omitempty"`
	Indistinguishable bool         `json:"indistinguishable,omitempty"`
	Destinations      []DestResult `json:"destinations,omitempty"`
}

// Report is the full command output.
type Report struct {
	Collector string       `json:"collector"`
	Spans     []SpanResult `json:"spans"`
	Logs      []LogResult  `json:"logs,omitempty"`
	signal    string
}

// MarshalJSON writes a traces report with spans, or a logs report with logs.
func (r Report) MarshalJSON() ([]byte, error) {
	if r.signal == config.SignalLogs {
		return json.Marshal(struct {
			Collector string      `json:"collector"`
			Logs      []LogResult `json:"logs"`
		}{Collector: r.Collector, Logs: r.Logs})
	}
	return json.Marshal(struct {
		Collector string       `json:"collector"`
		Spans     []SpanResult `json:"spans"`
	}{Collector: r.Collector, Spans: r.Spans})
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
	got, err := capture.LoadCapture(opt.CapturePath)
	if err != nil {
		return nil, err
	}
	if err := refuseSignalMismatch(pipe, got); err != nil {
		return nil, err
	}
	docs, spans := got.Docs, got.Spans
	byID := map[string]capture.Span{}
	for _, span := range spans {
		byID[span.SpanID] = span
	}

	payloads := make([][]byte, len(docs))
	for i, doc := range docs {
		payloads[i] = doc
	}
	if pipe.IsLogs() {
		if pipe.Routing != nil {
			return runLogsRouting(ctx, opt, pipe, payloads, got.Logs)
		}
		return runLogs(ctx, opt, pipe, payloads, got.Logs)
	}
	if pipe.Routing != nil {
		return runRouting(ctx, opt, pipe, payloads, spans, byID)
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
	for _, id := range pipe.AllProcessors() {
		if config.ComponentType(id) == "memory_limiter" {
			return id
		}
	}
	return "memory_limiter"
}

func key(span capture.Span) string {
	return span.TraceID + "/" + span.SpanID
}

func refuseSignalMismatch(pipe *config.Pipeline, got *capture.Capture) error {
	if got.HasMetrics && !got.HasTraces && !got.HasLogs {
		return fmt.Errorf("a capture whose signal does not match the pipeline is refused")
	}
	if pipe.IsLogs() {
		if got.HasLogs && !got.HasTraces && !got.HasMetrics {
			return nil
		}
		return fmt.Errorf("a capture whose signal does not match the pipeline is refused")
	}
	if got.HasLogs || got.HasMetrics {
		return fmt.Errorf("a capture whose signal does not match the pipeline is refused")
	}
	return nil
}

func runRouting(ctx context.Context, opt Options, pipe *config.Pipeline, payloads [][]byte, spans []capture.Span, byID map[string]capture.Span) (*Report, error) {
	fullPlan := collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.FullDestCounts(),
	}
	full, err := collector.ReplayRouting(ctx, opt.Collector, pipe, fullPlan, payloads)
	if err != nil {
		return nil, err
	}
	fullScan := scanLogs(full.Logs)
	if refusedMemory(full) {
		fullScan.MemoryPressure = true
	}

	inputPipe := &config.Pipeline{Name: pipe.Routing.Input, Processors: pipe.Routing.InputProcessors, Raw: pipe.Raw}
	inputPrefix := make([]map[string]capture.Span, len(pipe.Routing.InputProcessors)+1)
	routed, err := collector.ReplayRouting(ctx, opt.Collector, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.ZeroDestCounts(),
	}, payloads)
	if err != nil {
		return nil, fmt.Errorf("replay routing without destination processors: %w", err)
	}

	needInput := false
	for _, span := range spans {
		if _, ok := full.Exported[key(span)]; !ok {
			needInput = true
			break
		}
	}
	if needInput {
		for n := 0; n <= len(pipe.Routing.InputProcessors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, inputPipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay input with %d processors: %w", n, err)
			}
			inputPrefix[n] = run.Exported
		}
	}

	destPrefix := map[string][]map[string]capture.Span{}
	for _, dest := range pipe.Routing.Destinations {
		if !destDroppedReceived(spans, dest.Name, routed, full) {
			continue
		}
		prefix := make([]map[string]capture.Span, len(dest.Processors)+1)
		prefix[0] = pipelineExport(routed, dest.Name)
		prefix[len(dest.Processors)] = pipelineExport(full, dest.Name)
		for n := 1; n < len(dest.Processors); n++ {
			counts := pipe.Routing.FullDestCounts()
			counts[dest.Name] = n
			run, err := collector.ReplayRouting(ctx, opt.Collector, pipe, collector.RoutingPlan{
				InputCount: len(pipe.Routing.InputProcessors),
				DestCount:  counts,
			}, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay %s with %d processors: %w", dest.Name, n, err)
			}
			prefix[n] = pipelineExport(run, dest.Name)
		}
		destPrefix[dest.Name] = prefix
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
		report.Spans = append(report.Spans, attributeRouting(span, pipe, inputPipe, inputPrefix, routed, destPrefix, full, fullScan))
	}
	return report, nil
}

func destDroppedReceived(spans []capture.Span, destName string, routed, full *collector.Result) bool {
	received := pipelineExport(routed, destName)
	exported := pipelineExport(full, destName)
	for _, span := range spans {
		k := key(span)
		if _, ok := received[k]; !ok {
			continue
		}
		if _, ok := exported[k]; !ok {
			return true
		}
	}
	return false
}

func attributeRouting(span capture.Span, pipe, inputPipe *config.Pipeline, inputPrefix []map[string]capture.Span, routed *collector.Result, destPrefix map[string][]map[string]capture.Span, full *collector.Result, scan logScan) SpanResult {
	if processor := droppingProcessor(span, inputPipe, inputPrefix); processor != "" {
		return attribute(span, inputPipe, inputPrefix, full, scan)
	}
	destNames := receivingPipelines(span, pipe.Routing, routed)
	if len(destNames) == 0 {
		if _, ok := full.Exported[key(span)]; ok {
			return SpanResult{
				TraceID: span.TraceID,
				SpanID:  span.SpanID,
				Name:    span.Name,
				Result:  ResultExported,
			}
		}
		out := SpanResult{
			TraceID:   span.TraceID,
			SpanID:    span.SpanID,
			Name:      span.Name,
			Result:    ResultDropped,
			Processor: pipe.Routing.Connector,
			Cause:     CauseUnknown,
			Detail:    "unknown",
		}
		if cond := matchingRouteCondition(scan, pipe.Routing.Connector, span.TraceID, span.SpanID); cond != "" {
			out.Cause = CauseRouting
			out.Condition = cond
			out.Detail = cond
		}
		if scan.MemoryPressure || refusedMemory(full) {
			out.Processor = memoryProcessor(pipe)
			out.Cause = CausePressure
			out.Detail = "pressure"
			out.Condition = ""
		}
		return out
	}

	out := SpanResult{
		TraceID: span.TraceID,
		SpanID:  span.SpanID,
		Name:    span.Name,
	}
	exported := 0
	dropped := 0
	var lastDrop DestResult
	for _, destName := range destNames {
		destResult := DestResult{Pipeline: destName, Result: ResultExported}
		if _, ok := pipelineExport(full, destName)[key(span)]; ok {
			exported++
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		dropped++
		dest, _ := pipe.Routing.DestByName(destName)
		destPipe := &config.Pipeline{Name: dest.Name, Processors: dest.Processors, Raw: pipe.Raw}
		attr := attribute(span, destPipe, destPrefix[dest.Name], full, scan)
		destResult = DestResult{
			Pipeline:  destName,
			Result:    ResultDropped,
			Processor: attr.Processor,
			Cause:     attr.Cause,
			Condition: attr.Condition,
			Policy:    attr.Policy,
			Detail:    attr.Detail,
		}
		lastDrop = destResult
		out.Destinations = append(out.Destinations, destResult)
	}
	switch {
	case exported > 0 && dropped == 0:
		out.Result = ResultExported
	case exported == 0 && dropped > 0:
		out.Result = ResultDropped
		out.Processor = lastDrop.Processor
		out.Cause = lastDrop.Cause
		out.Condition = lastDrop.Condition
		out.Policy = lastDrop.Policy
		out.Detail = lastDrop.Detail
	default:
		out.Result = ResultPartial
		out.Detail = "a destination exported this span and another destination dropped it"
	}
	return out
}

func receivingPipelines(span capture.Span, routing *config.Routing, routed *collector.Result) []string {
	if routed == nil || routing == nil {
		return nil
	}
	k := key(span)
	var names []string
	for _, dest := range routing.Destinations {
		if _, ok := pipelineExport(routed, dest.Name)[k]; ok {
			names = append(names, dest.Name)
		}
	}
	return names
}

func pipelineExport(run *collector.Result, name string) map[string]capture.Span {
	if run == nil || run.ExportedByPipeline == nil {
		return map[string]capture.Span{}
	}
	if exported, ok := run.ExportedByPipeline[name]; ok {
		return exported
	}
	return map[string]capture.Span{}
}
