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
	byID := map[string][]capture.Span{}
	for _, span := range spans {
		byID[span.SpanID] = append(byID[span.SpanID], span)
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
	prefixSpans := make([][]capture.Span, len(pipe.Processors)+1)
	prefixExport[len(pipe.Processors)] = full.Exported
	prefixSpans[len(pipe.Processors)] = full.ExportedSpans
	needIsolate := false
	for _, span := range spans {
		if spanNeedsIsolate(full.ExportedSpans, span, spans) {
			needIsolate = true
			break
		}
	}
	var fates []spanFate
	if needIsolate {
		for n := 0; n < len(pipe.Processors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, pipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay with %d processors: %w", n, err)
			}
			prefixExport[n] = run.Exported
			prefixSpans[n] = run.ExportedSpans
		}
		fates = followSpanFates(spans, prefixSpans, pipe.Processors)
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
			if found := byID[id]; len(found) > 0 {
				wanted = append(wanted, found...)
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
		report.Spans = append(report.Spans, attributeSpan(span, pipe, prefixExport, full, fullScan, spanFateByCapture(fates, span), spans))
	}
	return report, nil
}

func attributeSpan(span capture.Span, pipe *config.Pipeline, prefixExport []map[string]capture.Span, full *collector.Result, scan logScan, fate spanFate, siblings []capture.Span) SpanResult {
	matchSpan := span
	if fate.Seen && fate.Current.SpanID != "" {
		matchSpan = fate.Current
	}
	exported := []capture.Span{}
	if full != nil {
		exported = full.ExportedSpans
	}
	if fate.Collapsed {
		return attribute(span, pipe, prefixExport, full, scan, fate)
	}
	match := exportedSpanMatch(exported, matchSpan, siblings)
	if fate.DropProcessor == "" && match.Found && !match.Ambiguous && !(fate.Seen && len(fate.Rewriters) > 0 && spanIdentityChanged(span, fate.Current)) {
		return SpanResult{
			TraceID: span.TraceID,
			SpanID:  span.SpanID,
			Name:    span.Name,
			Result:  ResultExported,
		}
	}
	if indistinguishableCaptureSpan(span, siblings) {
		return indistinguishableSpanResult(span, exported, siblings, pipe, prefixExport, full, scan, fate)
	}
	if (fate.Seen && fate.Ambiguous) || match.Ambiguous {
		if ambiguousSpanSurvivorExported(exported, span, fate, siblings) {
			return SpanResult{
				TraceID:   span.TraceID,
				SpanID:    span.SpanID,
				Name:      span.Name,
				Result:    ResultRewritten,
				Processor: rewriteProcessors(fate.Rewriters),
				Cause:     CauseUnknown,
				Detail:    indistinguishableSpanDetail(),
			}
		}
		return attribute(span, pipe, prefixExport, full, scan, fate)
	}
	if fate.Seen && fate.DropProcessor == "" && len(fate.Rewriters) > 0 && exportedSpanMatch(exported, fate.Current, siblings).Found {
		return SpanResult{
			TraceID:   span.TraceID,
			SpanID:    span.SpanID,
			Name:      span.Name,
			Result:    ResultRewritten,
			Processor: rewriteProcessors(fate.Rewriters),
			Cause:     CauseRewrite,
			Detail:    withSharedSpanIdentity(rewrittenSpanDetail(span, fate.Current), exported, fate.Current),
		}
	}
	return attribute(span, pipe, prefixExport, full, scan, fate)
}

func indistinguishableSpanResult(span capture.Span, exported, siblings []capture.Span, pipe *config.Pipeline, prefixExport []map[string]capture.Span, full *collector.Result, scan logScan, fate spanFate) SpanResult {
	captureNamed := namedCaptureSiblings(siblings, span)
	exportNamed := captureExportNameCount(exported, span)
	if fate.DropProcessor == "" && exportNamed >= captureNamed && captureNamed > 0 {
		return SpanResult{
			TraceID: span.TraceID,
			SpanID:  span.SpanID,
			Name:    span.Name,
			Result:  ResultExported,
			Detail:  indistinguishableSpanDetail(),
		}
	}
	out := attribute(span, pipe, prefixExport, full, scan, fate)
	if out.Detail == "" || out.Detail == "unknown" {
		out.Detail = indistinguishableSpanDetail()
	} else if !strings.Contains(out.Detail, "cannot be told apart") {
		out.Detail = out.Detail + "  " + indistinguishableSpanDetail()
	}
	return out
}

func attribute(span capture.Span, pipe *config.Pipeline, prefixExport []map[string]capture.Span, full *collector.Result, scan logScan, fate spanFate) SpanResult {
	out := SpanResult{
		TraceID: span.TraceID,
		SpanID:  span.SpanID,
		Name:    span.Name,
		Result:  ResultDropped,
		Cause:   CauseUnknown,
		Detail:  "unknown",
	}
	match := span
	if fate.Seen && fate.Current.SpanID != "" {
		match = fate.Current
	}
	processor := fate.DropProcessor
	if processor == "" {
		processor = droppingProcessor(span, pipe, prefixExport)
	}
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
		if cond := matchingConditionForSpan(scan, processor, match); cond != "" {
			out.Condition = cond
			out.Detail = cond
		} else if cond := matchingConditionForSpan(scan, processor, span); cond != "" {
			out.Condition = cond
			out.Detail = cond
		} else if fate.Collapsed {
			if cond := matchingConditionForCollapsedSpan(scan, processor, span); cond != "" {
				out.Condition = cond
				out.Detail = cond
			} else {
				out.Cause = CauseUnknown
				out.Detail = "unknown"
			}
		} else {
			out.Cause = CauseUnknown
			out.Detail = "unknown"
		}
	case "tail_sampling":
		out.Cause = CauseTailSampling
		if policy := scan.PolicyByTrace[match.TraceID]; policy != "" {
			out.Policy = policy
			out.Detail = policy
		} else if policy := scan.PolicyByTrace[span.TraceID]; policy != "" {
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
		if fate.Collapsed && config.ComponentType(processor) == "span_pruning" {
			out.Cause = CauseUnknown
			out.Detail = collapsedSpanDetail()
		} else if scan.QueuePressure {
			out.Cause = CausePressure
			out.Detail = "pressure"
		} else {
			out.Cause = CauseUnknown
			out.Detail = "unknown"
		}
	}
	return out
}

// ambiguousSpanSurvivorExported reports whether the final export still contains
// a span that can stand for this capture span. An ambiguous rewrite is not, by
// itself, proof that this Collector exported the span.
func ambiguousSpanSurvivorExported(exported []capture.Span, span capture.Span, fate spanFate, siblings []capture.Span) bool {
	if exportedSpanMatch(exported, span, siblings).Found {
		return true
	}
	if fate.Seen && fate.Current.SpanID != "" && exportedSpanMatch(exported, fate.Current, siblings).Found {
		return true
	}
	if span.Name == "" {
		return false
	}
	for _, got := range exported {
		if got.TraceID == span.TraceID && got.Name == span.Name {
			return true
		}
	}
	return false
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

func runRouting(ctx context.Context, opt Options, pipe *config.Pipeline, payloads [][]byte, spans []capture.Span, byID map[string][]capture.Span) (*Report, error) {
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
	inputSpans := make([][]capture.Span, len(pipe.Routing.InputProcessors)+1)
	routed, err := collector.ReplayRouting(ctx, opt.Collector, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.ZeroDestCounts(),
	}, payloads)
	if err != nil {
		return nil, fmt.Errorf("replay routing without destination processors: %w", err)
	}

	needInput := false
	for _, span := range spans {
		if spanNeedsIsolate(full.ExportedSpans, span, spans) {
			needInput = true
			break
		}
	}
	var inputFates []spanFate
	if needInput {
		for n := 0; n <= len(pipe.Routing.InputProcessors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, inputPipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay input with %d processors: %w", n, err)
			}
			inputPrefix[n] = run.Exported
			inputSpans[n] = run.ExportedSpans
		}
		inputFates = followSpanFates(spans, inputSpans, pipe.Routing.InputProcessors)
	}

	destPrefix := map[string][]map[string]capture.Span{}
	destFates := map[string][]spanFate{}
	for _, dest := range pipe.Routing.Destinations {
		if !destNeedsPrefixReplay(dest.Name, routed, full) {
			continue
		}
		prefix := make([]map[string]capture.Span, len(dest.Processors)+1)
		prefixSpans := make([][]capture.Span, len(dest.Processors)+1)
		prefix[0] = pipelineExport(routed, dest.Name)
		prefixSpans[0] = pipelineExportedSpans(routed, dest.Name)
		prefix[len(dest.Processors)] = pipelineExport(full, dest.Name)
		prefixSpans[len(dest.Processors)] = pipelineExportedSpans(full, dest.Name)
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
			prefixSpans[n] = pipelineExportedSpans(run, dest.Name)
		}
		destPrefix[dest.Name] = prefix
		destFates[dest.Name] = followSpanFates(prefixSpans[0], prefixSpans, dest.Processors)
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
			if found := byID[id]; len(found) > 0 {
				wanted = append(wanted, found...)
				continue
			}
			report.Spans = append(report.Spans, SpanResult{
				SpanID: id,
				Result: ResultNotInCapture,
				Detail: "this span id is not in the capture; the Collector is not blamed",
			})
		}
	}

	siblings := currentSpanMatches(spans, inputFates)
	for _, span := range wanted {
		report.Spans = append(report.Spans, attributeRouting(span, pipe, inputPipe, inputPrefix, routed, destPrefix, destFates, full, fullScan, spanFateByCapture(inputFates, span), siblings))
	}
	return report, nil
}

func destNeedsPrefixReplay(destName string, routed, full *collector.Result) bool {
	received := pipelineExportedSpans(routed, destName)
	exported := pipelineExportedSpans(full, destName)
	return destDroppedUnpaired(received, exported) || destNameUnpaired(received, exported)
}

func attributeRouting(span capture.Span, pipe, inputPipe *config.Pipeline, inputPrefix []map[string]capture.Span, routed *collector.Result, destPrefix map[string][]map[string]capture.Span, destFates map[string][]spanFate, full *collector.Result, scan logScan, fate spanFate, siblings []capture.Span) SpanResult {
	if fate.Collapsed {
		return attributeInputCollapsed(span, pipe, inputPipe, inputPrefix, routed, destPrefix, destFates, full, scan, fate, siblings)
	}
	if fate.Seen && (fate.DropProcessor != "" || fate.Ambiguous) {
		return attributeSpan(span, inputPipe, inputPrefix, full, scan, fate, siblings)
	}
	if !fate.Seen {
		if processor := droppingProcessor(span, inputPipe, inputPrefix); processor != "" {
			return attribute(span, inputPipe, inputPrefix, full, scan, fate)
		}
	}
	match := span
	if fate.Seen && fate.Current.SpanID != "" {
		match = fate.Current
	}
	destNames := receivingPipelines(match, pipe.Routing, routed, siblings)
	if len(destNames) == 0 {
		if exportedSpanMatch(full.ExportedSpans, match, siblings).Found || exportedSpanMatch(full.ExportedSpans, span, siblings).Found {
			return rewrittenOrExportedSpan(span, match, fate)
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
		if cond := matchingRouteCondition(scan, pipe.Routing.Connector, match.TraceID, match.SpanID); cond != "" {
			out.Cause = CauseRouting
			out.Condition = cond
			out.Detail = cond
		} else if cond := matchingRouteCondition(scan, pipe.Routing.Connector, span.TraceID, span.SpanID); cond != "" {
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
	var destRewriters []string
	var destCurrent capture.Span
	destRewritten := false
	for _, destName := range destNames {
		destFate := spanFateForDest(destFates[destName], match)
		current := match
		if destFate.Seen && destFate.Current.SpanID != "" {
			current = destFate.Current
		}
		dest, _ := pipe.Routing.DestByName(destName)
		destSpans := pipelineExportedSpans(full, destName)
		receivedSpans := pipelineExportedSpans(routed, destName)
		destResult := DestResult{Pipeline: destName, Result: ResultExported}
		// Fan-out looks for the capture identity of a collapsed span.
		fanoutCurrent := current
		if destFate.Collapsed {
			fanoutCurrent = match
			destPipe := &config.Pipeline{Name: dest.Name, Processors: dest.Processors, Raw: pipe.Raw}
			attr := attribute(match, destPipe, destPrefix[dest.Name], destSpanResult(full, destName), scan, destFate)
			attr.TraceID = span.TraceID
			attr.SpanID = span.SpanID
			attr.Name = span.Name
			destResult = DestResult{
				Pipeline:  destName,
				Result:    ResultDropped,
				Processor: attr.Processor,
				Cause:     attr.Cause,
				Condition: attr.Condition,
				Policy:    attr.Policy,
				Detail:    attr.Detail,
			}
			exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, fanoutCurrent, siblings, routed, full, exported, dropped, lastDrop)
			continue
		}
		currentMatch := destExportedSpanMatch(destSpans, receivedSpans, current, siblings)
		if destFate.Seen && destFate.Ambiguous || currentMatch.Ambiguous {
			destRewritten = true
			destRewriters = append(destRewriters, destFate.Rewriters...)
			destCurrent = current
			destResult = DestResult{
				Pipeline:  destName,
				Result:    ResultRewritten,
				Processor: rewriteProcessors(append([]string{}, fate.Rewriters...)),
				Cause:     CauseUnknown,
				Detail:    indistinguishableSpanDetail(),
			}
			if destResult.Processor == "" {
				destResult.Processor = rewriteProcessors(destFate.Rewriters)
			}
			exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, current, siblings, routed, full, exported, dropped, lastDrop)
			continue
		}
		if destFate.DropProcessor == "" && currentMatch.Found {
			if destFate.Seen && len(destFate.Rewriters) > 0 && spanIdentityChanged(match, current) {
				destRewritten = true
				destRewriters = append(destRewriters, destFate.Rewriters...)
				destCurrent = current
				destResult = destRewrittenSpanResult(destName, span, current, destFate)
				destResult.Detail = withSharedSpanIdentity(destResult.Detail, destSpans, current)
			}
			exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, current, siblings, routed, full, exported, dropped, lastDrop)
			continue
		}
		matchPresent := destExportedSpanMatch(destSpans, receivedSpans, match, siblings).Found || destExportedSpanMatch(destSpans, receivedSpans, span, siblings).Found
		if destFate.DropProcessor == "" && matchPresent && !(destFate.Seen && len(destFate.Rewriters) > 0 && spanIdentityChanged(match, current)) {
			exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, current, siblings, routed, full, exported, dropped, lastDrop)
			continue
		}
		destPipe := &config.Pipeline{Name: dest.Name, Processors: dest.Processors, Raw: pipe.Raw}
		attr := attribute(match, destPipe, destPrefix[dest.Name], destSpanResult(full, destName), scan, destFate)
		attr.TraceID = span.TraceID
		attr.SpanID = span.SpanID
		attr.Name = span.Name
		destResult = DestResult{
			Pipeline:  destName,
			Result:    ResultDropped,
			Processor: attr.Processor,
			Cause:     attr.Cause,
			Condition: attr.Condition,
			Policy:    attr.Policy,
			Detail:    attr.Detail,
		}
		if attr.Result == ResultRewritten {
			destRewritten = true
			destRewriters = append(destRewriters, destFate.Rewriters...)
			if destFate.Current.SpanID != "" {
				destCurrent = destFate.Current
			}
			destResult.Result = ResultRewritten
			exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, current, siblings, routed, full, exported, dropped, lastDrop)
			continue
		}
		exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, match, current, siblings, routed, full, exported, dropped, lastDrop)
	}
	switch {
	case exported > 0 && dropped == 0:
		if len(fate.Rewriters) > 0 || destRewritten {
			rewritten := rewrittenOrExportedSpan(span, match, fate)
			current := match
			if destRewritten {
				rewritten = rewrittenFromDestSpan(span, match, destCurrent, fate, destRewriters)
				current = destCurrent
				if current.SpanID == "" {
					current = match
				}
			}
			rewritten.Detail = withSharedSpanIdentity(rewritten.Detail, full.ExportedSpans, current)
			rewritten.Destinations = out.Destinations
			return rewritten
		}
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

// attributeInputCollapsed reports a span_pruning collapse on the routing input
// pipeline. The original leaf never reached a destination. The summary this
// Collector minted is paired by parent and kept attributes, because that
// summary id changes on each replay. A later destination filter that omits
// the summary is named for those collapsed leaves. The command does not
// invent a span id.
func attributeInputCollapsed(span capture.Span, pipe, inputPipe *config.Pipeline, inputPrefix []map[string]capture.Span, routed *collector.Result, destPrefix map[string][]map[string]capture.Span, destFates map[string][]spanFate, full *collector.Result, scan logScan, fate spanFate, siblings []capture.Span) SpanResult {
	prune := inputSpanPruningProcessor(pipe)
	collapsed := fate
	if collapsed.DropProcessor == "" {
		collapsed.DropProcessor = prune
	}
	destNames := collapsedReceivingPipelines(span, pipe.Routing, routed)
	if len(destNames) == 0 {
		return attribute(span, inputPipe, inputPrefix, full, scan, collapsed)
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
		dest, _ := pipe.Routing.DestByName(destName)
		received := pipelineExportedSpans(routed, destName)
		summary, _ := receivedSummaryForCollapsed(span, received)
		destFate := spanFate{}
		if len(dest.Processors) > 0 {
			destFate = spanFateForDest(destFates[destName], summary)
		}
		dropFate := spanFate{
			Capture:   span,
			Current:   summary,
			Collapsed: true,
			Seen:      true,
		}
		if destFate.DropProcessor != "" {
			dropFate.DropProcessor = destFate.DropProcessor
			if destFate.Current.SpanID != "" {
				dropFate.Current = destFate.Current
			}
		} else if matchingSummaryIndex(pipelineExportedSpans(full, destName), pipelineExportedSpans(full, destName), span) >= 0 {
			dropFate.DropProcessor = prune
		} else if destFate.Seen && destFate.Current.SpanID != "" {
			dropFate.Current = destFate.Current
			dropFate.DropProcessor = prune
		} else {
			dropFate.DropProcessor = prune
		}
		destPipe := &config.Pipeline{Name: dest.Name, Processors: dest.Processors, Raw: pipe.Raw}
		attr := attribute(span, destPipe, destPrefix[destName], destSpanResult(full, destName), scan, dropFate)
		attr.TraceID = span.TraceID
		attr.SpanID = span.SpanID
		attr.Name = span.Name
		destResult := DestResult{
			Pipeline:  destName,
			Result:    ResultDropped,
			Processor: attr.Processor,
			Cause:     attr.Cause,
			Condition: attr.Condition,
			Policy:    attr.Policy,
			Detail:    attr.Detail,
		}
		exported, dropped, lastDrop = appendFanoutDestinations(&out, dest, destResult, span, span, span, siblings, routed, full, exported, dropped, lastDrop)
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

func inputSpanPruningProcessor(pipe *config.Pipeline) string {
	if pipe == nil || pipe.Routing == nil {
		return "span_pruning"
	}
	for _, id := range pipe.Routing.InputProcessors {
		if config.ComponentType(id) == "span_pruning" {
			return id
		}
	}
	return "span_pruning"
}

func collapsedReceivingPipelines(span capture.Span, routing *config.Routing, routed *collector.Result) []string {
	if routed == nil || routing == nil {
		return nil
	}
	var names []string
	for _, dest := range routing.Destinations {
		if _, ok := receivedSummaryForCollapsed(span, pipelineExportedSpans(routed, dest.Name)); ok {
			names = append(names, dest.Name)
		}
	}
	return names
}

func receivedSummaryForCollapsed(span capture.Span, received []capture.Span) (capture.Span, bool) {
	idx := matchingSummaryIndex(received, received, span)
	if idx < 0 {
		return capture.Span{}, false
	}
	return received[idx], true
}

func destSpanResult(full *collector.Result, destName string) *collector.Result {
	if full == nil {
		return &collector.Result{}
	}
	return &collector.Result{
		Exported:                pipelineExport(full, destName),
		ExportedSpans:           pipelineExportedSpans(full, destName),
		ExportedByPipeline:      full.ExportedByPipeline,
		ExportedSpansByPipeline: full.ExportedSpansByPipeline,
		Logs:                    full.Logs,
		HTTPStatus:              full.HTTPStatus,
		HTTPBody:                full.HTTPBody,
		Refused:                 full.Refused,
	}
}

func destRewrittenSpanResult(destName string, record, current capture.Span, destFate spanFate) DestResult {
	return DestResult{
		Pipeline:  destName,
		Result:    ResultRewritten,
		Processor: rewriteProcessors(destFate.Rewriters),
		Cause:     CauseRewrite,
		Detail:    rewrittenSpanDetail(record, current),
	}
}

func rewrittenFromDestSpan(span, match, destCurrent capture.Span, fate spanFate, destRewriters []string) SpanResult {
	current := destCurrent
	if current.SpanID == "" {
		current = match
	}
	out := rewrittenOrExportedSpan(span, current, fate)
	processors := append([]string{}, fate.Rewriters...)
	processors = append(processors, destRewriters...)
	out.Result = ResultRewritten
	out.Processor = rewriteProcessors(processors)
	out.Cause = CauseRewrite
	out.Detail = rewrittenSpanDetail(span, current)
	return out
}

func rewrittenOrExportedSpan(span, match capture.Span, fate spanFate) SpanResult {
	out := SpanResult{
		TraceID: span.TraceID,
		SpanID:  span.SpanID,
		Name:    span.Name,
	}
	if fate.Seen && len(fate.Rewriters) > 0 && spanIdentityChanged(span, match) {
		out.Result = ResultRewritten
		out.Processor = rewriteProcessors(fate.Rewriters)
		out.Cause = CauseRewrite
		out.Detail = rewrittenSpanDetail(span, match)
		return out
	}
	out.Result = ResultExported
	return out
}

func receivingPipelines(span capture.Span, routing *config.Routing, routed *collector.Result, siblings []capture.Span) []string {
	if routed == nil || routing == nil {
		return nil
	}
	var names []string
	for _, dest := range routing.Destinations {
		if exportedSpanMatch(pipelineExportedSpans(routed, dest.Name), span, siblings).Found {
			names = append(names, dest.Name)
		}
	}
	return names
}

func appendFanoutDestinations(out *SpanResult, dest config.DestPipeline, destResult DestResult, span, match, current capture.Span, siblings []capture.Span, routed, full *collector.Result, exported, dropped int, lastDrop DestResult) (int, int, DestResult) {
	for _, destResult := range expandFanoutDestinations(dest, destResult, span, match, current, siblings, routed, full) {
		out.Destinations = append(out.Destinations, destResult)
		switch destResult.Result {
		case ResultExported, ResultRewritten:
			exported++
			if destResult.Result == ResultRewritten {
				lastDrop = DestResult{}
			}
		default:
			dropped++
			lastDrop = destResult
		}
	}
	return exported, dropped, lastDrop
}

func expandFanoutDestinations(dest config.DestPipeline, destResult DestResult, span, match, current capture.Span, siblings []capture.Span, routed, full *collector.Result) []DestResult {
	if len(dest.Exporters) <= 1 {
		return []DestResult{destResult}
	}
	out := make([]DestResult, 0, len(dest.Exporters))
	for _, exportName := range dest.ExportNames() {
		exported := pipelineExportedSpans(full, exportName)
		received := pipelineExportedSpans(routed, exportName)
		found := destExportedSpanMatch(exported, received, current, siblings).Found ||
			destExportedSpanMatch(exported, received, match, siblings).Found ||
			destExportedSpanMatch(exported, received, span, siblings).Found
		copied := destResult
		copied.Pipeline = exportName
		if found {
			if destResult.Result == ResultDropped {
				copied = DestResult{Pipeline: exportName, Result: ResultExported}
			}
		} else if destResult.Result != ResultDropped {
			copied = DestResult{
				Pipeline: exportName,
				Result:   ResultDropped,
				Cause:    CauseUnknown,
				Detail:   "unknown",
			}
		}
		out = append(out, copied)
	}
	return out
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
