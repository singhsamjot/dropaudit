package audit

import (
	"context"
	"fmt"
	"strings"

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
	prefixRecords := make([][]capture.LogRecord, len(pipe.Processors)+1)
	prefixExport[len(pipe.Processors)] = countLogs(full.ExportedLogs)
	prefixRecords[len(pipe.Processors)] = full.ExportedLogs
	needIsolate := false
	fullCounts := prefixExport[len(pipe.Processors)]
	for _, record := range records {
		if fullCounts[record.Identity] < countIdentity(records, record.Identity) {
			needIsolate = true
			break
		}
	}
	var fates []logFate
	if needIsolate {
		for n := 0; n < len(pipe.Processors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, pipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay with %d processors: %w", n, err)
			}
			prefixExport[n] = countLogs(run.ExportedLogs)
			prefixRecords[n] = run.ExportedLogs
		}
		fates = followLogFates(records, prefixRecords, pipe.Processors)
	}

	report := &Report{Collector: opt.Collector.Version, Logs: []LogResult{}, signal: config.SignalLogs}
	groups := groupLogs(records)
	for i, record := range records {
		report.Logs = append(report.Logs, attributeLog(record, groups[record.Identity], pipe, prefixExport, full, fullScan, fateByIndex(fates, i), fates))
	}
	return report, nil
}

func attributeLog(record capture.LogRecord, group logGroup, pipe *config.Pipeline, prefixExport []map[string]int, full *collector.Result, scan logScan, fate logFate, fates []logFate) LogResult {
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
	if fate.Seen && fate.Ambiguous {
		if rewrittenLogStillExported(full.ExportedLogs, fate, record) {
			out.Result = ResultRewritten
			out.Processor = rewriteProcessors(fate.Rewriters)
			out.Cause = CauseUnknown
			out.Detail = withIndistinguishable(true, "these log records cannot be told apart")
			out.Indistinguishable = true
			return out
		}
		fate.DropProcessor = lastRewriterOrDrop(fate, pipe)
	}
	if fate.Seen && fate.Deduped && fate.DropProcessor == "" {
		if logDedupSurvivorExported(full.ExportedLogs, fate, record) {
			out.Result = ResultRewritten
			out.Processor = rewriteProcessors(fate.Rewriters)
			out.Cause = CauseRewrite
			out.Detail = rewrittenDetail(record, fate.Current)
			if group.Count > 1 || countDedupedSurvivor(fates, fate.Current) > 1 {
				out.Indistinguishable = true
			}
			out.Detail = withIndistinguishable(out.Indistinguishable, out.Detail)
			return out
		}
		fate.DropProcessor = lastRewriterOrDrop(fate, pipe)
	}
	if fate.Seen && fate.DropProcessor == "" && len(fate.Rewriters) > 0 {
		finalCount := countLogs(full.ExportedLogs)[fate.Current.Identity]
		needed := countFinalIdentity(fates, fate.Current.Identity)
		if needed == 0 {
			needed = 1
		}
		if finalCount >= needed {
			out.Result = ResultRewritten
			out.Processor = rewriteProcessors(fate.Rewriters)
			out.Cause = CauseRewrite
			out.Detail = rewrittenDetail(record, fate.Current)
			if needed > 1 || group.Count > 1 || finalCount > 1 && fate.Current.Identity != record.Identity && countFinalIdentity(fates, fate.Current.Identity) > 1 {
				out.Indistinguishable = true
			}
			if countFinalIdentity(fates, fate.Current.Identity) > 1 {
				out.Indistinguishable = true
			}
			out.Detail = withIndistinguishable(out.Indistinguishable, out.Detail)
			return out
		}
	}
	out.Result = ResultDropped
	out.Cause = CauseUnknown
	out.Detail = "unknown"
	if out.Indistinguishable {
		out.Detail = indistinguishableDetail()
	}
	processor := fate.DropProcessor
	if processor == "" {
		processor = droppingLogProcessor(record.Identity, pipe, prefixExport)
	}
	matchID := record.Identity
	if fate.Seen && fate.Current.Identity != "" {
		matchID = fate.Current.Identity
	}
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
		if cond := matchingLogCondition(scan, processor, matchID); cond != "" {
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		} else if cond := matchingLogCondition(scan, processor, record.Identity); cond != "" {
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		} else if cond := matchingLogConditionForRecord(scan, processor, fate.Current); cond != "" {
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		} else if cond := matchingLogConditionForRecord(scan, processor, record); cond != "" {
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
		} else if isLogDedupProcessor(processor) {
			out.Cause = CauseUnknown
			out.Detail = withIndistinguishable(out.Indistinguishable, omittedLogDetail())
		} else {
			out.Cause = CauseUnknown
			out.Detail = withIndistinguishable(out.Indistinguishable, "unknown")
		}
	}
	return out
}

func lastRewriterOrDrop(fate logFate, pipe *config.Pipeline) string {
	if fate.DropProcessor != "" {
		return fate.DropProcessor
	}
	if n := len(fate.Rewriters); n > 0 {
		return fate.Rewriters[n-1]
	}
	if pipe != nil {
		for _, id := range pipe.Processors {
			if isLogDedupProcessor(id) {
				return id
			}
		}
	}
	return "log_dedup"
}

func countDedupedSurvivor(fates []logFate, survivor capture.LogRecord) int {
	n := 0
	for _, fate := range fates {
		if fate.Seen && fate.Deduped && fate.DropProcessor == "" && logDedupSurvivorMatch(fate.Current, survivor) {
			n++
		}
	}
	return n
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

func runLogsRouting(ctx context.Context, opt Options, pipe *config.Pipeline, payloads [][]byte, records []capture.LogRecord) (*Report, error) {
	if len(opt.SpanIDs) > 0 {
		return nil, fmt.Errorf("a log record has no span-id equivalent; --span-id applies to a traces audit")
	}
	full, err := collector.ReplayRouting(ctx, opt.Collector, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.FullDestCounts(),
	}, payloads)
	if err != nil {
		return nil, err
	}
	fullScan := scanLogs(full.Logs)
	if refusedMemory(full) {
		fullScan.MemoryPressure = true
	}

	inputPipe := &config.Pipeline{Name: pipe.Routing.Input, Signal: config.SignalLogs, Processors: pipe.Routing.InputProcessors, Raw: pipe.Raw}
	inputPrefix := make([]map[string]int, len(pipe.Routing.InputProcessors)+1)
	inputRecords := make([][]capture.LogRecord, len(pipe.Routing.InputProcessors)+1)
	routed, err := collector.ReplayRouting(ctx, opt.Collector, pipe, collector.RoutingPlan{
		InputCount: len(pipe.Routing.InputProcessors),
		DestCount:  pipe.Routing.ZeroDestCounts(),
	}, payloads)
	if err != nil {
		return nil, fmt.Errorf("replay routing without destination processors: %w", err)
	}

	needInput := false
	groups := groupLogs(records)
	for _, record := range records {
		if exportedLogCount(full, record.Identity) < groups[record.Identity].Count {
			needInput = true
			break
		}
	}
	var inputFates []logFate
	if needInput {
		for n := 0; n <= len(pipe.Routing.InputProcessors); n++ {
			run, err := collector.Replay(ctx, opt.Collector, inputPipe, n, payloads)
			if err != nil {
				return nil, fmt.Errorf("replay input with %d processors: %w", n, err)
			}
			inputPrefix[n] = countLogs(run.ExportedLogs)
			inputRecords[n] = run.ExportedLogs
		}
		inputFates = followLogFates(records, inputRecords, pipe.Routing.InputProcessors)
	}

	destPrefix := map[string][]map[string]int{}
	destFates := map[string][]logFate{}
	for _, dest := range pipe.Routing.Destinations {
		if !destDroppedReceivedLogs(records, dest.Name, routed, full) {
			continue
		}
		prefix := make([]map[string]int, len(dest.Processors)+1)
		prefixRecords := make([][]capture.LogRecord, len(dest.Processors)+1)
		prefix[0] = countLogs(pipelineLogExport(routed, dest.Name))
		prefixRecords[0] = pipelineLogExport(routed, dest.Name)
		if len(dest.Processors) > 0 {
			prefix[len(dest.Processors)] = countLogs(pipelineLogExport(full, dest.Name))
			prefixRecords[len(dest.Processors)] = pipelineLogExport(full, dest.Name)
		}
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
			prefix[n] = countLogs(pipelineLogExport(run, dest.Name))
			prefixRecords[n] = pipelineLogExport(run, dest.Name)
		}
		destPrefix[dest.Name] = prefix
		if processorsRanLogDedup(pipe.Routing.InputProcessors) {
			destFates[dest.Name] = followDedupedDestLogFates(prefixRecords[0], prefixRecords, dest.Processors)
		} else {
			destFates[dest.Name] = followLogFates(prefixRecords[0], prefixRecords, dest.Processors)
		}
	}

	report := &Report{Collector: opt.Collector.Version, Logs: []LogResult{}, signal: config.SignalLogs}
	destSeen := map[string]int{}
	for i, record := range records {
		report.Logs = append(report.Logs, attributeLogRouting(record, groups[record.Identity], pipe, inputPipe, inputPrefix, routed, destPrefix, destFates, destSeen, full, fullScan, fateByIndex(inputFates, i), inputFates))
	}
	return report, nil
}

func destDroppedReceivedLogs(records []capture.LogRecord, destName string, routed, full *collector.Result) bool {
	received := countLogs(pipelineLogExport(routed, destName))
	exported := countLogs(pipelineLogExport(full, destName))
	for id, n := range received {
		if exported[id] < n {
			return true
		}
	}
	_ = records
	return false
}

func attributeLogRouting(record capture.LogRecord, group logGroup, pipe, inputPipe *config.Pipeline, inputPrefix []map[string]int, routed *collector.Result, destPrefix map[string][]map[string]int, destFates map[string][]logFate, destSeen map[string]int, full *collector.Result, scan logScan, fate logFate, fates []logFate) LogResult {
	if fate.Seen && (fate.DropProcessor != "" || fate.Ambiguous) {
		return attributeLog(record, group, inputPipe, inputPrefix, full, scan, fate, fates)
	}
	if !fate.Seen {
		if processor := droppingLogProcessor(record.Identity, inputPipe, inputPrefix); processor != "" {
			return attributeLog(record, group, inputPipe, inputPrefix, full, scan, fate, fates)
		}
	}
	match := record
	if fate.Seen && fate.Current.Identity != "" {
		match = fate.Current
	}
	destNames := receivingLogPipelines(match, pipe.Routing, routed)
	if len(destNames) == 0 {
		destNames = receivingLogPipelines(record, pipe.Routing, routed)
	}
	if len(destNames) == 0 {
		if exportedLogCount(full, match.Identity) >= group.Count || exportedLogCount(full, record.Identity) >= group.Count || exportedLogRecord(full, match) || exportedLogRecord(full, record) {
			out := rewrittenOrExported(record, match, group, fate, fates)
			return out
		}
		out := LogResult{
			Body:              record.Body,
			TimeUnixNano:      record.TimeUnixNano,
			TraceID:           record.TraceID,
			SpanID:            record.SpanID,
			Result:            ResultDropped,
			Processor:         pipe.Routing.Connector,
			Cause:             CauseUnknown,
			Detail:            withIndistinguishable(group.Count > 1, "unknown"),
			Indistinguishable: group.Count > 1,
		}
		if cond := matchingLogRouteCondition(scan, pipe.Routing.Connector, match.Identity); cond != "" {
			out.Cause = CauseRouting
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		} else if cond := matchingLogRouteCondition(scan, pipe.Routing.Connector, record.Identity); cond != "" {
			out.Cause = CauseRouting
			out.Condition = cond
			out.Detail = withIndistinguishable(out.Indistinguishable, cond)
		}
		if scan.MemoryPressure || refusedMemory(full) {
			out.Processor = memoryProcessor(pipe)
			out.Cause = CausePressure
			out.Detail = withIndistinguishable(out.Indistinguishable, "pressure")
			out.Condition = ""
		}
		return out
	}

	out := LogResult{
		Body:              record.Body,
		TimeUnixNano:      record.TimeUnixNano,
		TraceID:           record.TraceID,
		SpanID:            record.SpanID,
		Indistinguishable: group.Count > 1,
	}
	exported := 0
	dropped := 0
	var lastDrop DestResult
	var destRewriters []string
	var destCurrent capture.LogRecord
	destRewritten := false
	for _, destName := range destNames {
		destFate := destFateFor(match, destName, destFates, destSeen)
		current := match
		if destFate.Seen && destFate.Current.Identity != "" {
			current = destFate.Current
		}
		destExport := countLogs(pipelineLogExport(full, destName))
		destRecords := pipelineLogExport(full, destName)
		destResult := DestResult{Pipeline: destName, Result: ResultExported}
		if destFate.Seen && destFate.Ambiguous {
			if rewrittenLogStillExported(destRecords, destFate, match) || rewrittenLogStillExported(destRecords, destFate, record) || rewrittenLogStillExported(destRecords, destFate, current) {
				exported++
				destRewritten = true
				destRewriters = append(destRewriters, destFate.Rewriters...)
				destCurrent = current
				out.Indistinguishable = true
				destResult = DestResult{
					Pipeline:  destName,
					Result:    ResultRewritten,
					Processor: rewriteProcessors(append([]string{}, fate.Rewriters...)),
					Cause:     CauseUnknown,
					Detail:    withIndistinguishable(true, "these log records cannot be told apart"),
				}
				if destResult.Processor == "" {
					destResult.Processor = rewriteProcessors(destFate.Rewriters)
				}
				out.Destinations = append(out.Destinations, destResult)
				continue
			}
			destFate.DropProcessor = lastRewriterOrDrop(destFate, &config.Pipeline{Name: destName, Processors: destProcessors(pipe, destName), Raw: pipe.Raw})
		}
		if destFate.Seen && destFate.Deduped && destFate.DropProcessor == "" {
			if logDedupSurvivorExported(destRecords, destFate, record) || logDedupSurvivorExported(destRecords, destFate, match) {
				exported++
				destRewritten = true
				destRewriters = append(destRewriters, destFate.Rewriters...)
				destCurrent = destFate.Current
				destResult = destRewrittenResult(destName, record, destFate.Current, fate, destFate, destFates[destName], group)
				if destResult.Detail != "" && strings.Contains(destResult.Detail, "cannot be told apart") {
					out.Indistinguishable = true
				}
				out.Destinations = append(out.Destinations, destResult)
				continue
			}
			destFate.DropProcessor = lastRewriterOrDrop(destFate, &config.Pipeline{Name: destName, Processors: destProcessors(pipe, destName), Raw: pipe.Raw})
		}
		if destFate.DropProcessor == "" && destExport[current.Identity] >= group.Count {
			exported++
			if destFate.Seen && len(destFate.Rewriters) > 0 && current.Identity != match.Identity {
				destRewritten = true
				destRewriters = append(destRewriters, destFate.Rewriters...)
				destCurrent = current
				destResult = destRewrittenResult(destName, record, current, fate, destFate, destFates[destName], group)
				if destResult.Detail != "" && strings.Contains(destResult.Detail, "cannot be told apart") {
					out.Indistinguishable = true
				}
			}
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		if destExport[match.Identity] >= group.Count || destExport[record.Identity] >= group.Count {
			exported++
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		if destFate.DropProcessor == "" && (logRecordInExport(destRecords, current) || logRecordInExport(destRecords, match) || logRecordInExport(destRecords, record)) {
			exported++
			if current.Identity != record.Identity || match.Identity != record.Identity || fate.Deduped || destFate.Deduped {
				destRewritten = true
				if destFate.Seen {
					destRewriters = append(destRewriters, destFate.Rewriters...)
					if destFate.Current.Identity != "" {
						destCurrent = destFate.Current
					}
				} else if fate.Seen {
					destCurrent = match
				}
				rewrittenCurrent := destCurrent
				if rewrittenCurrent.Identity == "" {
					if survivor, ok := logDedupSurvivor(destRecords, record); ok {
						rewrittenCurrent = survivor
					} else {
						rewrittenCurrent = current
					}
				}
				destCurrent = rewrittenCurrent
				destResult = destRewrittenResult(destName, record, rewrittenCurrent, fate, destFate, destFates[destName], group)
			}
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		if destExport[current.Identity] > 0 || destExport[match.Identity] > 0 || destExport[record.Identity] > 0 {
			dropped++
			destResult = DestResult{
				Pipeline: destName,
				Result:   ResultPartial,
				Detail:   indistinguishableDetail(),
			}
			lastDrop = destResult
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		dropped++
		dest, _ := pipe.Routing.DestByName(destName)
		destPipe := &config.Pipeline{Name: dest.Name, Signal: config.SignalLogs, Processors: dest.Processors, Raw: pipe.Raw}
		attr := attributeLog(match, group, destPipe, destPrefix[dest.Name], destLogResult(full, destName), scan, destFate, destFates[destName])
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
			dropped--
			exported++
			destRewritten = true
			destRewriters = append(destRewriters, destFate.Rewriters...)
			if destFate.Current.Identity != "" {
				destCurrent = destFate.Current
			}
			destResult.Result = ResultRewritten
			lastDrop = DestResult{}
			out.Destinations = append(out.Destinations, destResult)
			continue
		}
		lastDrop = destResult
		out.Destinations = append(out.Destinations, destResult)
	}
	switch {
	case exported > 0 && dropped == 0:
		if len(fate.Rewriters) > 0 || destRewritten {
			rewritten := rewrittenOrExported(record, match, group, fate, fates)
			if destRewritten {
				rewritten = rewrittenFromDestinations(record, match, destCurrent, group, fate, destRewriters, destFates)
			}
			rewritten.Destinations = out.Destinations
			if out.Indistinguishable {
				rewritten.Indistinguishable = true
				rewritten.Detail = withIndistinguishable(true, rewritten.Detail)
			}
			return rewritten
		}
		out.Result = ResultExported
		if out.Indistinguishable {
			out.Detail = indistinguishableDetail()
		}
	case exported == 0 && dropped > 0:
		out.Result = lastDrop.Result
		if out.Result == "" {
			out.Result = ResultDropped
		}
		out.Processor = lastDrop.Processor
		out.Cause = lastDrop.Cause
		out.Condition = lastDrop.Condition
		out.Policy = lastDrop.Policy
		out.Detail = lastDrop.Detail
		if out.Indistinguishable && out.Detail == "" {
			out.Detail = indistinguishableDetail()
		}
	default:
		out.Result = ResultPartial
		out.Detail = withIndistinguishable(out.Indistinguishable, "a destination exported this log record and another destination dropped it")
	}
	return out
}

func destFateFor(match capture.LogRecord, destName string, destFates map[string][]logFate, destSeen map[string]int) logFate {
	fates := destFates[destName]
	if len(fates) == 0 {
		return logFate{}
	}
	key := destName + "\x00" + match.Identity
	n := destSeen[key]
	destSeen[key]++
	found := 0
	for _, fate := range fates {
		if fate.Capture.Identity != match.Identity {
			continue
		}
		if found == n {
			return fate
		}
		found++
	}
	// An input-pipeline log_dedup survivor remints the timestamp on each
	// replay, so the dest fate is paired by the fields that survivor kept.
	// Identical originals that collapsed to the same survivor share that
	// dest fate. The command does not invent a log identity.
	for _, fate := range fates {
		if !fate.Seen {
			continue
		}
		if logDedupSurvivorMatch(match, fate.Capture) {
			return fate
		}
		if fate.Current.Body != "" && logDedupSurvivorMatch(match, fate.Current) {
			return fate
		}
	}
	return logFate{}
}

func destLogResult(full *collector.Result, destName string) *collector.Result {
	if full == nil {
		return &collector.Result{}
	}
	return &collector.Result{
		ExportedLogs:           pipelineLogExport(full, destName),
		ExportedLogsByPipeline: full.ExportedLogsByPipeline,
		Logs:                   full.Logs,
		HTTPStatus:             full.HTTPStatus,
		HTTPBody:               full.HTTPBody,
		Refused:                full.Refused,
	}
}

func destRewrittenResult(destName string, record, current capture.LogRecord, inputFate, destFate logFate, destFates []logFate, group logGroup) DestResult {
	processors := append([]string{}, inputFate.Rewriters...)
	processors = append(processors, destFate.Rewriters...)
	out := DestResult{
		Pipeline:  destName,
		Result:    ResultRewritten,
		Processor: rewriteProcessors(processors),
		Cause:     CauseRewrite,
		Detail:    rewrittenDetail(record, current),
	}
	if out.Processor == "" {
		out.Processor = rewriteProcessors(destFate.Rewriters)
	}
	if destFate.Ambiguous {
		out.Cause = CauseUnknown
		out.Detail = withIndistinguishable(true, "these log records cannot be told apart")
		return out
	}
	if countFinalIdentity(destFates, current.Identity) > 1 || group.Count > 1 {
		out.Detail = withIndistinguishable(true, out.Detail)
	}
	return out
}

func rewrittenFromDestinations(record, match, destCurrent capture.LogRecord, group logGroup, fate logFate, destRewriters []string, destFates map[string][]logFate) LogResult {
	current := destCurrent
	if current.Identity == "" {
		current = match
	}
	out := rewrittenOrExported(record, current, group, fate, nil)
	processors := append([]string{}, fate.Rewriters...)
	processors = append(processors, destRewriters...)
	out.Result = ResultRewritten
	out.Processor = rewriteProcessors(processors)
	out.Cause = CauseRewrite
	out.Detail = rewrittenDetail(record, current)
	for _, fates := range destFates {
		if countFinalIdentity(fates, current.Identity) > 1 {
			out.Indistinguishable = true
		}
	}
	if group.Count > 1 {
		out.Indistinguishable = true
	}
	out.Detail = withIndistinguishable(out.Indistinguishable, out.Detail)
	return out
}

func receivingLogPipelines(record capture.LogRecord, routing *config.Routing, routed *collector.Result) []string {
	if routed == nil || routing == nil {
		return nil
	}
	var names []string
	for _, dest := range routing.Destinations {
		exported := pipelineLogExport(routed, dest.Name)
		if countLogs(exported)[record.Identity] > 0 || logRecordInExport(exported, record) {
			names = append(names, dest.Name)
		}
	}
	return names
}

func destProcessors(pipe *config.Pipeline, destName string) []string {
	if pipe == nil || pipe.Routing == nil {
		return nil
	}
	dest, ok := pipe.Routing.DestByName(destName)
	if !ok {
		return nil
	}
	return dest.Processors
}

func exportedLogRecord(run *collector.Result, record capture.LogRecord) bool {
	if run == nil {
		return false
	}
	if run.ExportedLogsByPipeline != nil {
		for _, records := range run.ExportedLogsByPipeline {
			if logRecordInExport(records, record) {
				return true
			}
		}
		return false
	}
	return logRecordInExport(run.ExportedLogs, record)
}

func rewrittenOrExported(record, match capture.LogRecord, group logGroup, fate logFate, fates []logFate) LogResult {
	out := LogResult{
		Body:              record.Body,
		TimeUnixNano:      record.TimeUnixNano,
		TraceID:           record.TraceID,
		SpanID:            record.SpanID,
		Indistinguishable: group.Count > 1,
	}
	if fate.Seen && len(fate.Rewriters) > 0 && (match.Identity != record.Identity || fate.Deduped) {
		out.Result = ResultRewritten
		out.Processor = rewriteProcessors(fate.Rewriters)
		out.Cause = CauseRewrite
		out.Detail = rewrittenDetail(record, match)
		if countFinalIdentity(fates, match.Identity) > 1 {
			out.Indistinguishable = true
		}
		out.Detail = withIndistinguishable(out.Indistinguishable, out.Detail)
		return out
	}
	out.Result = ResultExported
	if out.Indistinguishable {
		out.Detail = indistinguishableDetail()
	}
	return out
}

func pipelineLogExport(run *collector.Result, name string) []capture.LogRecord {
	if run == nil || run.ExportedLogsByPipeline == nil {
		return nil
	}
	return run.ExportedLogsByPipeline[name]
}

func exportedLogCount(run *collector.Result, identity string) int {
	if run == nil {
		return 0
	}
	if run.ExportedLogsByPipeline != nil {
		n := 0
		for _, records := range run.ExportedLogsByPipeline {
			n += countLogs(records)[identity]
		}
		return n
	}
	return countLogs(run.ExportedLogs)[identity]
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
	if strings.Contains(detail, indistinguishableDetail()) {
		return detail
	}
	return detail + "; " + indistinguishableDetail()
}
