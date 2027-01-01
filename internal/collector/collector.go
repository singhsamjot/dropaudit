package collector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/config"
	"github.com/singhsamjot/dropaudit/internal/pin"
)

// Binary is a pinned Collector Contrib executable.
type Binary struct {
	Path    string
	Version string
}

// Resolve finds the Collector binary and checks the pinned version.
func Resolve(explicit string) (*Binary, error) {
	path := explicit
	if path == "" {
		path = os.Getenv("DROPAUDIT_COLLECTOR")
	}
	if path == "" {
		found, err := exec.LookPath(pin.CollectorModule)
		if err != nil {
			return nil, fmt.Errorf("otelcol-contrib %s is required; set --collector or DROPAUDIT_COLLECTOR", pin.CollectorVersion)
		}
		path = found
	}
	cmd := exec.Command(path, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s --version: %w\n%s", path, err, out)
	}
	version := strings.TrimSpace(string(out))
	if !strings.Contains(version, pin.CollectorVersion) {
		return nil, fmt.Errorf("pinned Collector is %s %s; %s reported:\n%s", pin.CollectorModule, pin.CollectorVersion, path, version)
	}
	return &Binary{Path: path, Version: version}, nil
}

// Result is one Collector replay.
type Result struct {
	Exported                map[string]capture.Span
	ExportedSpans           []capture.Span
	ExportedByPipeline      map[string]map[string]capture.Span
	ExportedSpansByPipeline map[string][]capture.Span
	ExportedLogs            []capture.LogRecord
	ExportedLogsByPipeline  map[string][]capture.LogRecord
	Logs                    string
	HTTPStatus              []int
	HTTPBody                []string
	Refused                 bool
}

// RoutingPlan selects how many processors to keep on the input and destination pipelines.
type RoutingPlan struct {
	InputCount int
	DestCount  map[string]int
}

// Replay starts the Collector, posts the capture, and reads the file exporter.
func Replay(ctx context.Context, bin *Binary, pipe *config.Pipeline, processorCount int, docs [][]byte) (*Result, error) {
	if pipe.Routing != nil {
		return ReplayRouting(ctx, bin, pipe, RoutingPlan{
			InputCount: processorCount,
			DestCount:  pipe.Routing.FullDestCounts(),
		}, docs)
	}
	dir, err := os.MkdirTemp("", "dropaudit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	port, err := freePort()
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	exportPath := filepath.Join(dir, "export.json")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg, err := pipe.Replay(processorCount, endpoint, exportPath)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfgPath, cfg, 0o644); err != nil {
		return nil, err
	}
	return runCollector(ctx, bin, pipe, pipe.Processors[:processorCount], docs, dir, endpoint, cfgPath, map[string]string{pipe.Name: exportPath})
}

// ReplayRouting starts the Collector with the routing connector and reads each routed export.
func ReplayRouting(ctx context.Context, bin *Binary, pipe *config.Pipeline, plan RoutingPlan, docs [][]byte) (*Result, error) {
	if pipe.Routing == nil {
		return nil, fmt.Errorf("routing replay requires a routing connector")
	}
	dir, err := os.MkdirTemp("", "dropaudit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	port, err := freePort()
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg, exportPaths, err := pipe.ReplayRouting(plan.InputCount, plan.DestCount, endpoint, dir)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfgPath, cfg, 0o644); err != nil {
		return nil, err
	}
	return runCollector(ctx, bin, pipe, routingKeptProcessors(pipe, plan), docs, dir, endpoint, cfgPath, exportPaths)
}

func runCollector(ctx context.Context, bin *Binary, pipe *config.Pipeline, kept []string, docs [][]byte, dir, endpoint, cfgPath string, exportPaths map[string]string) (*Result, error) {
	_ = dir
	processorCount := len(kept)

	logPath := filepath.Join(dir, "collector.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin.Path, "--config", cfgPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, err
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = logFile.Close()
	}()

	if err := waitReady(ctx, endpoint, logPath, cmd); err != nil {
		logs, _ := os.ReadFile(logPath)
		return nil, fmt.Errorf("collector did not start: %w\n%s", err, logs)
	}
	if settle := memorySettle(pipe, processorCount); settle > 0 {
		timer := time.NewTimer(settle)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	result := &Result{Exported: map[string]capture.Span{}}
	client := &http.Client{Timeout: 15 * time.Second}
	path := "/v1/traces"
	if pipe.IsLogs() {
		path = "/v1/logs"
	}
	url := "http://" + endpoint + path
	for _, doc := range docs {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(doc))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("post capture: %w", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		result.HTTPStatus = append(result.HTTPStatus, resp.StatusCode)
		result.HTTPBody = append(result.HTTPBody, string(body))
		if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
			result.Refused = true
		}
	}

	wait := pipe.WaitFor(kept)
	if len(kept) == 0 || !processorsNeedHold(kept) {
		wait = 400 * time.Millisecond
	}
	timer := time.NewTimer(wait)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, ctx.Err()
	case <-timer.C:
	}

	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		waited = true
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		waited = true
	}
	_ = logFile.Close()

	logs, _ := os.ReadFile(logPath)
	result.Logs = string(logs)
	result.ExportedByPipeline = map[string]map[string]capture.Span{}
	result.ExportedSpansByPipeline = map[string][]capture.Span{}
	result.ExportedLogsByPipeline = map[string][]capture.LogRecord{}
	for pipeline, exportPath := range exportPaths {
		exported := map[string]capture.Span{}
		var exportedSpans []capture.Span
		if raw, err := os.ReadFile(exportPath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			if pipe.IsLogs() {
				records, err := capture.LogsInExport(raw)
				if err != nil {
					return nil, err
				}
				result.ExportedLogs = append(result.ExportedLogs, records...)
				result.ExportedLogsByPipeline[pipeline] = records
			} else {
				spans, err := spansFromExport(raw)
				if err != nil {
					return nil, err
				}
				exportedSpans = spans
				for _, span := range spans {
					key := span.TraceID + "/" + span.SpanID
					exported[key] = span
				}
			}
		} else if pipe.IsLogs() {
			result.ExportedLogsByPipeline[pipeline] = nil
		}
		result.ExportedByPipeline[pipeline] = exported
		if !pipe.IsLogs() {
			result.ExportedSpansByPipeline[pipeline] = exportedSpans
		}
	}
	if !pipe.IsLogs() {
		mergeRoutingFanout(pipe, result)
		for _, spans := range pipelineSpanLists(pipe, result) {
			result.ExportedSpans = append(result.ExportedSpans, spans...)
			for _, span := range spans {
				key := span.TraceID + "/" + span.SpanID
				result.Exported[key] = span
			}
		}
	}
	return result, nil
}

func mergeRoutingFanout(pipe *config.Pipeline, result *Result) {
	if pipe == nil || pipe.Routing == nil || result == nil {
		return
	}
	for _, dest := range pipe.Routing.Destinations {
		if len(dest.Exporters) <= 1 {
			continue
		}
		merged := map[string]capture.Span{}
		var mergedSpans []capture.Span
		for _, exportName := range dest.ExportNames() {
			for _, span := range result.ExportedSpansByPipeline[exportName] {
				key := span.TraceID + "/" + span.SpanID
				merged[key] = span
				mergedSpans = appendUniqueSpan(mergedSpans, span)
			}
		}
		result.ExportedByPipeline[dest.Name] = merged
		result.ExportedSpansByPipeline[dest.Name] = mergedSpans
	}
}

func pipelineSpanLists(pipe *config.Pipeline, result *Result) [][]capture.Span {
	if pipe != nil && pipe.Routing != nil {
		out := make([][]capture.Span, 0, len(pipe.Routing.Destinations))
		for _, dest := range pipe.Routing.Destinations {
			out = append(out, result.ExportedSpansByPipeline[dest.Name])
		}
		return out
	}
	if result == nil {
		return nil
	}
	if pipe != nil {
		return [][]capture.Span{result.ExportedSpansByPipeline[pipe.Name]}
	}
	out := make([][]capture.Span, 0, len(result.ExportedSpansByPipeline))
	for _, spans := range result.ExportedSpansByPipeline {
		out = append(out, spans)
	}
	return out
}

func appendUniqueSpan(spans []capture.Span, span capture.Span) []capture.Span {
	for _, existing := range spans {
		if existing.TraceID == span.TraceID && existing.SpanID == span.SpanID && existing.Name == span.Name {
			return spans
		}
	}
	return append(spans, span)
}

func memorySettle(pipe *config.Pipeline, n int) time.Duration {
	var wait time.Duration
	processors, _ := pipe.Raw["processors"].(map[string]any)
	ids := pipe.AllProcessors()
	if n > len(ids) {
		n = len(ids)
	}
	if n < 0 {
		n = 0
	}
	for _, id := range ids[:n] {
		if config.ComponentType(id) != "memory_limiter" {
			continue
		}
		interval := 200 * time.Millisecond
		if cfg, _ := processors[id].(map[string]any); cfg != nil {
			if parsed, ok := parseCheckInterval(cfg["check_interval"]); ok {
				interval = parsed
			}
		}
		if interval*2 > wait {
			wait = interval * 2
		}
	}
	return wait
}

func parseCheckInterval(v any) (time.Duration, bool) {
	switch t := v.(type) {
	case string:
		d, err := time.ParseDuration(t)
		return d, err == nil
	default:
		return 0, false
	}
}

func processorsNeedHold(ids []string) bool {
	for _, id := range ids {
		switch config.ComponentType(id) {
		case "tail_sampling", "groupbytrace", "log_dedup", "logdedup":
			return true
		}
	}
	return false
}

func routingKeptProcessors(pipe *config.Pipeline, plan RoutingPlan) []string {
	if pipe.Routing == nil {
		return nil
	}
	inputCount := plan.InputCount
	if inputCount < 0 {
		inputCount = 0
	}
	if inputCount > len(pipe.Routing.InputProcessors) {
		inputCount = len(pipe.Routing.InputProcessors)
	}
	kept := append([]string(nil), pipe.Routing.InputProcessors[:inputCount]...)
	for _, dest := range pipe.Routing.Destinations {
		n := len(dest.Processors)
		if plan.DestCount != nil {
			if specified, ok := plan.DestCount[dest.Name]; ok {
				n = specified
			}
		}
		if n < 0 {
			n = 0
		}
		if n > len(dest.Processors) {
			n = len(dest.Processors)
		}
		kept = append(kept, dest.Processors[:n]...)
	}
	return kept
}

func spansFromExport(raw []byte) ([]capture.Span, error) {
	return capture.SpansFromExport(raw)
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func waitReady(ctx context.Context, endpoint, logPath string, cmd *exec.Cmd) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			return fmt.Errorf("collector exited during startup")
		}
		conn, err := net.DialTimeout("tcp", endpoint, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	logs, _ := os.ReadFile(logPath)
	return fmt.Errorf("timed out waiting for %s\n%s", endpoint, logs)
}
