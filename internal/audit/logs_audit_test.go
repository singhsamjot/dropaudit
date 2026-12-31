package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"gopkg.in/yaml.v3"
)

func TestLogsHealthFilterDropsOnlyTheHealthLog(t *testing.T) {
	report := runFixture(t, "logs-health-filter", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	health := logByBody(report, "health check")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health log = %+v", health)
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	if health.Indistinguishable {
		t.Fatal("the single health log was reported as indistinguishable")
	}
	if logByBody(report, "cart ok").Result != ResultExported {
		t.Fatalf("cart log = %+v", logByBody(report, "cart ok"))
	}
	if logByBody(report, "payment failed").Result != ResultExported {
		t.Fatalf("payment log = %+v", logByBody(report, "payment failed"))
	}
}

func TestIdenticalHealthLogsCannotBeToldApart(t *testing.T) {
	report := runFixture(t, "logs-identical-health", nil)
	var health []LogResult
	for _, record := range report.Logs {
		if record.Body == "health check" {
			health = append(health, record)
		}
	}
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", report.Logs)
	}
	for _, record := range health {
		if record.Result != ResultDropped || record.Processor != "filter/health" {
			t.Fatalf("health log = %+v", record)
		}
		if !record.Indistinguishable {
			t.Fatalf("identical health log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical health log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
	}
	if logByBody(report, "cart ok").Result != ResultExported {
		t.Fatalf("cart log = %+v", logByBody(report, "cart ok"))
	}
}

func TestDistinctSpanIDsMakeHealthLogsDistinguishable(t *testing.T) {
	report := runFixture(t, "logs-distinct-span-ids", nil)
	got := map[string]LogResult{}
	for _, record := range report.Logs {
		if record.SpanID != "" {
			got[record.SpanID] = record
		}
	}
	for _, id := range []string{"1111111111111111", "2222222222222222"} {
		record := got[id]
		if record.Result != ResultDropped || record.Processor != "filter/health" {
			t.Fatalf("span %s log = %+v", id, record)
		}
		if record.Indistinguishable {
			t.Fatalf("span %s log was reported as indistinguishable: %+v", id, record)
		}
		if record.Condition != `attributes["http.route"] == "/health"` {
			t.Fatalf("span %s condition = %q", id, record.Condition)
		}
	}
	if logByBody(report, "cart ok").Result != ResultExported {
		t.Fatalf("cart log = %+v", logByBody(report, "cart ok"))
	}
}

func TestLogsCaptureAgainstTracesConfigIsRefused(t *testing.T) {
	bin := requireCollector(t)
	_, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join("..", "..", "fixtures", "health-filter", "collector.yaml"),
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-capture", "capture.json"),
		Collector:   bin,
	})
	if err == nil {
		t.Fatal("expected a logs capture against a traces config to be refused")
	}
	if !strings.Contains(err.Error(), "signal does not match") {
		t.Fatalf("error = %v", err)
	}
}

func TestTracesCaptureAgainstLogsConfigIsRefused(t *testing.T) {
	bin := requireCollector(t)
	_, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join("..", "..", "fixtures", "logs-health-filter", "collector.yaml"),
		CapturePath: filepath.Join("..", "..", "fixtures", "health-filter", "capture.json"),
		Collector:   bin,
	})
	if err == nil {
		t.Fatal("expected a traces capture against a logs config to be refused")
	}
	if !strings.Contains(err.Error(), "signal does not match") {
		t.Fatalf("error = %v", err)
	}
}

func TestLogsRoutingIsRefused(t *testing.T) {
	bin := requireCollector(t)
	_, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join("..", "..", "fixtures", "logs-routing", "collector.yaml"),
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-routing", "capture.json"),
		Collector:   bin,
	})
	if err == nil {
		t.Fatal("expected logs routing to be refused")
	}
	if !strings.Contains(err.Error(), "logs routing") {
		t.Fatalf("error = %v", err)
	}
}

func TestPinnedCollectorLogsFilterAndIdentity(t *testing.T) {
	bin := requireCollector(t)
	health := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-health-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-health-filter", "capture.json"))
	if health.Status != 200 {
		t.Fatalf("health-filter status %d", health.Status)
	}
	if logBodies(health.Exported)["health check"] != 0 {
		t.Fatalf("health log was exported: %v", logBodies(health.Exported))
	}
	if logBodies(health.Exported)["cart ok"] != 1 || logBodies(health.Exported)["payment failed"] != 1 {
		t.Fatalf("exported logs = %v", logBodies(health.Exported))
	}
	if !healthConditionNamed(health.Hits, "health check", `attributes["http.route"] == "/health"`) {
		t.Fatalf("Collector did not name the health condition:\n%s", health.Logs)
	}

	identical := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-identical-health", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-identical-health", "capture.json"))
	if logBodies(identical.Exported)["health check"] != 0 || logBodies(identical.Exported)["cart ok"] != 1 {
		t.Fatalf("identical export = %v", logBodies(identical.Exported))
	}
	matched := matchedHealthContexts(identical.Hits)
	if len(matched) != 2 {
		t.Fatalf("identical health debug contexts = %d", len(matched))
	}
	if matched[0] != matched[1] {
		t.Fatalf("identical health debug contexts differed:\n%s\n%s", matched[0], matched[1])
	}

	distinct := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-distinct-span-ids", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-distinct-span-ids", "capture.json"))
	if logBodies(distinct.Exported)["health check"] != 0 {
		t.Fatalf("distinct-span health logs were exported: %v", logBodies(distinct.Exported))
	}
	spans := matchedHealthSpans(distinct.Hits)
	if !spans["1111111111111111"] || !spans["2222222222222222"] {
		t.Fatalf("distinct span ids missing from debug contexts: %v", spans)
	}

	prefix := replayPinnedLogsPrefix(t, bin.Path, 0)
	if logBodies(prefix.Exported)["health check"] != 1 {
		t.Fatalf("prefix with no processors did not export the health log: %v", logBodies(prefix.Exported))
	}
}

func TestPinnedCollectorLogsPostedToTracesExportsNothing(t *testing.T) {
	bin := requireCollector(t)
	payload, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "logs-capture", "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := replayPinnedPath(t, bin.Path, "traces", "/v1/traces", payload)
	if got.Status != 200 {
		t.Fatalf("status %d", got.Status)
	}
	if len(bytes.TrimSpace([]byte(got.Export))) != 0 {
		t.Fatalf("traces export was not empty: %s", got.Export)
	}
}

func logByBody(report *Report, body string) LogResult {
	for _, record := range report.Logs {
		if record.Body == body {
			return record
		}
	}
	return LogResult{}
}

type pinnedLogsResult struct {
	Status   int
	Export   string
	Exported []capture.LogRecord
	Logs     string
	Hits     []map[string]any
}

func replayPinnedLogs(t *testing.T, binPath, configPath, capturePath string) pinnedLogsResult {
	t.Helper()
	payload, err := os.ReadFile(capturePath)
	if err != nil {
		t.Fatal(err)
	}
	return replayPinnedLogsConfig(t, binPath, configPath, "/v1/logs", payload, true)
}

func replayPinnedLogsPrefix(t *testing.T, binPath string, processors int) pinnedLogsResult {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  filter/health:
    error_mode: ignore
    logs:
      log_record:
        - 'attributes["http.route"] == "/health"'
exporters:
  debug:
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [filter/health]
      exporters: [debug]
`
	if processors == 0 {
		body = `
receivers:
  otlp:
    protocols:
      http:
exporters:
  debug:
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
`
	}
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "logs-health-filter", "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	return replayPinnedLogsConfig(t, binPath, cfg, "/v1/logs", payload, false)
}

func replayPinnedPath(t *testing.T, binPath, pipeline, path string, payload []byte) pinnedLogsResult {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := fmt.Sprintf(`
receivers:
  otlp:
    protocols:
      http:
exporters:
  debug:
service:
  pipelines:
    %s:
      receivers: [otlp]
      exporters: [debug]
`, pipeline)
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return replayPinnedLogsConfig(t, binPath, cfg, path, payload, false)
}

func replayPinnedLogsConfig(t *testing.T, binPath, configPath, path string, payload []byte, keepProcessors bool) pinnedLogsResult {
	t.Helper()
	dir := t.TempDir()
	port := freeTestPort(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	exportPath := filepath.Join(dir, "export.json")
	cfgPath := filepath.Join(dir, "collector.yaml")
	cfg, err := rewritePinnedLogsConfig(configPath, endpoint, exportPath, keepProcessors)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "collector.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binPath, "--config", cfgPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = logFile.Close()
	}()
	if err := waitTestReady(endpoint, logPath, cmd); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+endpoint+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	time.Sleep(500 * time.Millisecond)
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	cmd.Process = nil
	_ = logFile.Close()
	logs, _ := os.ReadFile(logPath)
	export, _ := os.ReadFile(exportPath)
	var records []capture.LogRecord
	if len(bytes.TrimSpace(export)) > 0 {
		records, err = capture.LogsInExport(export)
		if err != nil && path == "/v1/logs" {
			t.Fatal(err)
		}
	}
	return pinnedLogsResult{
		Status:   resp.StatusCode,
		Export:   string(export),
		Exported: records,
		Logs:     string(logs),
		Hits:     conditionHits(string(logs)),
	}
}

func rewritePinnedLogsConfig(path, endpoint, exportPath string, keepProcessors bool) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	root["receivers"] = map[string]any{
		"otlp": map[string]any{
			"protocols": map[string]any{
				"http": map[string]any{
					"endpoint": endpoint,
				},
			},
		},
	}
	root["exporters"] = map[string]any{
		"file": map[string]any{
			"path":           exportPath,
			"flush_interval": "200ms",
		},
	}
	service, _ := root["service"].(map[string]any)
	if service == nil {
		service = map[string]any{}
	}
	pipelines, _ := service["pipelines"].(map[string]any)
	for name, item := range pipelines {
		pipe, _ := item.(map[string]any)
		if pipe == nil {
			continue
		}
		pipe["receivers"] = []any{"otlp"}
		pipe["exporters"] = []any{"file"}
		if !keepProcessors {
			pipe["processors"] = []any{}
		}
		pipelines[name] = pipe
	}
	service["pipelines"] = pipelines
	service["telemetry"] = map[string]any{
		"logs": map[string]any{
			"level":    "debug",
			"encoding": "json",
		},
	}
	root["service"] = service
	return yaml.Marshal(root)
}

func conditionHits(logs string) []map[string]any {
	var hits []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' {
			continue
		}
		var row map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&row); err != nil {
			continue
		}
		if row["msg"] == "condition evaluation result" {
			hits = append(hits, row)
		}
	}
	return hits
}

func logBodies(records []capture.LogRecord) map[string]int {
	out := map[string]int{}
	for _, record := range records {
		out[record.Body]++
	}
	return out
}

func healthConditionNamed(hits []map[string]any, body, condition string) bool {
	for _, hit := range hits {
		if hit["match"] != true {
			continue
		}
		if hit["condition"] != condition {
			continue
		}
		ctx, _ := hit["TransformContext"].(map[string]any)
		record, _ := ctx["log_record"].(map[string]any)
		if record["body"] == body {
			return true
		}
	}
	return false
}

func matchedHealthContexts(hits []map[string]any) []string {
	var out []string
	for _, hit := range hits {
		if hit["match"] != true {
			continue
		}
		ctx, _ := hit["TransformContext"].(map[string]any)
		record, _ := ctx["log_record"].(map[string]any)
		if record["body"] != "health check" {
			continue
		}
		raw, _ := json.Marshal(record)
		out = append(out, string(raw))
	}
	return out
}

func matchedHealthSpans(hits []map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, hit := range hits {
		if hit["match"] != true {
			continue
		}
		ctx, _ := hit["TransformContext"].(map[string]any)
		record, _ := ctx["log_record"].(map[string]any)
		if record["body"] != "health check" {
			continue
		}
		if span, ok := record["span_id"].(string); ok {
			out[span] = true
		}
	}
	return out
}
