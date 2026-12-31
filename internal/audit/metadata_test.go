package audit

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
	"testing"
	"time"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"gopkg.in/yaml.v3"
)

func TestPinnedCollectorMetadataRouteDependsOnHeaderAndIncludeMetadata(t *testing.T) {
	bin := requireCollector(t)
	capturePath := filepath.Join("..", "..", "fixtures", "health-filter", "capture.json")
	includeCfg := filepath.Join("..", "..", "fixtures", "route-metadata-include", "collector.yaml")
	plainCfg := filepath.Join("..", "..", "fixtures", "route-metadata", "collector.yaml")

	withHeader := replayPinnedRoute(t, bin.Path, includeCfg, capturePath, "X-Tenant: acme")
	assertRouteExports(t, withHeader, []string{"1111111111111111", "2222222222222222"}, nil)
	if !strings.Contains(withHeader.Logs, `"condition matched":true`) {
		t.Fatalf("include_metadata with X-Tenant did not log a matched route:\n%s", withHeader.Logs)
	}

	plainWithHeader := replayPinnedRoute(t, bin.Path, plainCfg, capturePath, "X-Tenant: acme")
	assertRouteExports(t, plainWithHeader, nil, []string{"1111111111111111", "2222222222222222"})
	if !strings.Contains(plainWithHeader.Logs, `"condition matched":false`) {
		t.Fatalf("receiver without include_metadata did not log an unmatched route:\n%s", plainWithHeader.Logs)
	}

	includeNoHeader := replayPinnedRoute(t, bin.Path, includeCfg, capturePath, "")
	assertRouteExports(t, includeNoHeader, nil, []string{"1111111111111111", "2222222222222222"})
}

func TestMetadataRouteIsRefusedInsteadOfNamed(t *testing.T) {
	bin := requireCollector(t)
	for _, name := range []string{"route-metadata-include", "route-metadata"} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join("..", "..", "fixtures", name)
			_, err := Run(context.Background(), Options{
				ConfigPath:  filepath.Join(root, "collector.yaml"),
				CapturePath: filepath.Join(root, "capture.json"),
				Collector:   bin,
			})
			if err == nil {
				t.Fatal("expected the metadata route to be refused")
			}
			if !strings.Contains(err.Error(), "request metadata") {
				t.Fatalf("error = %v", err)
			}
			if strings.Contains(err.Error(), "traces/other") || strings.Contains(err.Error(), "traces/acme") {
				t.Fatalf("refusal named a destination: %v", err)
			}
		})
	}
}

func TestSpanAttributeRouteStaysUnchanged(t *testing.T) {
	report := runFixture(t, "route-default", nil)
	got := bySpan(report)
	health := got["1111111111111111"]
	if health.Result != ResultExported {
		t.Fatalf("matched span = %+v", health)
	}
	if destByName(health, "traces/health").Result != ResultExported {
		t.Fatalf("matched destinations = %+v", health.Destinations)
	}
	cart := got["2222222222222222"]
	if cart.Result != ResultExported {
		t.Fatalf("default-pipeline span = %+v", cart)
	}
	if destByName(cart, "traces/other").Result != ResultExported {
		t.Fatalf("default destinations = %+v", cart.Destinations)
	}
}

type pinnedRouteResult struct {
	Acme  map[string]capture.Span
	Other map[string]capture.Span
	Logs  string
}

func replayPinnedRoute(t *testing.T, binPath, configPath, capturePath, header string) pinnedRouteResult {
	t.Helper()
	dir := t.TempDir()
	port := freeTestPort(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	acmePath := filepath.Join(dir, "acme.json")
	otherPath := filepath.Join(dir, "other.json")
	cfgPath := filepath.Join(dir, "collector.yaml")
	cfg, err := rewritePinnedRouteConfig(configPath, endpoint, acmePath, otherPath)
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
	payload, err := os.ReadFile(capturePath)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+endpoint+"/v1/traces", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		name, value, ok := strings.Cut(header, ":")
		if !ok {
			t.Fatalf("header %q is missing a value", header)
		}
		req.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("collector status %d", resp.StatusCode)
	}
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
	return pinnedRouteResult{
		Acme:  spansFromFile(t, acmePath),
		Other: spansFromFile(t, otherPath),
		Logs:  string(logs),
	}
}

func rewritePinnedRouteConfig(path, endpoint, acmePath, otherPath string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	receivers, _ := root["receivers"].(map[string]any)
	otlp, _ := receivers["otlp"].(map[string]any)
	protocols, _ := otlp["protocols"].(map[string]any)
	httpCfg, _ := protocols["http"].(map[string]any)
	if httpCfg == nil {
		httpCfg = map[string]any{}
	}
	httpCfg["endpoint"] = endpoint
	protocols["http"] = httpCfg
	root["exporters"] = map[string]any{
		"file/acme": map[string]any{
			"path":           acmePath,
			"flush_interval": "200ms",
		},
		"file/other": map[string]any{
			"path":           otherPath,
			"flush_interval": "200ms",
		},
	}
	service, _ := root["service"].(map[string]any)
	pipelines, _ := service["pipelines"].(map[string]any)
	if acme, _ := pipelines["traces/acme"].(map[string]any); acme != nil {
		acme["exporters"] = []any{"file/acme"}
	}
	if other, _ := pipelines["traces/other"].(map[string]any); other != nil {
		other["exporters"] = []any{"file/other"}
	}
	service["telemetry"] = map[string]any{
		"logs": map[string]any{
			"level":    "debug",
			"encoding": "json",
		},
	}
	root["service"] = service
	return yaml.Marshal(root)
}

func spansFromFile(t *testing.T, path string) map[string]capture.Span {
	t.Helper()
	out := map[string]capture.Span{}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out
		}
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out
	}
	_, spans, err := capture.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, span := range spans {
		out[span.SpanID] = span
	}
	return out
}

func assertRouteExports(t *testing.T, got pinnedRouteResult, acme, other []string) {
	t.Helper()
	if len(got.Acme) != len(acme) {
		t.Fatalf("acme export = %v, want %v", spanIDs(got.Acme), acme)
	}
	for _, id := range acme {
		if _, ok := got.Acme[id]; !ok {
			t.Fatalf("acme export missing %s: %v", id, spanIDs(got.Acme))
		}
	}
	if len(got.Other) != len(other) {
		t.Fatalf("other export = %v, want %v", spanIDs(got.Other), other)
	}
	for _, id := range other {
		if _, ok := got.Other[id]; !ok {
			t.Fatalf("other export missing %s: %v", id, spanIDs(got.Other))
		}
	}
}

func spanIDs(spans map[string]capture.Span) []string {
	out := make([]string, 0, len(spans))
	for id := range spans {
		out = append(out, id)
	}
	return out
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitTestReady(endpoint, logPath string, cmd *exec.Cmd) error {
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
		time.Sleep(100 * time.Millisecond)
	}
	logs, _ := os.ReadFile(logPath)
	return fmt.Errorf("timed out waiting for %s\n%s", endpoint, logs)
}
