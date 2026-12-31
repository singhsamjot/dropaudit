package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayKeepsProcessorsAndReplacesEnds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      grpc:
processors:
  filter/health:
    error_mode: ignore
    traces:
      span:
        - 'attributes["http.route"] == "/health"'
  tail_sampling:
    decision_wait: 1s
    policies:
      - name: errors
        type: status_code
        status_code:
          status_codes: [ERROR]
exporters:
  otlp:
    endpoint: backend:4317
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [filter/health, tail_sampling]
      exporters: [otlp]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(pipe.Processors) != 2 {
		t.Fatalf("processors = %v", pipe.Processors)
	}
	out, err := pipe.Replay(1, "127.0.0.1:4318", "/tmp/out.json")
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "filter/health") {
		t.Fatalf("replay dropped the filter:\n%s", text)
	}
	if strings.Contains(text, "tail_sampling") {
		t.Fatalf("replay kept a processor past the prefix:\n%s", text)
	}
	if strings.Contains(text, "backend:4317") {
		t.Fatalf("replay kept the original exporter:\n%s", text)
	}
	if !strings.Contains(text, "127.0.0.1:4318") {
		t.Fatalf("replay missing local receiver:\n%s", text)
	}
}

func TestRejectsConnectors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  forward:
processors:
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [forward]
    traces/out:
      receivers: [forward]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected connectors to be rejected")
	}
}
