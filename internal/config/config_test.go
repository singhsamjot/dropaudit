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

func TestAcceptsOneTracesRoutingConnector(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    default_pipelines: [traces/other]
    table:
      - condition: span.attributes["http.route"] == "/health"
        pipelines: [traces/health]
processors:
  filter/health:
    error_mode: ignore
    traces:
      span:
        - 'attributes["http.route"] == "/health"'
exporters:
  debug:
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    traces/health:
      receivers: [routing]
      processors: [filter/health]
      exporters: [debug]
    traces/other:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if pipe.Routing == nil || pipe.Routing.Connector != "routing" {
		t.Fatalf("routing = %+v", pipe.Routing)
	}
	if pipe.Routing.Input != "traces/in" {
		t.Fatalf("input = %s", pipe.Routing.Input)
	}
	if len(pipe.Routing.Destinations) != 2 {
		t.Fatalf("destinations = %+v", pipe.Routing.Destinations)
	}
	out, paths, err := pipe.ReplayRouting(0, pipe.Routing.FullDestCounts(), "127.0.0.1:4318", dir)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "routing") {
		t.Fatalf("replay dropped the routing connector:\n%s", text)
	}
	if strings.Contains(text, "verbosity: basic") || strings.Contains(text, "exporters: [debug]") {
		t.Fatalf("replay kept the original exporter:\n%s", text)
	}
	if paths["traces/health"] == "" || paths["traces/other"] == "" {
		t.Fatalf("export paths = %v", paths)
	}
}

func TestAcceptsRoutingCopyAndSeveralPipelines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    default_pipelines: [traces/other, traces/archive]
    table:
      - condition: resource.attributes["env"] == "prod"
        action: copy
        pipelines: [traces/prod]
      - condition: span.attributes["http.duration_ms"] > 1000
        pipelines: [traces/high-latency, traces/archive]
processors:
exporters:
  debug:
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    traces/prod:
      receivers: [routing]
      exporters: [debug]
    traces/high-latency:
      receivers: [routing]
      exporters: [debug]
    traces/other:
      receivers: [routing]
      exporters: [debug]
    traces/archive:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if pipe.Routing == nil || pipe.Routing.Connector != "routing" {
		t.Fatalf("routing = %+v", pipe.Routing)
	}
	if len(pipe.Routing.DefaultPipelines) != 2 {
		t.Fatalf("default_pipelines = %v", pipe.Routing.DefaultPipelines)
	}
	if len(pipe.Routing.Destinations) != 4 {
		t.Fatalf("destinations = %+v", pipe.Routing.Destinations)
	}
}

func TestAcceptsSpanAttributeStatementRoute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
connectors:
  routing:
    default_pipelines: [traces/other]
    table:
      - statement: route() where span.attributes["http.route"] == "/health"
        pipelines: [traces/health]
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    traces/health:
      receivers: [routing]
      exporters: [debug]
    traces/other:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if pipe.Routing == nil || pipe.Routing.Connector != "routing" {
		t.Fatalf("routing = %+v", pipe.Routing)
	}
}

func TestRejectsRequestMetadataRoutes(t *testing.T) {
	cases := []struct {
		name string
		row  string
	}{
		{
			name: "client-metadata",
			row: `      - condition: otelcol.client.metadata["x-tenant"][0] == "acme"
        pipelines: [traces/acme]`,
		},
		{
			name: "grpc-metadata",
			row: `      - condition: otelcol.grpc.metadata["x-tenant"][0] == "acme"
        pipelines: [traces/acme]`,
		},
		{
			name: "statement-client-metadata",
			row: `      - statement: route() where otelcol.client.metadata["x-tenant"][0] == "acme"
        pipelines: [traces/acme]`,
		},
		{
			name: "request-index",
			row: `      - condition: request["X-Tenant"] == "acme"
        pipelines: [traces/acme]`,
		},
		{
			name: "request-context",
			row: `      - context: request
        condition: request["X-Tenant"] == "acme"
        pipelines: [traces/acme]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "collector.yaml")
			body := `
connectors:
  routing:
    default_pipelines: [traces/other]
    table:
` + tc.row + `
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    traces/acme:
      receivers: [routing]
      exporters: [debug]
    traces/other:
      receivers: [routing]
      exporters: [debug]
`
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected request-metadata route to be refused")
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

func TestRejectsUnsupportedRoutingShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "second-routing",
			body: `
connectors:
  routing:
    table:
      - condition: span.attributes["http.route"] == "/health"
        pipelines: [traces/health]
  routing/again:
    table:
      - condition: span.attributes["http.route"] == "/cart"
        pipelines: [traces/cart]
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    traces/health:
      receivers: [routing]
      exporters: [debug]
`,
		},
		{
			name: "logs-destination",
			body: `
connectors:
  routing:
    table:
      - condition: span.attributes["http.route"] == "/health"
        pipelines: [logs/health]
service:
  pipelines:
    traces/in:
      receivers: [otlp]
      exporters: [routing]
    logs/health:
      receivers: [routing]
      exporters: [debug]
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "collector.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("expected routing shape to be rejected")
			}
		})
	}
}
