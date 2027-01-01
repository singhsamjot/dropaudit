package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestGroupByTraceWaitUsesCollectorDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  groupbytrace:
  filter/health:
    error_mode: ignore
    traces:
      span:
        - 'attributes["http.route"] == "/health"'
exporters:
  debug:
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [groupbytrace, filter/health]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pipe.WaitFor(nil); got != 500*time.Millisecond {
		t.Fatalf("empty prefix wait = %s", got)
	}
	if got := pipe.WaitFor([]string{"filter/health"}); got != 500*time.Millisecond {
		t.Fatalf("filter prefix wait = %s", got)
	}
	if got := pipe.WaitFor([]string{"groupbytrace"}); got != 2*time.Second {
		t.Fatalf("default groupbytrace wait = %s", got)
	}
	if got := pipe.DecisionWait(); got != 2*time.Second {
		t.Fatalf("full pipeline wait = %s", got)
	}

	path = filepath.Join(dir, "short.yaml")
	short := `
processors:
  groupbytrace:
    wait_duration: 100ms
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [groupbytrace]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(short), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pipe.WaitFor([]string{"groupbytrace"}); got != 1100*time.Millisecond {
		t.Fatalf("short groupbytrace wait = %s", got)
	}

	path = filepath.Join(dir, "explicit.yaml")
	explicit := `
processors:
  groupbytrace:
    wait_duration: 1s
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [groupbytrace]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(explicit), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pipe.WaitFor([]string{"groupbytrace"}); got != 2*time.Second {
		t.Fatalf("explicit 1s groupbytrace wait = %s", got)
	}
}

func TestLogDedupWaitUsesCollectorDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  log_dedup:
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
      processors: [log_dedup, filter/health]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pipe.WaitFor(nil); got != 500*time.Millisecond {
		t.Fatalf("empty prefix wait = %s", got)
	}
	if got := pipe.WaitFor([]string{"filter/health"}); got != 500*time.Millisecond {
		t.Fatalf("filter prefix wait = %s", got)
	}
	if got := pipe.WaitFor([]string{"log_dedup"}); got != 11*time.Second {
		t.Fatalf("default log_dedup wait = %s", got)
	}
	if got := pipe.DecisionWait(); got != 11*time.Second {
		t.Fatalf("full pipeline wait = %s", got)
	}

	path = filepath.Join(dir, "short.yaml")
	short := `
processors:
  log_dedup:
    interval: 1s
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [log_dedup]
      exporters: [debug]
`
	if err := os.WriteFile(path, []byte(short), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := pipe.WaitFor([]string{"log_dedup"}); got != 2*time.Second {
		t.Fatalf("short log_dedup wait = %s", got)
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

func TestAcceptsTracesDestinationFanout(t *testing.T) {
	pipe, err := Load(filepath.Join("..", "..", "fixtures", "traces-route-dest-fanout", "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if pipe.Routing == nil || len(pipe.Routing.Destinations) != 2 {
		t.Fatalf("routing = %+v", pipe.Routing)
	}
	health, ok := pipe.Routing.DestByName("traces/health")
	if !ok {
		t.Fatalf("destinations = %+v", pipe.Routing.Destinations)
	}
	if len(health.Exporters) != 2 {
		t.Fatalf("health exporters = %v", health.Exporters)
	}
	dir := t.TempDir()
	out, paths, err := pipe.ReplayRouting(0, pipe.Routing.FullDestCounts(), "127.0.0.1:4318", dir)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if strings.Contains(text, "debug/health-a") || strings.Contains(text, "debug/health-b") {
		t.Fatalf("replay kept the original destination exporters:\n%s", text)
	}
	if paths["traces/health debug/health-a"] == "" || paths["traces/health debug/health-b"] == "" {
		t.Fatalf("export paths = %v", paths)
	}
	if paths["traces/other"] == "" {
		t.Fatalf("export paths = %v", paths)
	}
}

func TestRejectsTracesInputFanout(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
	body := `
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug, file]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected input fan-out to be refused")
	}
	if !strings.Contains(err.Error(), "fan-out from the input pipeline") {
		t.Fatalf("error = %v", err)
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

func TestAcceptsOneLogsPipeline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "collector.yaml")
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
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	pipe, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !pipe.IsLogs() || len(pipe.Processors) != 1 {
		t.Fatalf("pipeline = %+v", pipe)
	}
	out, err := pipe.Replay(1, "127.0.0.1:4318", "/tmp/out.json")
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "logs:") {
		t.Fatalf("replay missing logs pipeline:\n%s", text)
	}
	if strings.Contains(text, "backend") {
		t.Fatalf("replay kept a backend exporter:\n%s", text)
	}
}

func TestRejectsUnsupportedLogShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "second-logs",
			body: `
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
    logs/other:
      receivers: [otlp]
      exporters: [debug]
`,
			want: "one logs pipeline",
		},
		{
			name: "mixed",
			body: `
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
    logs:
      receivers: [otlp]
      exporters: [debug]
`,
			want: "not both",
		},
		{
			name: "metrics",
			body: `
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
`,
			want: "metrics",
		},
		{
			name: "fan-out",
			body: `
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug, file]
`,
			want: "fan-out",
		},
		{
			name: "other-connector",
			body: `
connectors:
  forward:
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [forward]
    logs/out:
      receivers: [forward]
      exporters: [debug]
`,
			want: "connectors",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "collector.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected config to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAcceptsOneLogsRoutingConnector(t *testing.T) {
	pipe, err := Load(filepath.Join("..", "..", "fixtures", "logs-routing", "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !pipe.IsLogs() || pipe.Routing == nil || pipe.Routing.Connector != "routing" {
		t.Fatalf("pipeline = %+v routing = %+v", pipe, pipe.Routing)
	}
	if pipe.Routing.Input != "logs/in" {
		t.Fatalf("input = %s", pipe.Routing.Input)
	}
	if len(pipe.Routing.Destinations) != 2 {
		t.Fatalf("destinations = %+v", pipe.Routing.Destinations)
	}
	dir := t.TempDir()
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
	if paths["logs/east"] == "" || paths["logs/other"] == "" {
		t.Fatalf("export paths = %v", paths)
	}
}

func TestAcceptsLogsCopyRoute(t *testing.T) {
	pipe, err := Load(filepath.Join("..", "..", "fixtures", "logs-route-copy", "collector.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !pipe.IsLogs() || pipe.Routing == nil || pipe.Routing.Connector != "routing" {
		t.Fatalf("pipeline = %+v routing = %+v", pipe, pipe.Routing)
	}
	if pipe.Routing.Input != "logs/in" {
		t.Fatalf("input = %s", pipe.Routing.Input)
	}
	if len(pipe.Routing.Destinations) != 3 {
		t.Fatalf("destinations = %+v", pipe.Routing.Destinations)
	}
	dir := t.TempDir()
	out, paths, err := pipe.ReplayRouting(0, pipe.Routing.FullDestCounts(), "127.0.0.1:4318", dir)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "action: copy") {
		t.Fatalf("replay dropped the copy action:\n%s", text)
	}
	if strings.Contains(text, "verbosity: basic") || strings.Contains(text, "exporters: [debug]") {
		t.Fatalf("replay kept the original exporter:\n%s", text)
	}
	if paths["logs/archive"] == "" || paths["logs/errors"] == "" || paths["logs/other"] == "" {
		t.Fatalf("export paths = %v", paths)
	}
}

func TestRejectsUnsupportedLogsRoutingShapes(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "metadata",
			path: filepath.Join("..", "..", "fixtures", "logs-route-metadata", "collector.yaml"),
			want: "request metadata",
		},
		{
			name: "second-routing",
			body: `
connectors:
  routing:
    table:
      - condition: log.attributes["region"] == "east"
        pipelines: [logs/east]
  routing/again:
    table:
      - condition: log.attributes["region"] == "west"
        pipelines: [logs/west]
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/east:
      receivers: [routing]
      exporters: [debug]
`,
			want: "one logs routing connector",
		},
		{
			name: "fan-out",
			body: `
connectors:
  routing:
    table:
      - condition: log.attributes["region"] == "east"
        pipelines: [logs/east]
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing, debug]
    logs/east:
      receivers: [routing]
      exporters: [debug]
`,
			want: "routing connector",
		},
		{
			name: "destination-fan-out",
			body: `
connectors:
  routing:
    default_pipelines: [logs/other]
    table:
      - condition: log.attributes["region"] == "east"
        pipelines: [logs/east]
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/east:
      receivers: [routing]
      exporters: [debug, file]
    logs/other:
      receivers: [routing]
      exporters: [debug]
`,
			want: "fan-out from the input pipeline",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				dir := t.TempDir()
				path = filepath.Join(dir, "collector.yaml")
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected logs routing shape to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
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
