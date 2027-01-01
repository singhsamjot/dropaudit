package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DestPipeline is a traces pipeline that receives spans from the routing connector.
type DestPipeline struct {
	Name       string
	Processors []string
	Exporters  []string
}

// DestExportName is the replay and report name for one destination exporter.
// A destination pipeline with one exporter keeps the pipeline name.
func DestExportName(pipeline, exporter string, exporterCount int) string {
	if exporterCount <= 1 || exporter == "" {
		return pipeline
	}
	return pipeline + " " + exporter
}

// ExportNames returns the names this destination writes in replay and in the report.
func (d DestPipeline) ExportNames() []string {
	if len(d.Exporters) <= 1 {
		return []string{d.Name}
	}
	out := make([]string, len(d.Exporters))
	for i, exporter := range d.Exporters {
		out[i] = DestExportName(d.Name, exporter, len(d.Exporters))
	}
	return out
}

// Routing is the one traces routing shape this version accepts.
type Routing struct {
	Connector        string
	Input            string
	InputProcessors  []string
	Destinations     []DestPipeline
	DefaultPipelines []string
}

const (
	SignalTraces = "traces"
	SignalLogs   = "logs"
)

// Pipeline is the traces or logs pipeline dropaudit will replay.
type Pipeline struct {
	Name       string
	Signal     string
	Processors []string
	Raw        map[string]any
	Routing    *Routing
}

// Load reads a Collector config and returns the traces or logs pipeline to replay.
func Load(path string) (*Pipeline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("collector config: %w", err)
	}
	if root == nil {
		return nil, fmt.Errorf("collector config is empty")
	}
	service, _ := root["service"].(map[string]any)
	if service == nil {
		return nil, fmt.Errorf("collector config has no service section")
	}
	pipelines, _ := service["pipelines"].(map[string]any)
	if pipelines == nil {
		return nil, fmt.Errorf("collector config has no pipelines")
	}
	var traces, logs, metrics, other []string
	for name := range pipelines {
		switch {
		case isTracesPipeline(name):
			traces = append(traces, name)
		case isLogsPipeline(name):
			logs = append(logs, name)
		case isMetricsPipeline(name):
			metrics = append(metrics, name)
		default:
			other = append(other, name)
		}
	}
	if len(metrics) > 0 {
		return nil, fmt.Errorf("metrics are not covered in this version")
	}
	if len(other) > 0 {
		return nil, fmt.Errorf("pipeline %s is not covered in this version", strings.Join(other, ", "))
	}
	if len(traces) > 0 && len(logs) > 0 {
		return nil, fmt.Errorf("this version audits one traces pipeline or one logs pipeline, not both")
	}
	connectors, hasConnectors := root["connectors"].(map[string]any)
	if root["connectors"] != nil && !hasConnectors {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	if len(logs) > 0 {
		return loadLogs(root, pipelines, logs, connectors, hasConnectors)
	}
	if len(traces) == 0 {
		return nil, fmt.Errorf("collector config has no traces pipeline")
	}
	if hasConnectors && len(connectors) > 0 {
		return loadRouting(root, pipelines, traces, connectors)
	}
	if len(traces) > 1 {
		return nil, fmt.Errorf("this version audits one traces pipeline, or one traces routing connector; found %s", strings.Join(traces, ", "))
	}
	name := traces[0]
	pipe, _ := pipelines[name].(map[string]any)
	if pipe == nil {
		return nil, fmt.Errorf("traces pipeline %s is empty", name)
	}
	processors := stringList(pipe["processors"])
	if listed := stringList(pipe["connectors"]); len(listed) > 0 {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	if exporters := stringList(pipe["exporters"]); len(exporters) > 1 {
		return nil, fmt.Errorf("fan-out from the input pipeline is not covered in this version")
	}
	return &Pipeline{Name: name, Signal: SignalTraces, Processors: processors, Raw: root}, nil
}

func loadLogs(root map[string]any, pipelines map[string]any, logs []string, connectors map[string]any, hasConnectors bool) (*Pipeline, error) {
	if hasConnectors && len(connectors) > 0 {
		return loadLogsRouting(root, pipelines, logs, connectors)
	}
	if len(logs) > 1 {
		return nil, fmt.Errorf("this version audits one logs pipeline; found %s", strings.Join(logs, ", "))
	}
	name := logs[0]
	pipe, _ := pipelines[name].(map[string]any)
	if pipe == nil {
		return nil, fmt.Errorf("logs pipeline %s is empty", name)
	}
	if listed := stringList(pipe["connectors"]); len(listed) > 0 {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	exporters := stringList(pipe["exporters"])
	if len(exporters) > 1 {
		return nil, fmt.Errorf("fan-out from the input pipeline is not covered in this version")
	}
	if containsConnector(exporters) || containsConnector(stringList(pipe["receivers"])) {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	return &Pipeline{Name: name, Signal: SignalLogs, Processors: stringList(pipe["processors"]), Raw: root}, nil
}

func containsConnector(ids []string) bool {
	for _, id := range ids {
		if componentType(id) == "routing" || strings.Contains(id, "connector") {
			return true
		}
	}
	return false
}

func isTracesPipeline(name string) bool {
	return name == "traces" || strings.HasPrefix(name, "traces/")
}

func isLogsPipeline(name string) bool {
	return name == "logs" || strings.HasPrefix(name, "logs/")
}

func isMetricsPipeline(name string) bool {
	return name == "metrics" || strings.HasPrefix(name, "metrics/")
}

// IsLogs reports whether this pipeline audits logs.
func (p *Pipeline) IsLogs() bool {
	return p != nil && p.Signal == SignalLogs
}

// AllProcessors returns every processor this pipeline will replay.
func (p *Pipeline) AllProcessors() []string {
	if p.Routing == nil {
		return append([]string(nil), p.Processors...)
	}
	out := append([]string(nil), p.Routing.InputProcessors...)
	for _, dest := range p.Routing.Destinations {
		out = append(out, dest.Processors...)
	}
	return out
}

// DecisionWait is how long a replay must stay up after the capture is sent.
func (p *Pipeline) DecisionWait() time.Duration {
	return p.WaitFor(p.AllProcessors())
}

// WaitFor is how long a replay of these processors must stay up after the capture is sent.
func (p *Pipeline) WaitFor(ids []string) time.Duration {
	wait := 500 * time.Millisecond
	processors, _ := p.Raw["processors"].(map[string]any)
	for _, id := range ids {
		cfg, _ := processors[id].(map[string]any)
		switch componentType(id) {
		case "tail_sampling":
			d := 30 * time.Second
			if cfg != nil {
				if parsed, ok := parseDuration(cfg["decision_wait"]); ok {
					d = parsed
				}
			}
			if d+time.Second > wait {
				wait = d + time.Second
			}
		case "groupbytrace":
			d := time.Second
			if cfg != nil {
				if parsed, ok := parseDuration(cfg["wait_duration"]); ok {
					d = parsed
				}
			}
			if d+time.Second > wait {
				wait = d + time.Second
			}
		case "log_dedup", "logdedup":
			d := 10 * time.Second
			if cfg != nil {
				if parsed, ok := parseDuration(cfg["interval"]); ok {
					d = parsed
				}
			}
			if d+time.Second > wait {
				wait = d + time.Second
			}
		}
	}
	return wait
}

// HasTailSampling reports whether the traces pipeline waits for a tail decision.
func (p *Pipeline) HasTailSampling() bool {
	for _, id := range p.AllProcessors() {
		if componentType(id) == "tail_sampling" {
			return true
		}
	}
	return false
}

// Replay writes a config that keeps the user's processors and replaces receivers and exporters.
func (p *Pipeline) Replay(processorCount int, httpEndpoint, exportPath string) ([]byte, error) {
	if p.Routing != nil {
		return nil, fmt.Errorf("routing configs use ReplayRouting")
	}
	if processorCount < 0 || processorCount > len(p.Processors) {
		return nil, fmt.Errorf("processor count %d is outside the pipeline", processorCount)
	}
	root := cloneMap(p.Raw)
	root["receivers"] = map[string]any{
		"otlp": map[string]any{
			"protocols": map[string]any{
				"http": map[string]any{
					"endpoint": httpEndpoint,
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
	processors, _ := root["processors"].(map[string]any)
	if processors == nil {
		processors = map[string]any{}
	}
	kept := map[string]any{}
	ids := append([]string(nil), p.Processors[:processorCount]...)
	for _, id := range ids {
		cfg, ok := processors[id]
		if !ok {
			return nil, fmt.Errorf("processor %s is listed in the pipeline and missing from processors", id)
		}
		kept[id] = cfg
	}
	root["processors"] = kept

	service, _ := root["service"].(map[string]any)
	if service == nil {
		service = map[string]any{}
	}
	pipelineName := "traces"
	if p.IsLogs() {
		pipelineName = "logs"
	}
	service["pipelines"] = map[string]any{
		pipelineName: map[string]any{
			"receivers":  []any{"otlp"},
			"processors": toAny(ids),
			"exporters":  []any{"file"},
		},
	}
	telemetry, _ := service["telemetry"].(map[string]any)
	if telemetry == nil {
		telemetry = map[string]any{}
	}
	logs, _ := telemetry["logs"].(map[string]any)
	if logs == nil {
		logs = map[string]any{}
	}
	logs["level"] = "debug"
	logs["encoding"] = "json"
	telemetry["logs"] = logs
	service["telemetry"] = telemetry
	root["service"] = service
	delete(root, "connectors")
	return yaml.Marshal(root)
}

// ComponentType returns the processor type, without the instance name.
func ComponentType(id string) string {
	return componentType(id)
}

func componentType(id string) string {
	if i := strings.IndexByte(id, '/'); i >= 0 {
		return id[:i]
	}
	return id
}

func stringList(v any) []string {
	switch list := v.(type) {
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), list...)
	default:
		return nil
	}
}

func parseDuration(v any) (time.Duration, bool) {
	switch t := v.(type) {
	case string:
		d, err := time.ParseDuration(t)
		return d, err == nil
	case int:
		return time.Duration(t), true
	case int64:
		return time.Duration(t), true
	case float64:
		return time.Duration(t), true
	default:
		return 0, false
	}
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneValue(item)
		}
		return out
	default:
		return v
	}
}

func toAny(ids []string) []any {
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}
