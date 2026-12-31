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
}

// Routing is the one traces routing shape this version accepts.
type Routing struct {
	Connector        string
	Input            string
	InputProcessors  []string
	Destinations     []DestPipeline
	DefaultPipelines []string
}

// Pipeline is the traces pipeline dropaudit will replay.
type Pipeline struct {
	Name       string
	Processors []string
	Raw        map[string]any
	Routing    *Routing
}

// Load reads a Collector config and returns the traces pipeline to replay.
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
	var traces []string
	for name := range pipelines {
		if isTracesPipeline(name) {
			traces = append(traces, name)
		}
	}
	if len(traces) == 0 {
		return nil, fmt.Errorf("collector config has no traces pipeline")
	}
	connectors, hasConnectors := root["connectors"].(map[string]any)
	if root["connectors"] != nil && !hasConnectors {
		return nil, fmt.Errorf("connectors are not covered in this version")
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
	return &Pipeline{Name: name, Processors: processors, Raw: root}, nil
}

func isTracesPipeline(name string) bool {
	return name == "traces" || strings.HasPrefix(name, "traces/")
}

// AllProcessors returns every traces processor this pipeline will replay.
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
	wait := 500 * time.Millisecond
	processors, _ := p.Raw["processors"].(map[string]any)
	for _, id := range p.AllProcessors() {
		if componentType(id) != "tail_sampling" {
			continue
		}
		cfg, _ := processors[id].(map[string]any)
		d := 30 * time.Second
		if cfg != nil {
			if parsed, ok := parseDuration(cfg["decision_wait"]); ok {
				d = parsed
			}
		}
		if d+time.Second > wait {
			wait = d + time.Second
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
	service["pipelines"] = map[string]any{
		"traces": map[string]any{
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
