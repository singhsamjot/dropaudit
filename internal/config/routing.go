package config

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func loadLogsRouting(root map[string]any, pipelines map[string]any, logs []string, connectors map[string]any) (*Pipeline, error) {
	if len(connectors) != 1 {
		return nil, fmt.Errorf("this version accepts one logs routing connector; found %d connectors", len(connectors))
	}
	var connectorID string
	var connectorCfg any
	for id, cfg := range connectors {
		connectorID = id
		connectorCfg = cfg
	}
	if componentType(connectorID) != "routing" {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	cfg, _ := connectorCfg.(map[string]any)
	if cfg == nil {
		cfg = map[string]any{}
	}
	if err := refuseUnsupportedLogsRoutes(cfg, pipelines); err != nil {
		return nil, err
	}

	input, destinations, err := logsRoutingPipelines(pipelines, logs, connectorID)
	if err != nil {
		return nil, err
	}
	named := map[string]struct{}{}
	for _, dest := range destinations {
		named[dest.Name] = struct{}{}
	}
	for _, name := range routeDestinations(cfg) {
		if _, ok := named[name]; !ok {
			return nil, fmt.Errorf("route destination %s is not a logs pipeline named by the routing connector", name)
		}
	}
	for _, name := range stringList(cfg["default_pipelines"]) {
		if _, ok := named[name]; !ok {
			return nil, fmt.Errorf("route destination %s is not a logs pipeline named by the routing connector", name)
		}
	}

	inputPipe, _ := pipelines[input].(map[string]any)
	routing := &Routing{
		Connector:        connectorID,
		Input:            input,
		InputProcessors:  stringList(inputPipe["processors"]),
		Destinations:     destinations,
		DefaultPipelines: stringList(cfg["default_pipelines"]),
	}
	return &Pipeline{
		Name:       input,
		Signal:     SignalLogs,
		Processors: routing.InputProcessors,
		Raw:        root,
		Routing:    routing,
	}, nil
}

func refuseUnsupportedLogsRoutes(cfg map[string]any, pipelines map[string]any) error {
	defaults := stringList(cfg["default_pipelines"])
	for _, name := range defaults {
		if !isLogsPipeline(name) {
			return fmt.Errorf("a route whose destination is not a logs pipeline is not covered in this version")
		}
		if _, ok := pipelines[name]; !ok {
			return fmt.Errorf("route destination %s is not a logs pipeline named by the routing connector", name)
		}
	}
	table, _ := cfg["table"].([]any)
	if len(table) == 0 {
		return fmt.Errorf("routing connector has no table")
	}
	for i, item := range table {
		row, _ := item.(map[string]any)
		if row == nil {
			return fmt.Errorf("routing table[%d] is empty", i)
		}
		action, _ := row["action"].(string)
		if action != "" && !strings.EqualFold(action, "move") && !strings.EqualFold(action, "copy") {
			return fmt.Errorf("routing action %s is not covered in this version", action)
		}
		if err := refuseRequestMetadataRoute(row); err != nil {
			return err
		}
		dests := stringList(row["pipelines"])
		if len(dests) == 0 {
			return fmt.Errorf("routing table[%d] names no pipelines", i)
		}
		for _, name := range dests {
			if !isLogsPipeline(name) {
				return fmt.Errorf("a route whose destination is not a logs pipeline is not covered in this version")
			}
			if _, ok := pipelines[name]; !ok {
				return fmt.Errorf("route destination %s is not a logs pipeline named by the routing connector", name)
			}
		}
	}
	return nil
}

func logsRoutingPipelines(pipelines map[string]any, logs []string, connectorID string) (string, []DestPipeline, error) {
	var inputs []string
	var destinations []DestPipeline
	for _, name := range logs {
		pipe, _ := pipelines[name].(map[string]any)
		if pipe == nil {
			return "", nil, fmt.Errorf("logs pipeline %s is empty", name)
		}
		if listed := stringList(pipe["connectors"]); len(listed) > 0 {
			return "", nil, fmt.Errorf("connectors are not covered in this version")
		}
		receivers := stringList(pipe["receivers"])
		exporters := stringList(pipe["exporters"])
		usesAsReceiver := contains(receivers, connectorID)
		usesAsExporter := contains(exporters, connectorID)
		if usesAsReceiver && usesAsExporter {
			return "", nil, fmt.Errorf("a second routing connector is not covered in this version")
		}
		if usesAsExporter {
			if len(exporters) != 1 {
				return "", nil, fmt.Errorf("the input logs pipeline must export only to the routing connector")
			}
			inputs = append(inputs, name)
			continue
		}
		if usesAsReceiver {
			if len(receivers) != 1 {
				return "", nil, fmt.Errorf("a routed logs pipeline must receive only from the routing connector")
			}
			if len(exporters) > 1 {
				return "", nil, fmt.Errorf("fan-out from the input pipeline is not covered in this version")
			}
			destinations = append(destinations, DestPipeline{Name: name, Processors: stringList(pipe["processors"]), Exporters: exporters})
			continue
		}
		return "", nil, fmt.Errorf("this version audits one logs pipeline, or one logs routing connector; found extra pipeline %s", name)
	}
	if len(inputs) != 1 {
		return "", nil, fmt.Errorf("this version accepts one input logs pipeline whose exporter is the routing connector")
	}
	if len(destinations) == 0 {
		return "", nil, fmt.Errorf("the routing connector names no logs pipelines")
	}
	sort.Slice(destinations, func(i, j int) bool {
		return destinations[i].Name < destinations[j].Name
	})
	return inputs[0], destinations, nil
}

func loadRouting(root map[string]any, pipelines map[string]any, traces []string, connectors map[string]any) (*Pipeline, error) {
	if len(connectors) != 1 {
		return nil, fmt.Errorf("this version accepts one traces routing connector; found %d connectors", len(connectors))
	}
	var connectorID string
	var connectorCfg any
	for id, cfg := range connectors {
		connectorID = id
		connectorCfg = cfg
	}
	if componentType(connectorID) != "routing" {
		return nil, fmt.Errorf("connectors are not covered in this version")
	}
	cfg, _ := connectorCfg.(map[string]any)
	if cfg == nil {
		cfg = map[string]any{}
	}
	if err := refuseUnsupportedRoutes(cfg, pipelines); err != nil {
		return nil, err
	}

	input, destinations, err := routingPipelines(pipelines, traces, connectorID)
	if err != nil {
		return nil, err
	}
	named := map[string]struct{}{}
	for _, dest := range destinations {
		named[dest.Name] = struct{}{}
	}
	for _, name := range routeDestinations(cfg) {
		if _, ok := named[name]; !ok {
			return nil, fmt.Errorf("route destination %s is not a traces pipeline named by the routing connector", name)
		}
	}
	for _, name := range stringList(cfg["default_pipelines"]) {
		if _, ok := named[name]; !ok {
			return nil, fmt.Errorf("route destination %s is not a traces pipeline named by the routing connector", name)
		}
	}

	inputPipe, _ := pipelines[input].(map[string]any)
	routing := &Routing{
		Connector:        connectorID,
		Input:            input,
		InputProcessors:  stringList(inputPipe["processors"]),
		Destinations:     destinations,
		DefaultPipelines: stringList(cfg["default_pipelines"]),
	}
	return &Pipeline{
		Name:       input,
		Signal:     SignalTraces,
		Processors: routing.InputProcessors,
		Raw:        root,
		Routing:    routing,
	}, nil
}

func refuseUnsupportedRoutes(cfg map[string]any, pipelines map[string]any) error {
	defaults := stringList(cfg["default_pipelines"])
	for _, name := range defaults {
		if !isTracesPipeline(name) {
			return fmt.Errorf("a route whose destination is not a traces pipeline is not covered in this version")
		}
		if _, ok := pipelines[name]; !ok {
			return fmt.Errorf("route destination %s is not a traces pipeline named by the routing connector", name)
		}
	}
	table, _ := cfg["table"].([]any)
	if len(table) == 0 {
		return fmt.Errorf("routing connector has no table")
	}
	for i, item := range table {
		row, _ := item.(map[string]any)
		if row == nil {
			return fmt.Errorf("routing table[%d] is empty", i)
		}
		action, _ := row["action"].(string)
		if action != "" && !strings.EqualFold(action, "move") && !strings.EqualFold(action, "copy") {
			return fmt.Errorf("routing action %s is not covered in this version", action)
		}
		if err := refuseRequestMetadataRoute(row); err != nil {
			return err
		}
		dests := stringList(row["pipelines"])
		if len(dests) == 0 {
			return fmt.Errorf("routing table[%d] names no pipelines", i)
		}
		for _, name := range dests {
			if !isTracesPipeline(name) {
				return fmt.Errorf("a route whose destination is not a traces pipeline is not covered in this version")
			}
			if _, ok := pipelines[name]; !ok {
				return fmt.Errorf("route destination %s is not a traces pipeline named by the routing connector", name)
			}
		}
	}
	return nil
}

func refuseRequestMetadataRoute(row map[string]any) error {
	if context, _ := row["context"].(string); strings.EqualFold(strings.TrimSpace(context), "request") {
		return errRequestMetadataRoute()
	}
	if readsRequestMetadata(routeText(row, "condition")) || readsRequestMetadata(routeText(row, "statement")) {
		return errRequestMetadataRoute()
	}
	return nil
}

func routeText(row map[string]any, key string) string {
	text, _ := row[key].(string)
	return text
}

func readsRequestMetadata(text string) bool {
	return strings.Contains(text, "otelcol.client.metadata") ||
		strings.Contains(text, "otelcol.grpc.metadata") ||
		strings.Contains(text, "request[")
}

func errRequestMetadataRoute() error {
	return fmt.Errorf("a route that depends on request metadata is refused unless this replay carries that metadata; a capture does not contain HTTP or gRPC headers")
}

func routingPipelines(pipelines map[string]any, traces []string, connectorID string) (string, []DestPipeline, error) {
	var inputs []string
	var destinations []DestPipeline
	for _, name := range traces {
		pipe, _ := pipelines[name].(map[string]any)
		if pipe == nil {
			return "", nil, fmt.Errorf("traces pipeline %s is empty", name)
		}
		if listed := stringList(pipe["connectors"]); len(listed) > 0 {
			return "", nil, fmt.Errorf("connectors are not covered in this version")
		}
		receivers := stringList(pipe["receivers"])
		exporters := stringList(pipe["exporters"])
		usesAsReceiver := contains(receivers, connectorID)
		usesAsExporter := contains(exporters, connectorID)
		if usesAsReceiver && usesAsExporter {
			return "", nil, fmt.Errorf("a second routing connector is not covered in this version")
		}
		if usesAsExporter {
			if len(exporters) != 1 {
				return "", nil, fmt.Errorf("the input traces pipeline must export only to the routing connector")
			}
			inputs = append(inputs, name)
			continue
		}
		if usesAsReceiver {
			if len(receivers) != 1 {
				return "", nil, fmt.Errorf("a routed traces pipeline must receive only from the routing connector")
			}
			if contains(exporters, connectorID) {
				return "", nil, fmt.Errorf("a second routing connector is not covered in this version")
			}
			destinations = append(destinations, DestPipeline{Name: name, Processors: stringList(pipe["processors"]), Exporters: exporters})
			continue
		}
		return "", nil, fmt.Errorf("this version audits one traces pipeline, or one traces routing connector; found extra pipeline %s", name)
	}
	if len(inputs) != 1 {
		return "", nil, fmt.Errorf("this version accepts one input traces pipeline whose exporter is the routing connector")
	}
	if len(destinations) == 0 {
		return "", nil, fmt.Errorf("the routing connector names no traces pipelines")
	}
	sort.Slice(destinations, func(i, j int) bool {
		return destinations[i].Name < destinations[j].Name
	})
	return inputs[0], destinations, nil
}

func routeDestinations(cfg map[string]any) []string {
	var out []string
	table, _ := cfg["table"].([]any)
	for _, item := range table {
		row, _ := item.(map[string]any)
		out = append(out, stringList(row["pipelines"])...)
	}
	return out
}

func contains(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// ReplayRouting writes a config that keeps the user's processors and routing
// connector, replaces the receiver, and writes each routed pipeline to exportDir.
func (p *Pipeline) ReplayRouting(inputCount int, destCount map[string]int, httpEndpoint, exportDir string) ([]byte, map[string]string, error) {
	if p.Routing == nil {
		return nil, nil, fmt.Errorf("replay routing requires a routing connector")
	}
	if inputCount < 0 || inputCount > len(p.Routing.InputProcessors) {
		return nil, nil, fmt.Errorf("processor count %d is outside the input pipeline", inputCount)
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
	connectors, _ := root["connectors"].(map[string]any)
	keptConnectors := map[string]any{}
	if cfg, ok := connectors[p.Routing.Connector]; ok {
		keptConnectors[p.Routing.Connector] = cfg
	} else {
		keptConnectors[p.Routing.Connector] = map[string]any{}
	}
	root["connectors"] = keptConnectors

	processors, _ := root["processors"].(map[string]any)
	if processors == nil {
		processors = map[string]any{}
	}
	kept := map[string]any{}
	inputIDs := append([]string(nil), p.Routing.InputProcessors[:inputCount]...)
	for _, id := range inputIDs {
		cfg, ok := processors[id]
		if !ok {
			return nil, nil, fmt.Errorf("processor %s is listed in the pipeline and missing from processors", id)
		}
		kept[id] = cfg
	}

	exporters := map[string]any{}
	exportPaths := map[string]string{}
	outPipelines := map[string]any{
		p.Routing.Input: map[string]any{
			"receivers":  []any{"otlp"},
			"processors": toAny(inputIDs),
			"exporters":  []any{p.Routing.Connector},
		},
	}
	for _, dest := range p.Routing.Destinations {
		n := len(dest.Processors)
		if destCount != nil {
			if specified, ok := destCount[dest.Name]; ok {
				n = specified
			}
		}
		if n < 0 || n > len(dest.Processors) {
			return nil, nil, fmt.Errorf("processor count %d is outside pipeline %s", n, dest.Name)
		}
		ids := append([]string(nil), dest.Processors[:n]...)
		for _, id := range ids {
			cfg, ok := processors[id]
			if !ok {
				return nil, nil, fmt.Errorf("processor %s is listed in the pipeline and missing from processors", id)
			}
			kept[id] = cfg
		}
		exportNames := dest.ExportNames()
		fileIDs := make([]any, 0, len(exportNames))
		for i, exportName := range exportNames {
			exporterID := fileExporterID(exportName)
			path := exportPath(exportDir, exportName)
			exporters[exporterID] = map[string]any{
				"path":           path,
				"flush_interval": "200ms",
			}
			exportPaths[exportName] = path
			fileIDs = append(fileIDs, exporterID)
			if i == 0 && len(exportNames) == 1 {
				exportPaths[dest.Name] = path
			}
		}
		outPipelines[dest.Name] = map[string]any{
			"receivers":  []any{p.Routing.Connector},
			"processors": toAny(ids),
			"exporters":  fileIDs,
		}
	}
	root["processors"] = kept
	root["exporters"] = exporters

	service, _ := root["service"].(map[string]any)
	if service == nil {
		service = map[string]any{}
	}
	service["pipelines"] = outPipelines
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
	out, err := yaml.Marshal(root)
	return out, exportPaths, err
}

func fileExporterID(pipeline string) string {
	return "file/" + sanitizeID(pipeline)
}

func exportPath(dir, pipeline string) string {
	return filepath.Join(dir, sanitizeID(pipeline)+".json")
}

func sanitizeID(name string) string {
	name = strings.ReplaceAll(name, "/", "_")
	return strings.ReplaceAll(name, " ", "_")
}

// DestByName returns the destination pipeline with that name.
func (r *Routing) DestByName(name string) (DestPipeline, bool) {
	for _, dest := range r.Destinations {
		if dest.Name == name {
			return dest, true
		}
	}
	return DestPipeline{}, false
}

// FullDestCounts keeps every destination processor.
func (r *Routing) FullDestCounts() map[string]int {
	out := make(map[string]int, len(r.Destinations))
	for _, dest := range r.Destinations {
		out[dest.Name] = len(dest.Processors)
	}
	return out
}

// ZeroDestCounts strips every destination processor.
func (r *Routing) ZeroDestCounts() map[string]int {
	out := make(map[string]int, len(r.Destinations))
	for _, dest := range r.Destinations {
		out[dest.Name] = 0
	}
	return out
}
