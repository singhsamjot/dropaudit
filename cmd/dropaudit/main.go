package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/audit"
	"github.com/singhsamjot/dropaudit/internal/collector"
	"github.com/singhsamjot/dropaudit/internal/pin"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "dropaudit: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "demo" {
		return runDemo(args[1:])
	}
	fs := flag.NewFlagSet("dropaudit", flag.ContinueOnError)
	configPath := fs.String("config", "", "Collector config")
	capturePath := fs.String("capture", "", "OTLP JSON capture")
	collectorPath := fs.String("collector", "", "path to otelcol-contrib "+pin.CollectorVersion)
	jsonOut := fs.Bool("json", false, "write the report as JSON")
	var spanIDs stringList
	fs.Var(&spanIDs, "span-id", "span id to explain; may be repeated; traces only")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "dropaudit --config collector.yaml --capture capture.json [--span-id ID]\n")
		fmt.Fprintf(fs.Output(), "dropaudit demo\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" || *capturePath == "" {
		fs.Usage()
		return fmt.Errorf("--config and --capture are required")
	}
	bin, err := collector.Resolve(*collectorPath)
	if err != nil {
		return err
	}
	report, err := audit.Run(context.Background(), audit.Options{
		ConfigPath:  *configPath,
		CapturePath: *capturePath,
		SpanIDs:     spanIDs,
		Collector:   bin,
	})
	if err != nil {
		return err
	}
	return writeReport(report, *jsonOut)
}

func runDemo(args []string) error {
	fs := flag.NewFlagSet("dropaudit demo", flag.ContinueOnError)
	collectorPath := fs.String("collector", "", "path to otelcol-contrib "+pin.CollectorVersion)
	root := fs.String("fixtures", "", "fixtures directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bin, err := collector.Resolve(*collectorPath)
	if err != nil {
		return err
	}
	dir := *root
	if dir == "" {
		dir = findFixtures()
	}
	fmt.Printf("Collector: %s\n", firstLine(bin.Version))
	fmt.Printf("Pinned release: %s %s\n\n", pin.CollectorModule, pin.CollectorVersion)

	cases := []struct {
		title  string
		dir    string
		spanID string
	}{
		{"Health-check filter", "health-filter", ""},
		{"Duplicate span identity does not hide a filter drop", "duplicate-span-identity-filter", ""},
		{"Duplicate span identity on a traces route is reported from the destination that received that span", "duplicate-span-identity-route", ""},
		{"Tail sampling beside a filter", "tail-and-filter", ""},
		{"Default groupbytrace hold exports both spans", "groupbytrace", ""},
		{"groupbytrace then a health filter names the filter", "groupbytrace-filter", ""},
		{"Destination groupbytrace hold exports the health span", "groupbytrace-route", ""},
		{"Span that was never in the capture", "absent-span", "ffffffffffffffff"},
		{"Span that matches a route and is exported", "route-export", ""},
		{"Span that matches no route", "route-unmatched", ""},
		{"Unmatched span with default_pipelines", "route-default", ""},
		{"Routed span dropped by a destination filter", "route-dest-filter", ""},
		{"Copy route exports one span through more than one pipeline", "route-copy", ""},
		{"Copy route with a destination filter", "route-copy-dest-filter", ""},
		{"Route that names two traces pipelines", "route-two-pipelines", ""},
		{"Copy route drop beside another destination export", "route-copy-drop", ""},
		{"Transform rewrites a span id and does not drop it", "traces-span-id-rewrite", ""},
		{"Trace id rewrite is reported from the export", "traces-trace-id-rewrite", ""},
		{"Destination transform rewrites a routed span and does not drop it", "traces-route-dest-rewrite", ""},
		{"Rewrite then a filter names the filter", "traces-span-id-rewrite-filter", ""},
		{"Destination rewrite then a filter names the filter", "traces-route-dest-rewrite-filter", ""},
		{"Transform rewrites a span id onto another exported identity", "traces-span-id-rewrite-collision", ""},
		{"Destination transform rewrites a routed span onto another exported identity", "traces-route-dest-rewrite-collision", ""},
		{"Colliding rewrite then a filter names the filter", "traces-span-id-rewrite-collision-filter", ""},
		{"Colliding rewrite then a route is reported from the destination that received that span", "traces-span-id-rewrite-collision-route", ""},
		{"Colliding rewrite then a copy route does not report a sibling on a destination that never received it", "traces-span-id-rewrite-collision-copy", ""},
		{"Colliding rewrite then a destination filter names that filter for that span only", "traces-span-id-rewrite-collision-route-filter", ""},
		{"Colliding rewrite then a destination rename stays exported", "traces-span-id-rewrite-collision-route-dest-rename", ""},
		{"Colliding rewrite then a destination rename onto an unused name stays exported", "traces-span-id-rewrite-collision-route-dest-rename-ready", ""},
		{"Colliding rewrite then a destination rename then a filter names the filter", "traces-span-id-rewrite-collision-route-dest-rename-filter", ""},
		{"Destination fan-out names every exporter that exported the span", "traces-route-dest-fanout", ""},
		{"Destination fan-out then a filter names the filter", "traces-route-dest-fanout-filter", ""},
		{"span_pruning collapses similar SELECT leaves and keeps the parent", "span-pruning", ""},
		{"span_pruning then a SELECT filter names the filter", "span-pruning-filter-select", ""},
		{"span_pruning then a checkout filter names the filter", "span-pruning-filter-checkout", ""},
		{"Two SELECT leaves below the span_pruning threshold stay exported", "span-pruning-below-threshold", ""},
		{"span_pruning writes two SELECT summaries under one parent", "span-pruning-two-groups", ""},
		{"span_pruning then a SELECT 1 filter names that filter for that group", "span-pruning-two-groups-filter-select1", ""},
		{"span_pruning then a SELECT filter names that filter for both groups", "span-pruning-two-groups-filter-select", ""},
		{"span_pruning writes one SELECT summary under each of two parents", "span-pruning-two-parents", ""},
		{"span_pruning aggregates two handler parents and their SELECT leaves", "span-pruning-parent-aggregation", ""},
		{"span_pruning then a handler filter names that filter for the parents", "span-pruning-parent-aggregation-filter-handler", ""},
		{"span_pruning keeps one handler parent and collapses its SELECT leaves", "span-pruning-one-handler", ""},
		{"Destination span_pruning collapses similar SELECT leaves and keeps the parent", "span-pruning-route", ""},
		{"Destination span_pruning then a SELECT filter names the filter", "span-pruning-route-filter-select", ""},
		{"Destination span_pruning writes two SELECT summaries under one parent", "span-pruning-route-two-groups", ""},
		{"Destination span_pruning aggregates two handler parents and their SELECT leaves", "span-pruning-route-parent-aggregation", ""},
		{"Copy route keeps original SELECT ids on the destination that did not prune", "span-pruning-route-copy", ""},
		{"Destination span_pruning fan-out names every exporter that exported the parent", "span-pruning-route-dest-fanout", ""},
		{"Input span_pruning collapses similar SELECT leaves and keeps the parent", "span-pruning-route-input", ""},
		{"Input span_pruning then a destination SELECT filter names the filter", "span-pruning-route-input-filter-select", ""},
		{"Logs filter drops the health log", "logs-health-filter", ""},
		{"Two identical health logs cannot be told apart", "logs-identical-health", ""},
		{"Same health body with distinct span ids", "logs-distinct-span-ids", ""},
		{"Log that matches a route and is exported", "logs-routing", ""},
		{"Log that matches no route", "logs-route-unmatched", ""},
		{"Routed log dropped by a destination filter", "logs-route-dest-filter", ""},
		{"Two identical routed logs cannot be told apart", "logs-identical-routing", ""},
		{"Copy route exports one log through more than one pipeline", "logs-route-copy", ""},
		{"Transform rewrites a log body and does not drop it", "logs-transform-rewrite", ""},
		{"Attributes rewrite is reported from the route export", "logs-attributes-route", ""},
		{"Destination transform rewrites a routed log and does not drop it", "logs-route-dest-rewrite", ""},
		{"Copy destination rewrite is reported from that export", "logs-route-copy-dest-rewrite", ""},
		{"Destination rewrite then a filter names the filter", "logs-route-dest-rewrite-filter", ""},
		{"log_dedup reports identical health logs from the export", "logs-log-dedup", ""},
		{"log_dedup omits a health log whose span id left the export", "logs-log-dedup-distinct-span-ids", ""},
		{"log_dedup then a health filter names the filter", "logs-log-dedup-filter-health", ""},
		{"log_dedup then a health filter names the filter for a distinct health log", "logs-log-dedup-distinct-filter", ""},
		{"Destination log_dedup reports identical health logs from that export", "logs-log-dedup-route", ""},
		{"Destination log_dedup then a health filter names the filter", "logs-log-dedup-route-filter", ""},
		{"log_dedup then a cart rewrite is reported from the export", "logs-log-dedup-transform", ""},
		{"log_dedup then an attributes rewrite is reported from the export", "logs-log-dedup-attributes", ""},
		{"Destination log_dedup then a cart rewrite is reported from that export", "logs-log-dedup-route-transform", ""},
		{"log_dedup then a cart rewrite then a filter names the filter", "logs-log-dedup-transform-filter", ""},
		{"Input log_dedup then a destination attributes rewrite is reported from that export", "logs-log-dedup-route-input-attributes", ""},
		{"Input log_dedup then a destination cart rewrite is reported from that export", "logs-log-dedup-route-input-transform", ""},
		{"Input log_dedup then a destination health filter names the filter", "logs-log-dedup-route-input-filter", ""},
		{"Input log_dedup then a destination cart rewrite then a filter names the filter", "logs-log-dedup-route-input-transform-filter", ""},
		{"Attributes rewrite of logs with distinct span ids is reported from the export", "logs-distinct-span-ids-attributes", ""},
		{"Attributes rewrite then a cart filter names the filter for logs with distinct span ids", "logs-distinct-span-ids-attributes-filter", ""},
		{"Attributes rewrite of identical logs is reported from the export", "logs-identical-attributes", ""},
		{"Attributes rewrite then a cart filter names the filter", "logs-identical-attributes-filter", ""},
		{"groupbyattrs rewrite of identical logs is reported from the export", "logs-identical-groupbyattrs", ""},
		{"groupbyattrs rewrite then a health filter names the filter", "logs-identical-groupbyattrs-filter", ""},
		{"Resource rewrite of identical logs is reported from the export", "logs-identical-resource", ""},
		{"Resource rewrite then a health filter names the filter", "logs-identical-resource-filter", ""},
		{"Body and time rewrite is reported from the export", "logs-body-and-time-rewrite", ""},
		{"Body and time rewrite then a cart filter names the filter", "logs-body-and-time-rewrite-filter", ""},
		{"Destination body and time rewrite is reported from that export", "logs-route-dest-body-and-time-rewrite", ""},
		{"Span id rewrite of logs with distinct span ids is reported from the export", "logs-distinct-span-id-rewrite", ""},
		{"Span id rewrite then a cart filter names the filter", "logs-distinct-span-id-rewrite-filter", ""},
		{"Destination span id rewrite is reported from that export", "logs-route-dest-span-rewrite", ""},
		{"Body, time, and route rewrite is reported from the export", "logs-body-time-route-rewrite", ""},
		{"Body, time, and route rewrite then a cart filter names the filter", "logs-body-time-route-rewrite-filter", ""},
		{"Destination body, time, and route rewrite is reported from that export", "logs-route-dest-body-time-route-rewrite", ""},
		{"Body, time, route, and resource rewrite is reported from the export", "logs-body-time-route-resource-rewrite", ""},
		{"Body, time, route, and resource rewrite then a cart filter names the filter", "logs-body-time-route-resource-rewrite-filter", ""},
		{"Destination body, time, route, and resource rewrite is reported from that export", "logs-route-dest-body-time-route-resource-rewrite", ""},
		{"Body, time, route, and observed time rewrite is reported from the export", "logs-body-time-route-observed-rewrite", ""},
	}
	for _, c := range cases {
		fmt.Printf("== %s ==\n", c.title)
		opt := audit.Options{
			ConfigPath:  filepath.Join(dir, c.dir, "collector.yaml"),
			CapturePath: filepath.Join(dir, c.dir, "capture.json"),
			Collector:   bin,
		}
		if c.spanID != "" {
			opt.SpanIDs = []string{c.spanID}
			// Also show the spans that are in the capture.
			report, err := audit.Run(context.Background(), audit.Options{
				ConfigPath:  opt.ConfigPath,
				CapturePath: opt.CapturePath,
				Collector:   bin,
			})
			if err != nil {
				return err
			}
			if err := writeReport(report, false); err != nil {
				return err
			}
		}
		report, err := audit.Run(context.Background(), opt)
		if err != nil {
			return err
		}
		if err := writeReport(report, false); err != nil {
			return err
		}
		fmt.Println()
	}
	return nil
}

func writeReport(report *audit.Report, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	if reportLogs(report) {
		return writeLogReport(report)
	}
	for _, span := range report.Spans {
		switch span.Result {
		case audit.ResultExported:
			fmt.Printf("span %s  %s  exported", span.SpanID, span.Name)
			if span.Detail != "" {
				fmt.Printf("  %s", span.Detail)
			}
			fmt.Println()
		case audit.ResultPartial:
			fmt.Printf("span %s  %s  partial", span.SpanID, span.Name)
			if span.Detail != "" {
				fmt.Printf("  %s", span.Detail)
			}
			fmt.Println()
		case audit.ResultNotInCapture:
			fmt.Printf("span %s  not in capture  %s\n", span.SpanID, span.Detail)
		case audit.ResultDropped:
			fmt.Printf("span %s  %s  dropped", span.SpanID, span.Name)
			writeDropFields(span.Processor, span.Cause, span.Condition, span.Policy, span.Detail)
			fmt.Println()
		case audit.ResultRewritten:
			fmt.Printf("span %s  %s  rewritten", span.SpanID, span.Name)
			writeDropFields(span.Processor, span.Cause, span.Condition, span.Policy, span.Detail)
			fmt.Println()
		default:
			fmt.Printf("span %s  %s\n", span.SpanID, span.Result)
		}
		for _, dest := range span.Destinations {
			fmt.Printf("  %s  %s", dest.Pipeline, dest.Result)
			if dest.Result == audit.ResultDropped || dest.Result == audit.ResultRewritten {
				writeDropFields(dest.Processor, dest.Cause, dest.Condition, dest.Policy, dest.Detail)
			}
			fmt.Println()
		}
	}
	return nil
}

func reportLogs(report *audit.Report) bool {
	if report == nil {
		return false
	}
	return report.Logs != nil
}

func writeLogReport(report *audit.Report) error {
	for _, record := range report.Logs {
		fmt.Printf("log  %s", record.Body)
		if record.TimeUnixNano != "" {
			fmt.Printf("  time=%s", record.TimeUnixNano)
		}
		if record.SpanID != "" {
			fmt.Printf("  span=%s", record.SpanID)
		}
		switch record.Result {
		case audit.ResultExported:
			fmt.Printf("  exported")
			if record.Detail != "" {
				fmt.Printf("  %s", record.Detail)
			} else if record.Indistinguishable {
				fmt.Printf("  these log records cannot be told apart")
			}
		case audit.ResultPartial:
			fmt.Printf("  partial")
			if record.Detail != "" {
				fmt.Printf("  %s", record.Detail)
			} else if record.Indistinguishable {
				fmt.Printf("  these log records cannot be told apart")
			}
		case audit.ResultDropped:
			fmt.Printf("  dropped")
			writeDropFields(record.Processor, record.Cause, record.Condition, record.Policy, record.Detail)
			if record.Indistinguishable && record.Condition != "" {
				fmt.Printf("  these log records cannot be told apart")
			}
		case audit.ResultRewritten:
			fmt.Printf("  rewritten")
			writeDropFields(record.Processor, record.Cause, record.Condition, record.Policy, record.Detail)
		default:
			fmt.Printf("  %s", record.Result)
			if record.Detail != "" {
				fmt.Printf("  %s", record.Detail)
			} else if record.Indistinguishable {
				fmt.Printf("  these log records cannot be told apart")
			}
		}
		fmt.Println()
		for _, dest := range record.Destinations {
			fmt.Printf("  %s  %s", dest.Pipeline, dest.Result)
			if dest.Result == audit.ResultDropped || dest.Result == audit.ResultRewritten {
				writeDropFields(dest.Processor, dest.Cause, dest.Condition, dest.Policy, dest.Detail)
				if dest.Result == audit.ResultDropped && record.Indistinguishable && dest.Condition != "" {
					fmt.Printf("  these log records cannot be told apart")
				}
			} else if dest.Detail != "" {
				fmt.Printf("  %s", dest.Detail)
			}
			fmt.Println()
		}
	}
	return nil
}

func writeDropFields(processor, cause, condition, policy, detail string) {
	if processor != "" {
		fmt.Printf("  processor=%s", processor)
	}
	if cause != "" {
		fmt.Printf("  cause=%s", cause)
	}
	if condition != "" {
		fmt.Printf("  condition=%s", condition)
	}
	if policy != "" {
		fmt.Printf("  policy=%s", policy)
	}
	if condition == "" && policy == "" && detail != "" {
		fmt.Printf("  %s", detail)
	}
}

func findFixtures() string {
	candidates := []string{"fixtures"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "fixtures"))
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "fixtures"))
	}
	for _, dir := range candidates {
		if st, err := os.Stat(filepath.Join(dir, "health-filter", "collector.yaml")); err == nil && !st.IsDir() {
			return dir
		}
	}
	return "fixtures"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
