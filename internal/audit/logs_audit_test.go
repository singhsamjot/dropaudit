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

func TestLogsTransformRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-transform-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	health := logByBody(report, "health check")
	if health.Result != ResultRewritten {
		t.Fatalf("health log = %+v", health)
	}
	if health.Processor != "transform/dropbody" {
		t.Fatalf("rewrite processor = %q", health.Processor)
	}
	if health.Result == ResultDropped {
		t.Fatal("rewritten health log was reported as dropped")
	}
	if !strings.Contains(health.Detail, "body=rewritten") {
		t.Fatalf("rewritten fields = %q", health.Detail)
	}
	if logByBody(report, "cart ok").Result != ResultExported {
		t.Fatalf("cart log = %+v", logByBody(report, "cart ok"))
	}
	if logByBody(report, "payment failed").Result != ResultExported {
		t.Fatalf("payment log = %+v", logByBody(report, "payment failed"))
	}
}

func TestLogsDestinationRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-dest-rewrite", nil)
	east := logByBody(report, "east-1")
	if east.Result != ResultRewritten {
		t.Fatalf("east log = %+v", east)
	}
	if east.Result == ResultDropped {
		t.Fatal("rewritten east log was reported as dropped")
	}
	if east.Processor != "transform/dest" {
		t.Fatalf("rewrite processor = %q", east.Processor)
	}
	if !strings.Contains(east.Detail, "body=rewritten") {
		t.Fatalf("rewritten fields = %q", east.Detail)
	}
	dest := destLogByName(east, "logs/east")
	if dest.Result != ResultRewritten {
		t.Fatalf("east destination = %+v", east.Destinations)
	}
	if dest.Processor != "transform/dest" {
		t.Fatalf("east rewrite processor = %q", dest.Processor)
	}
	if destLogByName(east, "logs/other").Result != "" {
		t.Fatalf("east log was named on logs/other: %+v", east.Destinations)
	}
	for _, body := range []string{"west-1", "no-region"} {
		record := logByBody(report, body)
		if record.Result != ResultExported {
			t.Fatalf("%s = %+v", body, record)
		}
		if destLogByName(record, "logs/other").Result != ResultExported {
			t.Fatalf("%s destinations = %+v", body, record.Destinations)
		}
	}
}

func TestLogsCopyDestinationRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-copy-dest-rewrite", nil)
	health := logByBody(report, "health check")
	if health.Result == ResultPartial || health.Result == ResultDropped {
		t.Fatalf("copied rewritten health log = %+v", health)
	}
	if health.Result != ResultRewritten {
		t.Fatalf("copied health log = %+v", health)
	}
	if health.Processor != "transform/archive" {
		t.Fatalf("archive rewrite processor = %q", health.Processor)
	}
	if !strings.Contains(health.Detail, "body=archived") {
		t.Fatalf("rewritten fields = %q", health.Detail)
	}
	archive := destLogByName(health, "logs/archive")
	if archive.Result != ResultRewritten || archive.Processor != "transform/archive" {
		t.Fatalf("archive destination = %+v", archive)
	}
	if destLogByName(health, "logs/other").Result != ResultExported {
		t.Fatalf("other destination = %+v", health.Destinations)
	}
	assertCopyDestinations(t, logByBody(report, "cart ok"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/other":   ResultExported,
	})
	assertCopyDestinations(t, logByBody(report, "payment failed"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/errors":  ResultExported,
	})
}

func TestLogsDestinationRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-route-dest-rewrite-filter", nil)
	east := logByBody(report, "east-1")
	if east.Result != ResultDropped {
		t.Fatalf("east log = %+v", east)
	}
	if east.Processor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", east.Processor)
	}
	if east.Processor == "transform/dest" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if east.Condition != `body == "rewritten"` {
		t.Fatalf("filter condition = %q", east.Condition)
	}
	dest := destLogByName(east, "logs/east")
	if dest.Result != ResultDropped || dest.Processor != "filter/rewritten" {
		t.Fatalf("east destination = %+v", dest)
	}
	if dest.Condition != `body == "rewritten"` {
		t.Fatalf("east filter condition = %q", dest.Condition)
	}
	for _, body := range []string{"west-1", "no-region"} {
		record := logByBody(report, body)
		if record.Result != ResultExported {
			t.Fatalf("%s = %+v", body, record)
		}
		if destLogByName(record, "logs/other").Result != ResultExported {
			t.Fatalf("%s destinations = %+v", body, record.Destinations)
		}
	}
}

func TestLogDedupReportsFromTheExport(t *testing.T) {
	report := runFixture(t, "logs-log-dedup", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if record.Processor != "log_dedup" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if record.Result == ResultDropped {
			t.Fatal("exported health survivor was reported as dropped")
		}
		if !record.Indistinguishable {
			t.Fatalf("identical health logs were told apart: %+v", record)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "log_dedup" {
		t.Fatalf("cart log = %+v", cart)
	}
}

func TestLogDedupOmitsADistinctSpanIDFromTheExport(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-distinct-span-ids", nil)
	kept := logBySpan(report, "1111111111111111")
	if kept.Result != ResultRewritten || kept.Processor != "log_dedup" {
		t.Fatalf("kept health log = %+v", kept)
	}
	omitted := logBySpan(report, "2222222222222222")
	if omitted.Result != ResultDropped || omitted.Processor != "log_dedup" {
		t.Fatalf("omitted health log = %+v", omitted)
	}
	if omitted.Result == ResultRewritten {
		t.Fatal("omitted health log was reported as rewritten")
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "log_dedup" {
		t.Fatalf("cart log = %+v", cart)
	}
}

func TestLogDedupThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-filter-health", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultDropped {
			t.Fatalf("health log = %+v", record)
		}
		if record.Processor != "filter/health" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if record.Result == ResultRewritten {
			t.Fatal("filtered health log was reported as rewritten")
		}
		if record.Condition != `attributes["http.route"] == "/health"` {
			t.Fatalf("health condition = %q", record.Condition)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "log_dedup" {
		t.Fatalf("cart log = %+v", cart)
	}
}

func TestLogDedupThenFilterNamesTheFilterForADistinctHealthLog(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-distinct-filter", nil)
	health := logByBody(report, "health check")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("health log = %+v", health)
	}
	if health.Result == ResultRewritten {
		t.Fatal("filtered health log was reported as rewritten")
	}
	if health.Condition != `attributes["http.route"] == "/health"` {
		t.Fatalf("health condition = %q", health.Condition)
	}
	for _, body := range []string{"cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten || record.Processor != "log_dedup" {
			t.Fatalf("%s = %+v", body, record)
		}
	}
}

func TestDestinationLogDedupReportsFromThatExport(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if destLogByName(record, "logs/app").Result != ResultRewritten {
			t.Fatalf("health destinations = %+v", record.Destinations)
		}
		if destLogByName(record, "logs/app").Processor != "log_dedup" {
			t.Fatalf("health destination processor = %+v", record.Destinations)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if destLogByName(cart, "logs/app").Result != ResultRewritten {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestLogDedupThenTransformRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-transform", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("rewritten cart log was reported as dropped")
	}
	if cart.Processor != "log_dedup,transform/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if !strings.Contains(cart.Detail, "body=rewritten") {
		t.Fatalf("rewritten fields = %q", cart.Detail)
	}
	for _, body := range []string{"health check", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten || record.Processor != "log_dedup" {
			t.Fatalf("%s = %+v", body, record)
		}
	}
}

func TestLogDedupThenAttributesRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-attributes", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten health log was reported as dropped")
		}
		if record.Processor != "log_dedup,attributes/route" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if !strings.Contains(record.Detail, "http.route=/rewritten") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "log_dedup,attributes/route" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("rewritten cart log was reported as dropped")
	}
}

func TestDestinationLogDedupThenTransformRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-transform", nil)
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("rewritten destination cart log was reported as dropped")
	}
	dest := destLogByName(cart, "logs/app")
	if dest.Result != ResultRewritten {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
	if dest.Processor != "log_dedup,transform/cart" {
		t.Fatalf("cart destination processor = %+v", dest)
	}
	for _, record := range logsByBody(report, "health check") {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if destLogByName(record, "logs/app").Result != ResultRewritten {
			t.Fatalf("health destinations = %+v", record.Destinations)
		}
	}
}

func TestLogDedupThenTransformThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-transform-filter", nil)
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultRewritten {
		t.Fatal("filtered rewritten cart log was reported as rewritten")
	}
	if cart.Processor != "filter/rewritten" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Condition != `body == "rewritten"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
	for _, body := range []string{"health check", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten || record.Processor != "log_dedup" {
			t.Fatalf("%s = %+v", body, record)
		}
	}
}

func TestDestinationLogDedupThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-filter", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultDropped {
			t.Fatalf("health log = %+v", record)
		}
		if record.Result == ResultRewritten {
			t.Fatal("filtered destination health log was reported as rewritten")
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultDropped || dest.Processor != "filter/health" {
			t.Fatalf("health destination = %+v", dest)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if destLogByName(cart, "logs/app").Result != ResultRewritten {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestInputLogDedupThenDestinationAttributesRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-input-attributes", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten destination health log was reported as dropped")
		}
		if record.Processor != "log_dedup,attributes/route" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if !strings.Contains(record.Detail, "http.route=/rewritten") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultRewritten || dest.Processor != "log_dedup,attributes/route" {
			t.Fatalf("health destination = %+v", dest)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "log_dedup,attributes/route" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("rewritten destination cart log was reported as dropped")
	}
	if destLogByName(cart, "logs/app").Result != ResultRewritten {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestInputLogDedupThenDestinationTransformRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-input-transform", nil)
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("rewritten destination cart log was reported as dropped")
	}
	if cart.Processor != "log_dedup,transform/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if !strings.Contains(cart.Detail, "body=rewritten") {
		t.Fatalf("rewritten fields = %q", cart.Detail)
	}
	dest := destLogByName(cart, "logs/app")
	if dest.Result != ResultRewritten || dest.Processor != "log_dedup,transform/cart" {
		t.Fatalf("cart destination = %+v", dest)
	}
	for _, record := range logsByBody(report, "health check") {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if destLogByName(record, "logs/app").Result != ResultRewritten {
			t.Fatalf("health destinations = %+v", record.Destinations)
		}
	}
}

func TestInputLogDedupThenDestinationFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-input-filter", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultDropped {
			t.Fatalf("health log = %+v", record)
		}
		if record.Result == ResultRewritten {
			t.Fatal("filtered destination health log was reported as rewritten")
		}
		if record.Processor != "filter/health" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if record.Condition != `attributes["http.route"] == "/health"` {
			t.Fatalf("health condition = %q", record.Condition)
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultDropped || dest.Processor != "filter/health" {
			t.Fatalf("health destination = %+v", dest)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten {
		t.Fatalf("cart log = %+v", cart)
	}
	if destLogByName(cart, "logs/app").Result != ResultRewritten {
		t.Fatalf("cart destinations = %+v", cart.Destinations)
	}
}

func TestInputLogDedupThenDestinationTransformThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-log-dedup-route-input-transform-filter", nil)
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultRewritten {
		t.Fatal("filtered rewritten destination cart log was reported as rewritten")
	}
	if cart.Processor != "filter/rewritten" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Condition != `body == "rewritten"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
	dest := destLogByName(cart, "logs/app")
	if dest.Result != ResultDropped || dest.Processor != "filter/rewritten" {
		t.Fatalf("cart destination = %+v", dest)
	}
	for _, record := range logsByBody(report, "health check") {
		if record.Result != ResultRewritten {
			t.Fatalf("health log = %+v", record)
		}
		if destLogByName(record, "logs/app").Result != ResultRewritten {
			t.Fatalf("health destinations = %+v", record.Destinations)
		}
	}
}

func TestIdenticalDestinationRewrittenLogsCannotBeToldApart(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    default_pipelines: [logs/other]
    table:
      - condition: log.attributes["region"] == "east"
        pipelines: [logs/east]
processors:
  transform/dest:
    error_mode: ignore
    log_statements:
      - context: log
        statements:
          - set(body, "rewritten") where body == "east-1"
exporters:
  debug:
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/east:
      receivers: [routing]
      processors: [transform/dest]
      exporters: [debug]
    logs/other:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-identical-routing", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	var east []LogResult
	for _, record := range report.Logs {
		if record.Body == "east-1" {
			east = append(east, record)
		}
	}
	if len(east) != 2 {
		t.Fatalf("east logs = %+v", report.Logs)
	}
	for _, record := range east {
		if record.Result != ResultRewritten {
			t.Fatalf("identical destination rewritten log = %+v", record)
		}
		if !record.Indistinguishable {
			t.Fatalf("identical destination rewritten log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical destination rewritten log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
	}
	west := logByBody(report, "west-1")
	if west.Result != ResultExported || destLogByName(west, "logs/other").Result != ResultExported {
		t.Fatalf("west-1 = %+v", west)
	}
}

func TestLogsAttributesRewriteIsReportedFromTheRouteExport(t *testing.T) {
	report := runFixture(t, "logs-attributes-route", nil)
	east := logByBody(report, "east-1")
	if east.Result != ResultExported {
		t.Fatalf("east log = %+v", east)
	}
	if destLogByName(east, "logs/east").Result != ResultExported {
		t.Fatalf("east destinations = %+v", east.Destinations)
	}
	for _, body := range []string{"west-1", "no-region"} {
		record := logByBody(report, body)
		if record.Result == ResultDropped {
			t.Fatalf("%s was reported as dropped: %+v", body, record)
		}
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Processor != "attributes/east" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if !strings.Contains(record.Detail, "region=east") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
		if destLogByName(record, "logs/east").Result != ResultExported {
			t.Fatalf("%s destinations = %+v", body, record.Destinations)
		}
		if destLogByName(record, "logs/other").Result != "" {
			t.Fatalf("%s was named on logs/other: %+v", body, record.Destinations)
		}
	}
}

func TestDistinctSpanIDAttributesRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-distinct-span-ids-attributes", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, spanID := range []string{"1111111111111111", "2222222222222222"} {
		record := logBySpan(report, spanID)
		if record.Result != ResultRewritten {
			t.Fatalf("health log %s = %+v", spanID, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten health log was reported as dropped")
		}
		if record.Processor != "attributes/route" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("distinct span id was reported as indistinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "http.route=/rewritten") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "attributes/route" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.SpanID != "" {
		t.Fatalf("invented span id %q", cart.SpanID)
	}
	if !strings.Contains(cart.Detail, "http.route=/rewritten") {
		t.Fatalf("cart rewritten fields = %q", cart.Detail)
	}
}

func TestDistinctSpanIDAttributesRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-distinct-span-ids-attributes-filter", nil)
	for _, spanID := range []string{"1111111111111111", "2222222222222222"} {
		record := logBySpan(report, spanID)
		if record.Result != ResultRewritten || record.Processor != "attributes/route" {
			t.Fatalf("health log %s = %+v", spanID, record)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "attributes/route" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `body == "cart ok"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestIdenticalAttributesRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-identical-attributes", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("identical rewritten log = %+v", record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten identical health log was reported as dropped")
		}
		if record.Processor != "attributes/route" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if !record.Indistinguishable {
			t.Fatalf("identical rewritten log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical rewritten log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
		if !strings.Contains(record.Detail, "http.route=/rewritten") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "attributes/route" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("distinguishable rewritten cart log was reported as dropped")
	}
	if cart.Indistinguishable {
		t.Fatalf("cart log was reported as indistinguishable: %+v", cart)
	}
	if !strings.Contains(cart.Detail, "http.route=/rewritten") {
		t.Fatalf("cart rewritten fields = %q", cart.Detail)
	}
}

func TestIdenticalAttributesRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-identical-attributes-filter", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten || record.Processor != "attributes/route" {
			t.Fatalf("health log = %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical rewritten log did not say the records cannot be told apart: %+v", record)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "attributes/route" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `body == "cart ok"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestIdenticalGroupByAttrsRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-identical-groupbyattrs", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("groupbyattrs health log = %+v", record)
		}
		if record.Processor != "groupbyattrs" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical rewritten log did not say the records cannot be told apart: %+v", record)
		}
		if !strings.Contains(record.Detail, "http.route=/health") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "groupbyattrs" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("distinguishable rewritten cart log was reported as dropped")
	}
	if !strings.Contains(cart.Detail, "http.route=/cart") {
		t.Fatalf("cart rewritten fields = %q", cart.Detail)
	}
}

func TestIdenticalGroupByAttrsRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-identical-groupbyattrs-filter", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultDropped {
			t.Fatalf("health log = %+v", record)
		}
		if record.Processor != "filter/health" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if record.Processor == "groupbyattrs" {
			t.Fatal("rewrite-then-filter drop named the rewriting processor")
		}
		if record.Condition != `body == "health check"` {
			t.Fatalf("health condition = %q", record.Condition)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "groupbyattrs" {
		t.Fatalf("cart log = %+v", cart)
	}
}

func TestIdenticalResourceRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-identical-resource", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultRewritten {
			t.Fatalf("resource health log = %+v", record)
		}
		if record.Processor != "resource" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical rewritten log did not say the records cannot be told apart: %+v", record)
		}
		if !strings.Contains(record.Detail, "service.name=rewritten") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "resource" {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Result == ResultDropped {
		t.Fatal("distinguishable rewritten cart log was reported as dropped")
	}
	if !strings.Contains(cart.Detail, "service.name=rewritten") {
		t.Fatalf("cart rewritten fields = %q", cart.Detail)
	}
}

func TestIdenticalResourceRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-identical-resource-filter", nil)
	health := logsByBody(report, "health check")
	if len(health) != 2 {
		t.Fatalf("health logs = %+v", health)
	}
	for _, record := range health {
		if record.Result != ResultDropped {
			t.Fatalf("health log = %+v", record)
		}
		if record.Processor != "filter/health" {
			t.Fatalf("health processor = %q", record.Processor)
		}
		if record.Processor == "resource" {
			t.Fatal("rewrite-then-filter drop named the rewriting processor")
		}
		if record.Condition != `attributes["http.route"] == "/health"` {
			t.Fatalf("health condition = %q", record.Condition)
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultRewritten || cart.Processor != "resource" {
		t.Fatalf("cart log = %+v", cart)
	}
}

func TestBodyAndTimeRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-body-and-time-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
	}
}

func TestBodyAndTimeRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-body-and-time-rewrite-filter", nil)
	health := logByBody(report, "health check")
	if health.Result != ResultRewritten || health.Processor != "transform/all" {
		t.Fatalf("health log = %+v", health)
	}
	pay := logByBody(report, "payment failed")
	if pay.Result != ResultRewritten || pay.Processor != "transform/all" {
		t.Fatalf("payment log = %+v", pay)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "transform/all" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `attributes["http.route"] == "/cart"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestDestinationBodyAndTimeRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-dest-body-and-time-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("destination rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultRewritten || dest.Processor != "transform/all" {
			t.Fatalf("%s destination = %+v", body, record.Destinations)
		}
	}
}

func TestBodyTimeAndRouteRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-body-time-route-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") || !strings.Contains(record.Detail, "attributes=http.route=/rewritten") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
	}
}

func TestBodyTimeAndRouteRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-body-time-route-rewrite-filter", nil)
	health := logByBody(report, "health check")
	if health.Result != ResultRewritten || health.Processor != "transform/all" {
		t.Fatalf("health log = %+v", health)
	}
	pay := logByBody(report, "payment failed")
	if pay.Result != ResultRewritten || pay.Processor != "transform/all" {
		t.Fatalf("payment log = %+v", pay)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "transform/all" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `time_unix_nano == 1700000000000100001` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestDestinationBodyTimeAndRouteRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-dest-body-time-route-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("destination rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultRewritten || dest.Processor != "transform/all" {
			t.Fatalf("%s destination = %+v", body, record.Destinations)
		}
	}
}

func TestBodyTimeRouteAndResourceRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-body-time-route-resource-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") || !strings.Contains(record.Detail, "attributes=http.route=/rewritten") || !strings.Contains(record.Detail, "resource=service.name=rewritten") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
	}
}

func TestBodyTimeRouteAndResourceRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-body-time-route-resource-rewrite-filter", nil)
	health := logByBody(report, "health check")
	if health.Result != ResultRewritten || health.Processor != "transform/all" {
		t.Fatalf("health log = %+v", health)
	}
	pay := logByBody(report, "payment failed")
	if pay.Result != ResultRewritten || pay.Processor != "transform/all" {
		t.Fatalf("payment log = %+v", pay)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "transform/all" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `time_unix_nano == 1700000000000100001` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestDestinationBodyTimeRouteAndResourceRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-dest-body-time-route-resource-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("destination rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultRewritten || dest.Processor != "transform/all" {
			t.Fatalf("%s destination = %+v", body, record.Destinations)
		}
	}
}

func TestBodyTimeRouteAndObservedTimeRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-body-time-route-observed-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, body := range []string{"health check", "cart ok", "payment failed"} {
		record := logByBody(report, body)
		if record.Result != ResultRewritten {
			t.Fatalf("%s = %+v", body, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten log was reported as dropped")
		}
		if record.Processor != "transform/all" {
			t.Fatalf("%s rewrite processor = %q", body, record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("%s was reported as indistinguishable: %+v", body, record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
		if !strings.Contains(record.Detail, "body=rewritten") || !strings.Contains(record.Detail, "time=") || !strings.Contains(record.Detail, "observed=") || !strings.Contains(record.Detail, "attributes=http.route=/rewritten") {
			t.Fatalf("%s rewritten fields = %q", body, record.Detail)
		}
	}
}

func TestDistinctSpanIDRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-distinct-span-id-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	rewrittenSpans := map[string]bool{}
	for _, spanID := range []string{"1111111111111111", "2222222222222222"} {
		record := logBySpan(report, spanID)
		if record.Result != ResultRewritten {
			t.Fatalf("health log %s = %+v", spanID, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("rewritten health log was reported as dropped")
		}
		if record.Processor != "transform/span" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("distinct rewritten span id was reported as indistinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "span=") {
			t.Fatalf("rewritten fields = %q", record.Detail)
		}
		if strings.Contains(record.Detail, "span=bbbbbbbbbbbbbbbb") {
			rewrittenSpans["bbbbbbbbbbbbbbbb"] = true
		}
		if strings.Contains(record.Detail, "span=cccccccccccccccc") {
			rewrittenSpans["cccccccccccccccc"] = true
		}
	}
	if !rewrittenSpans["bbbbbbbbbbbbbbbb"] || !rewrittenSpans["cccccccccccccccc"] {
		t.Fatalf("rewritten span ids = %v logs=%+v", rewrittenSpans, report.Logs)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultExported {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.SpanID != "" {
		t.Fatalf("invented span id %q", cart.SpanID)
	}
}

func TestDistinctSpanIDRewriteThenFilterNamesTheFilter(t *testing.T) {
	report := runFixture(t, "logs-distinct-span-id-rewrite-filter", nil)
	for _, spanID := range []string{"1111111111111111", "2222222222222222"} {
		record := logBySpan(report, spanID)
		if record.Result != ResultRewritten || record.Processor != "transform/span" {
			t.Fatalf("health log %s = %+v", spanID, record)
		}
		if record.Processor == "filter/cart" {
			t.Fatal("exported rewritten health log was named as the cart filter")
		}
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultDropped {
		t.Fatalf("cart log = %+v", cart)
	}
	if cart.Processor != "filter/cart" {
		t.Fatalf("cart processor = %q", cart.Processor)
	}
	if cart.Processor == "transform/span" {
		t.Fatal("rewrite-then-filter drop named the rewriting processor")
	}
	if cart.Condition != `body == "cart ok"` {
		t.Fatalf("cart condition = %q", cart.Condition)
	}
}

func TestDestinationDistinctSpanIDRewriteIsNotADrop(t *testing.T) {
	report := runFixture(t, "logs-route-dest-span-rewrite", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	rewrittenSpans := map[string]bool{}
	for _, spanID := range []string{"1111111111111111", "2222222222222222"} {
		record := logBySpan(report, spanID)
		if record.Result != ResultRewritten {
			t.Fatalf("health log %s = %+v", spanID, record)
		}
		if record.Result == ResultDropped {
			t.Fatal("destination rewritten health log was reported as dropped")
		}
		if record.Processor != "transform/span" {
			t.Fatalf("health rewrite processor = %q", record.Processor)
		}
		if record.Indistinguishable {
			t.Fatalf("distinct rewritten span id was reported as indistinguishable: %+v", record)
		}
		if strings.Contains(record.Detail, "span=bbbbbbbbbbbbbbbb") {
			rewrittenSpans["bbbbbbbbbbbbbbbb"] = true
		}
		if strings.Contains(record.Detail, "span=cccccccccccccccc") {
			rewrittenSpans["cccccccccccccccc"] = true
		}
		dest := destLogByName(record, "logs/app")
		if dest.Result != ResultRewritten || dest.Processor != "transform/span" {
			t.Fatalf("health destination = %+v", record.Destinations)
		}
	}
	if !rewrittenSpans["bbbbbbbbbbbbbbbb"] || !rewrittenSpans["cccccccccccccccc"] {
		t.Fatalf("rewritten span ids = %v logs=%+v", rewrittenSpans, report.Logs)
	}
	cart := logByBody(report, "cart ok")
	if cart.Result != ResultExported {
		t.Fatalf("cart log = %+v", cart)
	}
	if destLogByName(cart, "logs/app").Result != ResultExported {
		t.Fatalf("cart destination = %+v", cart.Destinations)
	}
}

func TestIdenticalRewrittenLogsCannotBeToldApart(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
processors:
  transform/dropbody:
    error_mode: ignore
    log_statements:
      - context: log
        statements:
          - set(body, "rewritten") where attributes["http.route"] == "/health"
exporters:
  debug:
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [transform/dropbody]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-identical-health", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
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
		if record.Result != ResultRewritten {
			t.Fatalf("identical rewritten log = %+v", record)
		}
		if !record.Indistinguishable {
			t.Fatalf("identical rewritten log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical rewritten log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
	}
	if logByBody(report, "cart ok").Result != ResultExported {
		t.Fatalf("cart log = %+v", logByBody(report, "cart ok"))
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

func TestLogsRoutingNamesEveryExportingDestination(t *testing.T) {
	report := runFixture(t, "logs-routing", nil)
	east := logByBody(report, "east-1")
	if east.Result != ResultExported {
		t.Fatalf("east log = %+v", east)
	}
	if destLogByName(east, "logs/east").Result != ResultExported {
		t.Fatalf("east destinations = %+v", east.Destinations)
	}
	if destLogByName(east, "logs/other").Result != "" {
		t.Fatalf("east log was also named on logs/other: %+v", east.Destinations)
	}
	for _, body := range []string{"west-1", "no-region"} {
		record := logByBody(report, body)
		if record.Result != ResultExported {
			t.Fatalf("%s = %+v", body, record)
		}
		if destLogByName(record, "logs/other").Result != ResultExported {
			t.Fatalf("%s destinations = %+v", body, record.Destinations)
		}
		if destLogByName(record, "logs/east").Result != "" {
			t.Fatalf("%s was named on logs/east: %+v", body, record.Destinations)
		}
	}
}

func TestUnmatchedLogsFollowThePinnedCollectorExport(t *testing.T) {
	report := runFixture(t, "logs-route-unmatched", nil)
	east := logByBody(report, "east-1")
	if east.Result != ResultExported {
		t.Fatalf("matched log = %+v", east)
	}
	if destLogByName(east, "logs/east").Result != ResultExported {
		t.Fatalf("matched destinations = %+v", east.Destinations)
	}
	for _, body := range []string{"west-1", "no-region"} {
		record := logByBody(report, body)
		if record.Result != ResultDropped {
			t.Fatalf("%s was omitted by the pinned Collector and reported as %+v", body, record)
		}
		if record.Processor != "routing" {
			t.Fatalf("%s drop named %q, want the routing connector", body, record.Processor)
		}
		if record.Condition != `log.attributes["region"] == "east"` {
			t.Fatalf("%s condition = %q", body, record.Condition)
		}
	}
}

func TestLogsDestinationFilterIsNamedInsteadOfTheRouter(t *testing.T) {
	report := runFixture(t, "logs-route-dest-filter", nil)
	health := logByBody(report, "east-health")
	if health.Result != ResultDropped || health.Processor != "filter/health" {
		t.Fatalf("destination drop = %+v", health)
	}
	if health.Processor == "routing" {
		t.Fatal("destination filter drop was reported as the router")
	}
	if health.Condition != `body == "east-health"` {
		t.Fatalf("destination filter condition = %q", health.Condition)
	}
	if destLogByName(health, "logs/east").Processor != "filter/health" {
		t.Fatalf("east destination = %+v", health.Destinations)
	}
	errLog := logByBody(report, "east-error")
	if errLog.Result != ResultExported || destLogByName(errLog, "logs/east").Result != ResultExported {
		t.Fatalf("east-error = %+v", errLog)
	}
	west := logByBody(report, "west-1")
	if west.Result != ResultExported || destLogByName(west, "logs/other").Result != ResultExported {
		t.Fatalf("west-1 = %+v", west)
	}
}

func TestIdenticalRoutedLogsCannotBeToldApart(t *testing.T) {
	report := runFixture(t, "logs-identical-routing", nil)
	var east []LogResult
	for _, record := range report.Logs {
		if record.Body == "east-1" {
			east = append(east, record)
		}
	}
	if len(east) != 2 {
		t.Fatalf("east logs = %+v", report.Logs)
	}
	for _, record := range east {
		if record.Result != ResultExported {
			t.Fatalf("east log = %+v", record)
		}
		if destLogByName(record, "logs/east").Result != ResultExported {
			t.Fatalf("east destinations = %+v", record.Destinations)
		}
		if !record.Indistinguishable {
			t.Fatalf("identical east log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical east log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
	}
	west := logByBody(report, "west-1")
	if west.Result != ResultExported || destLogByName(west, "logs/other").Result != ResultExported {
		t.Fatalf("west-1 = %+v", west)
	}
}

func TestLogsResourceRouteIsReportedFromTheExport(t *testing.T) {
	report := runFixture(t, "logs-route-resource", nil)
	if len(report.Logs) != 3 {
		t.Fatalf("logs = %+v", report.Logs)
	}
	for _, record := range report.Logs {
		if record.Result != ResultExported {
			t.Fatalf("resource-routed log = %+v", record)
		}
		if destLogByName(record, "logs/checkout").Result != ResultExported {
			t.Fatalf("resource destinations = %+v", record.Destinations)
		}
		if record.Condition != "" {
			t.Fatalf("resource evaluation was reported as identifying one log record: %+v", record)
		}
	}
}

func TestLogsCopyRouteNamesEveryExportingDestination(t *testing.T) {
	report := runFixture(t, "logs-route-copy", nil)
	assertCopyDestinations(t, logByBody(report, "health check"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/other":   ResultExported,
	})
	assertCopyDestinations(t, logByBody(report, "cart ok"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/other":   ResultExported,
	})
	payment := logByBody(report, "payment failed")
	assertCopyDestinations(t, payment, ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/errors":  ResultExported,
	})
	for _, record := range report.Logs {
		if record.Condition != "" {
			t.Fatalf("copy route named a condition for an exported record: %+v", record)
		}
		if strings.Contains(record.Detail, "true") {
			t.Fatalf("copy route() where true was reported as identifying one log record: %+v", record)
		}
	}
}

func TestLogsCopyDestinationDropIsNamedBesideTheOtherExport(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    default_pipelines: [logs/other]
    table:
      - condition: "true"
        action: copy
        pipelines: [logs/archive]
      - condition: log.body == "payment failed"
        pipelines: [logs/errors]
processors:
  filter/errors:
    error_mode: ignore
    logs:
      log_record:
        - 'body == "payment failed"'
exporters:
  debug:
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/archive:
      receivers: [routing]
      exporters: [debug]
    logs/errors:
      receivers: [routing]
      processors: [filter/errors]
      exporters: [debug]
    logs/other:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-route-copy", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	payment := logByBody(report, "payment failed")
	if payment.Result != ResultPartial {
		t.Fatalf("copied payment log = %+v", payment)
	}
	archive := destLogByName(payment, "logs/archive")
	if archive.Result != ResultExported {
		t.Fatalf("archive destination = %+v", payment.Destinations)
	}
	errors := destLogByName(payment, "logs/errors")
	if errors.Result != ResultDropped || errors.Processor != "filter/errors" {
		t.Fatalf("errors destination = %+v", errors)
	}
	if errors.Condition != `body == "payment failed"` {
		t.Fatalf("errors filter condition = %q", errors.Condition)
	}
	assertCopyDestinations(t, logByBody(report, "health check"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/other":   ResultExported,
	})
}

func TestLogsCopyArchiveDropIsNamedBesideTheOtherExport(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    default_pipelines: [logs/other]
    table:
      - condition: "true"
        action: copy
        pipelines: [logs/archive]
      - condition: log.body == "payment failed"
        pipelines: [logs/errors]
processors:
  filter/health:
    error_mode: ignore
    logs:
      log_record:
        - 'body == "health check"'
exporters:
  debug:
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/archive:
      receivers: [routing]
      processors: [filter/health]
      exporters: [debug]
    logs/errors:
      receivers: [routing]
      exporters: [debug]
    logs/other:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-route-copy", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	health := logByBody(report, "health check")
	if health.Result != ResultPartial {
		t.Fatalf("copied health log = %+v", health)
	}
	archive := destLogByName(health, "logs/archive")
	if archive.Result != ResultDropped || archive.Processor != "filter/health" {
		t.Fatalf("archive destination = %+v", archive)
	}
	if archive.Condition != `body == "health check"` {
		t.Fatalf("archive filter condition = %q", archive.Condition)
	}
	other := destLogByName(health, "logs/other")
	if other.Result != ResultExported {
		t.Fatalf("other destination = %+v", health.Destinations)
	}
	assertCopyDestinations(t, logByBody(report, "payment failed"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/errors":  ResultExported,
	})
}

func TestUnmatchedLogsCopyFollowsThePinnedCollectorExport(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "collector.yaml")
	body := `
receivers:
  otlp:
    protocols:
      http:
connectors:
  routing:
    table:
      - condition: log.body == "payment failed"
        action: copy
        pipelines: [logs/errors]
exporters:
  debug:
service:
  pipelines:
    logs/in:
      receivers: [otlp]
      exporters: [routing]
    logs/errors:
      receivers: [routing]
      exporters: [debug]
`
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  cfg,
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-route-copy", "capture.json"),
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	payment := logByBody(report, "payment failed")
	if payment.Result != ResultExported || destLogByName(payment, "logs/errors").Result != ResultExported {
		t.Fatalf("matched copy log = %+v", payment)
	}
	for _, body := range []string{"health check", "cart ok"} {
		record := logByBody(report, body)
		if record.Result != ResultDropped {
			t.Fatalf("%s was omitted by the pinned Collector and reported as %+v", body, record)
		}
		if record.Processor != "routing" {
			t.Fatalf("%s drop named %q, want the routing connector", body, record.Processor)
		}
		if record.Condition != `log.body == "payment failed"` {
			t.Fatalf("%s condition = %q", body, record.Condition)
		}
	}
}

func TestIdenticalCopiedLogsCannotBeToldApart(t *testing.T) {
	bin := requireCollector(t)
	dir := t.TempDir()
	capturePath := filepath.Join(dir, "capture.json")
	capture := `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"scope":{"name":"dropaudit.fixture"},"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"payment failed"},"attributes":[{"key":"http.route","value":{"stringValue":"/pay"}}]},{"timeUnixNano":"1700000000000000000","body":{"stringValue":"payment failed"},"attributes":[{"key":"http.route","value":{"stringValue":"/pay"}}]},{"timeUnixNano":"1700000000000100000","body":{"stringValue":"cart ok"},"attributes":[{"key":"http.route","value":{"stringValue":"/cart"}}]}]}]}]}`
	if err := os.WriteFile(capturePath, []byte(capture), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join("..", "..", "fixtures", "logs-route-copy", "collector.yaml"),
		CapturePath: capturePath,
		Collector:   bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	var payment []LogResult
	for _, record := range report.Logs {
		if record.Body == "payment failed" {
			payment = append(payment, record)
		}
	}
	if len(payment) != 2 {
		t.Fatalf("payment logs = %+v", report.Logs)
	}
	for _, record := range payment {
		assertCopyDestinations(t, record, ResultExported, map[string]string{
			"logs/archive": ResultExported,
			"logs/errors":  ResultExported,
		})
		if !record.Indistinguishable {
			t.Fatalf("identical copied log was reported as distinguishable: %+v", record)
		}
		if !strings.Contains(record.Detail, "cannot be told apart") {
			t.Fatalf("identical copied log did not say the records cannot be told apart: %+v", record)
		}
		if record.SpanID != "" {
			t.Fatalf("invented span id %q", record.SpanID)
		}
	}
	assertCopyDestinations(t, logByBody(report, "cart ok"), ResultExported, map[string]string{
		"logs/archive": ResultExported,
		"logs/other":   ResultExported,
	})
}

func assertCopyDestinations(t *testing.T, record LogResult, result string, want map[string]string) {
	t.Helper()
	if record.Result != result {
		t.Fatalf("log %s = %+v", record.Body, record)
	}
	if len(record.Destinations) != len(want) {
		t.Fatalf("log %s destinations = %+v, want %v", record.Body, record.Destinations, want)
	}
	for name, destResult := range want {
		got := destLogByName(record, name)
		if got.Result != destResult {
			t.Fatalf("log %s destination %s = %+v", record.Body, name, record.Destinations)
		}
	}
}

func TestLogsMetadataRouteIsRefused(t *testing.T) {
	bin := requireCollector(t)
	_, err := Run(context.Background(), Options{
		ConfigPath:  filepath.Join("..", "..", "fixtures", "logs-route-metadata", "collector.yaml"),
		CapturePath: filepath.Join("..", "..", "fixtures", "logs-route-metadata", "capture.json"),
		Collector:   bin,
	})
	if err == nil {
		t.Fatal("expected the logs metadata route to be refused")
	}
	if !strings.Contains(err.Error(), "request metadata") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "logs/other") || strings.Contains(err.Error(), "logs/acme") {
		t.Fatalf("refusal named a destination: %v", err)
	}
}

func destLogByName(record LogResult, name string) DestResult {
	for _, dest := range record.Destinations {
		if dest.Pipeline == name {
			return dest
		}
	}
	return DestResult{}
}

func TestPinnedCollectorLogsRouting(t *testing.T) {
	bin := requireCollector(t)
	routed := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-routing", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-routing", "capture.json"))
	if routed.Status != 200 {
		t.Fatalf("logs-routing status %d", routed.Status)
	}
	if logBodies(routed.Exports["logs/east"])["east-1"] != 1 {
		t.Fatalf("east export = %v", logBodies(routed.Exports["logs/east"]))
	}
	if logBodies(routed.Exports["logs/other"])["west-1"] != 1 || logBodies(routed.Exports["logs/other"])["no-region"] != 1 {
		t.Fatalf("default export = %v", logBodies(routed.Exports["logs/other"]))
	}
	if logBodies(routed.Exports["logs/east"])["west-1"] != 0 || logBodies(routed.Exports["logs/other"])["east-1"] != 0 {
		t.Fatalf("exports crossed destinations: east=%v other=%v", logBodies(routed.Exports["logs/east"]), logBodies(routed.Exports["logs/other"]))
	}
	if !routeNamedForBody(routed.Hits, "east-1", `log.attributes["region"] == "east"`, true) {
		t.Fatalf("Collector did not identify the east route for east-1:\n%s", routed.Logs)
	}
	if !routeNamedForBody(routed.Hits, "west-1", `log.attributes["region"] == "east"`, false) {
		t.Fatalf("Collector did not identify the unmatched east route for west-1:\n%s", routed.Logs)
	}

	unmatched := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-unmatched", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-unmatched", "capture.json"))
	if logBodies(unmatched.Exports["logs/east"])["east-1"] != 1 {
		t.Fatalf("unmatched east export = %v", logBodies(unmatched.Exports["logs/east"]))
	}
	if logBodies(unmatched.Exports["logs/east"])["west-1"] != 0 || logBodies(unmatched.Exports["logs/east"])["no-region"] != 0 {
		t.Fatalf("unmatched logs were exported: %v", logBodies(unmatched.Exports["logs/east"]))
	}

	filtered := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-dest-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-dest-filter", "capture.json"))
	if logBodies(filtered.Exports["logs/east"])["east-health"] != 0 {
		t.Fatalf("east-health was exported: %v", logBodies(filtered.Exports["logs/east"]))
	}
	if logBodies(filtered.Exports["logs/east"])["east-error"] != 1 {
		t.Fatalf("east-error export = %v", logBodies(filtered.Exports["logs/east"]))
	}
	if logBodies(filtered.Exports["logs/other"])["west-1"] != 1 {
		t.Fatalf("west-1 export = %v", logBodies(filtered.Exports["logs/other"]))
	}
	if !healthConditionNamed(filtered.FilterHits, "east-health", `body == "east-health"`) {
		t.Fatalf("Collector did not name the destination filter:\n%s", filtered.Logs)
	}

	identical := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-identical-routing", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-identical-routing", "capture.json"))
	if logBodies(identical.Exports["logs/east"])["east-1"] != 2 {
		t.Fatalf("identical east export = %v", logBodies(identical.Exports["logs/east"]))
	}
	matched := matchedRouteContexts(identical.Hits, "east-1")
	if len(matched) != 2 {
		t.Fatalf("identical east route contexts = %d", len(matched))
	}
	if matched[0] != matched[1] {
		t.Fatalf("identical east route contexts differed:\n%s\n%s", matched[0], matched[1])
	}

	resource := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-resource", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-resource", "capture.json"))
	if logBodies(resource.Exports["logs/checkout"])["east-1"] != 1 || logBodies(resource.Exports["logs/checkout"])["west-1"] != 1 || logBodies(resource.Exports["logs/checkout"])["no-region"] != 1 {
		t.Fatalf("resource export = %v", logBodies(resource.Exports["logs/checkout"]))
	}
	if resourceRouteHadLogRecord(resource.Hits) {
		t.Fatalf("resource route TransformContext included log_record:\n%s", resource.Logs)
	}

	copied := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-copy", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-copy", "capture.json"))
	if logBodies(copied.Exports["logs/archive"])["health check"] != 1 || logBodies(copied.Exports["logs/archive"])["cart ok"] != 1 || logBodies(copied.Exports["logs/archive"])["payment failed"] != 1 {
		t.Fatalf("copy archive export = %v", logBodies(copied.Exports["logs/archive"]))
	}
	if logBodies(copied.Exports["logs/errors"])["payment failed"] != 1 || logBodies(copied.Exports["logs/errors"])["health check"] != 0 || logBodies(copied.Exports["logs/errors"])["cart ok"] != 0 {
		t.Fatalf("copy errors export = %v", logBodies(copied.Exports["logs/errors"]))
	}
	if logBodies(copied.Exports["logs/other"])["health check"] != 1 || logBodies(copied.Exports["logs/other"])["cart ok"] != 1 || logBodies(copied.Exports["logs/other"])["payment failed"] != 0 {
		t.Fatalf("copy other export = %v", logBodies(copied.Exports["logs/other"]))
	}
	if copyRouteHadLogRecord(copied.Hits) {
		t.Fatalf("copy route() where true included log_record:\n%s", copied.Logs)
	}
	if !routeNamedForBody(copied.Hits, "payment failed", `log.body == "payment failed"`, true) {
		t.Fatalf("Collector did not identify the payment copy condition:\n%s", copied.Logs)
	}
	if !routeNamedForBody(copied.Hits, "health check", `log.body == "payment failed"`, false) {
		t.Fatalf("Collector did not identify the unmatched payment condition for health check:\n%s", copied.Logs)
	}

	destRewrite := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-dest-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-dest-rewrite", "capture.json"))
	if destRewrite.Status != 200 {
		t.Fatalf("destination rewrite status %d", destRewrite.Status)
	}
	if logBodies(destRewrite.Exports["logs/east"])["rewritten"] != 1 || logBodies(destRewrite.Exports["logs/east"])["east-1"] != 0 {
		t.Fatalf("destination rewrite east export = %v", logBodies(destRewrite.Exports["logs/east"]))
	}
	if logBodies(destRewrite.Exports["logs/other"])["west-1"] != 1 || logBodies(destRewrite.Exports["logs/other"])["no-region"] != 1 {
		t.Fatalf("destination rewrite other export = %v", logBodies(destRewrite.Exports["logs/other"]))
	}

	copyRewrite := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-copy-dest-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-copy-dest-rewrite", "capture.json"))
	if logBodies(copyRewrite.Exports["logs/archive"])["archived"] != 1 || logBodies(copyRewrite.Exports["logs/archive"])["health check"] != 0 {
		t.Fatalf("copy archive rewrite export = %v", logBodies(copyRewrite.Exports["logs/archive"]))
	}
	if logBodies(copyRewrite.Exports["logs/other"])["health check"] != 1 {
		t.Fatalf("copy other export = %v", logBodies(copyRewrite.Exports["logs/other"]))
	}

	rewriteFilter := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-dest-rewrite-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-dest-rewrite-filter", "capture.json"))
	if logBodies(rewriteFilter.Exports["logs/east"])["east-1"] != 0 || logBodies(rewriteFilter.Exports["logs/east"])["rewritten"] != 0 {
		t.Fatalf("rewrite-then-filter east export = %v", logBodies(rewriteFilter.Exports["logs/east"]))
	}
	if logBodies(rewriteFilter.Exports["logs/other"])["west-1"] != 1 || logBodies(rewriteFilter.Exports["logs/other"])["no-region"] != 1 {
		t.Fatalf("rewrite-then-filter other export = %v", logBodies(rewriteFilter.Exports["logs/other"]))
	}
	if !healthConditionNamed(rewriteFilter.FilterHits, "rewritten", `body == "rewritten"`) {
		t.Fatalf("Collector did not name the rewritten destination filter:\n%s", rewriteFilter.Logs)
	}

	destBodyTime := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-dest-body-and-time-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-dest-body-and-time-rewrite", "capture.json"))
	if destBodyTime.Status != 200 {
		t.Fatalf("destination body-and-time rewrite status %d", destBodyTime.Status)
	}
	if logBodies(destBodyTime.Exports["logs/app"])["rewritten"] != 3 {
		t.Fatalf("destination body-and-time rewrite export = %v", logBodies(destBodyTime.Exports["logs/app"]))
	}
	destRoutes := map[string]int{}
	for _, record := range destBodyTime.Exports["logs/app"] {
		destRoutes[record.Attributes["http.route"]]++
		if record.Body != "rewritten" {
			t.Fatalf("destination body-and-time rewrite kept body %q", record.Body)
		}
	}
	if destRoutes["/health"] != 1 || destRoutes["/cart"] != 1 || destRoutes["/pay"] != 1 {
		t.Fatalf("destination body-and-time rewrite routes = %v", destRoutes)
	}

	destSpan := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-route-dest-span-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-route-dest-span-rewrite", "capture.json"))
	if destSpan.Status != 200 {
		t.Fatalf("destination span rewrite status %d", destSpan.Status)
	}
	if logBodies(destSpan.Exports["logs/app"])["health check"] != 2 || logBodies(destSpan.Exports["logs/app"])["cart ok"] != 1 {
		t.Fatalf("destination span rewrite export = %v", logBodies(destSpan.Exports["logs/app"]))
	}
	destSpans := map[string]int{}
	for _, record := range destSpan.Exports["logs/app"] {
		if record.Body == "health check" {
			destSpans[record.SpanID]++
		}
	}
	if destSpans["bbbbbbbbbbbbbbbb"] != 1 || destSpans["cccccccccccccccc"] != 1 || destSpans["1111111111111111"] != 0 || destSpans["2222222222222222"] != 0 {
		t.Fatalf("destination span rewrite spans = %v", destSpans)
	}

	attrs := replayPinnedLogsRouting(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-attributes-route", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-attributes-route", "capture.json"))
	if attrs.Status != 200 {
		t.Fatalf("attributes route status %d", attrs.Status)
	}
	if logBodies(attrs.Exports["logs/east"])["east-1"] != 1 || logBodies(attrs.Exports["logs/east"])["west-1"] != 1 || logBodies(attrs.Exports["logs/east"])["no-region"] != 1 {
		t.Fatalf("attributes east export = %v", logBodies(attrs.Exports["logs/east"]))
	}
	if logBodies(attrs.Exports["logs/other"])["west-1"] != 0 || logBodies(attrs.Exports["logs/other"])["no-region"] != 0 {
		t.Fatalf("attributes other export = %v", logBodies(attrs.Exports["logs/other"]))
	}
	for _, record := range attrs.Exports["logs/east"] {
		if record.Attributes["region"] != "east" {
			t.Fatalf("exported record missing rewritten region: %+v", record)
		}
	}
}

func TestPinnedCollectorLogsMetadataDependsOnHeader(t *testing.T) {
	bin := requireCollector(t)
	cfg := filepath.Join("..", "..", "fixtures", "logs-route-metadata", "collector.yaml")
	capturePath := filepath.Join("..", "..", "fixtures", "logs-route-metadata", "capture.json")
	withHeader := replayPinnedLogsRoutingHeader(t, bin.Path, cfg, capturePath, "X-Tenant: acme", true)
	if logBodies(withHeader.Exports["logs/acme"])["east-1"] != 1 || logBodies(withHeader.Exports["logs/other"])["east-1"] != 0 {
		t.Fatalf("metadata with header exports acme=%v other=%v", logBodies(withHeader.Exports["logs/acme"]), logBodies(withHeader.Exports["logs/other"]))
	}
	if metadataRouteHadLogRecord(withHeader.Hits) {
		t.Fatalf("metadata route TransformContext included log_record:\n%s", withHeader.Logs)
	}
	noHeader := replayPinnedLogsRoutingHeader(t, bin.Path, cfg, capturePath, "", true)
	if logBodies(noHeader.Exports["logs/other"])["east-1"] != 1 || logBodies(noHeader.Exports["logs/acme"])["east-1"] != 0 {
		t.Fatalf("metadata without header exports acme=%v other=%v", logBodies(noHeader.Exports["logs/acme"]), logBodies(noHeader.Exports["logs/other"]))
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

	rewritten := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-transform-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-transform-rewrite", "capture.json"))
	if rewritten.Status != 200 {
		t.Fatalf("transform rewrite status %d", rewritten.Status)
	}
	if logBodies(rewritten.Exported)["rewritten"] != 1 || logBodies(rewritten.Exported)["health check"] != 0 {
		t.Fatalf("transform export bodies = %v", logBodies(rewritten.Exported))
	}
	if logBodies(rewritten.Exported)["cart ok"] != 1 || logBodies(rewritten.Exported)["payment failed"] != 1 {
		t.Fatalf("transform export = %v", logBodies(rewritten.Exported))
	}
	if len(rewritten.Exported) != 3 {
		t.Fatalf("transform exported %d records", len(rewritten.Exported))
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

	rewrittenAll := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-and-time-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-and-time-rewrite", "capture.json"))
	if rewrittenAll.Status != 200 {
		t.Fatalf("body-and-time rewrite status %d", rewrittenAll.Status)
	}
	if logBodies(rewrittenAll.Exported)["rewritten"] != 3 {
		t.Fatalf("body-and-time rewrite export = %v", logBodies(rewrittenAll.Exported))
	}
	routes := map[string]int{}
	times := map[string]int{}
	for _, record := range rewrittenAll.Exported {
		routes[record.Attributes["http.route"]]++
		times[record.TimeUnixNano]++
		if record.Body != "rewritten" {
			t.Fatalf("body-and-time rewrite kept body %q", record.Body)
		}
	}
	if routes["/health"] != 1 || routes["/cart"] != 1 || routes["/pay"] != 1 {
		t.Fatalf("body-and-time rewrite routes = %v", routes)
	}
	if len(times) != 3 {
		t.Fatalf("body-and-time rewrite times = %v", times)
	}

	rewriteFilter := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-and-time-rewrite-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-and-time-rewrite-filter", "capture.json"))
	if logBodies(rewriteFilter.Exported)["rewritten"] != 2 {
		t.Fatalf("body-and-time rewrite-then-filter export = %v", logBodies(rewriteFilter.Exported))
	}
	filterRoutes := map[string]int{}
	for _, record := range rewriteFilter.Exported {
		filterRoutes[record.Attributes["http.route"]]++
	}
	if filterRoutes["/health"] != 1 || filterRoutes["/pay"] != 1 || filterRoutes["/cart"] != 0 {
		t.Fatalf("body-and-time rewrite-then-filter routes = %v", filterRoutes)
	}

	routeRewrite := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-time-route-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-time-route-rewrite", "capture.json"))
	if routeRewrite.Status != 200 {
		t.Fatalf("body-time-route rewrite status %d", routeRewrite.Status)
	}
	if logBodies(routeRewrite.Exported)["rewritten"] != 3 {
		t.Fatalf("body-time-route rewrite export = %v", logBodies(routeRewrite.Exported))
	}
	routeTimes := map[string]int{}
	for _, record := range routeRewrite.Exported {
		routeTimes[record.TimeUnixNano]++
		if record.Body != "rewritten" {
			t.Fatalf("body-time-route rewrite kept body %q", record.Body)
		}
		if record.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("body-time-route rewrite kept route %q", record.Attributes["http.route"])
		}
	}
	if routeTimes["1700000000000000001"] != 1 || routeTimes["1700000000000100001"] != 1 || routeTimes["1700000000000200001"] != 1 {
		t.Fatalf("body-time-route rewrite times = %v", routeTimes)
	}

	routeRewriteFilter := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-time-route-rewrite-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-time-route-rewrite-filter", "capture.json"))
	if logBodies(routeRewriteFilter.Exported)["rewritten"] != 2 {
		t.Fatalf("body-time-route rewrite-then-filter export = %v", logBodies(routeRewriteFilter.Exported))
	}
	filterTimes := map[string]int{}
	for _, record := range routeRewriteFilter.Exported {
		filterTimes[record.TimeUnixNano]++
	}
	if filterTimes["1700000000000000001"] != 1 || filterTimes["1700000000000200001"] != 1 || filterTimes["1700000000000100001"] != 0 {
		t.Fatalf("body-time-route rewrite-then-filter times = %v", filterTimes)
	}

	resourceRewrite := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-time-route-resource-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-time-route-resource-rewrite", "capture.json"))
	if resourceRewrite.Status != 200 {
		t.Fatalf("body-time-route-resource rewrite status %d", resourceRewrite.Status)
	}
	if logBodies(resourceRewrite.Exported)["rewritten"] != 3 {
		t.Fatalf("body-time-route-resource rewrite export = %v", logBodies(resourceRewrite.Exported))
	}
	resourceTimes := map[string]int{}
	for _, record := range resourceRewrite.Exported {
		resourceTimes[record.TimeUnixNano]++
		if record.Body != "rewritten" {
			t.Fatalf("body-time-route-resource rewrite kept body %q", record.Body)
		}
		if record.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("body-time-route-resource rewrite kept route %q", record.Attributes["http.route"])
		}
		if record.ResourceAttributes["service.name"] != "rewritten" {
			t.Fatalf("body-time-route-resource rewrite kept resource %q", record.ResourceAttributes["service.name"])
		}
	}
	if resourceTimes["1700000000000000001"] != 1 || resourceTimes["1700000000000100001"] != 1 || resourceTimes["1700000000000200001"] != 1 {
		t.Fatalf("body-time-route-resource rewrite times = %v", resourceTimes)
	}

	resourceRewriteFilter := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-time-route-resource-rewrite-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-time-route-resource-rewrite-filter", "capture.json"))
	if logBodies(resourceRewriteFilter.Exported)["rewritten"] != 2 {
		t.Fatalf("body-time-route-resource rewrite-then-filter export = %v", logBodies(resourceRewriteFilter.Exported))
	}
	resourceFilterTimes := map[string]int{}
	for _, record := range resourceRewriteFilter.Exported {
		resourceFilterTimes[record.TimeUnixNano]++
	}
	if resourceFilterTimes["1700000000000000001"] != 1 || resourceFilterTimes["1700000000000200001"] != 1 || resourceFilterTimes["1700000000000100001"] != 0 {
		t.Fatalf("body-time-route-resource rewrite-then-filter times = %v", resourceFilterTimes)
	}

	observedRewrite := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-body-time-route-observed-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-body-time-route-observed-rewrite", "capture.json"))
	if observedRewrite.Status != 200 {
		t.Fatalf("body-time-route-observed rewrite status %d", observedRewrite.Status)
	}
	if logBodies(observedRewrite.Exported)["rewritten"] != 3 {
		t.Fatalf("body-time-route-observed rewrite export = %v", logBodies(observedRewrite.Exported))
	}
	observedTimes := map[string]int{}
	for _, record := range observedRewrite.Exported {
		observedTimes[record.TimeUnixNano]++
		if record.Body != "rewritten" {
			t.Fatalf("body-time-route-observed rewrite kept body %q", record.Body)
		}
		if record.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("body-time-route-observed rewrite kept route %q", record.Attributes["http.route"])
		}
		if record.ObservedTimeUnixNano != "1" {
			t.Fatalf("body-time-route-observed rewrite kept observed time %q", record.ObservedTimeUnixNano)
		}
	}
	if observedTimes["1700000000000000001"] != 1 || observedTimes["1700000000000100001"] != 1 || observedTimes["1700000000000200001"] != 1 {
		t.Fatalf("body-time-route-observed rewrite times = %v", observedTimes)
	}

	spanRewrite := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-distinct-span-id-rewrite", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-distinct-span-id-rewrite", "capture.json"))
	if spanRewrite.Status != 200 {
		t.Fatalf("span rewrite status %d", spanRewrite.Status)
	}
	if logBodies(spanRewrite.Exported)["health check"] != 2 || logBodies(spanRewrite.Exported)["cart ok"] != 1 {
		t.Fatalf("span rewrite export = %v", logBodies(spanRewrite.Exported))
	}
	spanIDs := map[string]int{}
	for _, record := range spanRewrite.Exported {
		if record.Body == "health check" {
			spanIDs[record.SpanID]++
		}
	}
	if spanIDs["bbbbbbbbbbbbbbbb"] != 1 || spanIDs["cccccccccccccccc"] != 1 || spanIDs["1111111111111111"] != 0 || spanIDs["2222222222222222"] != 0 {
		t.Fatalf("span rewrite spans = %v", spanIDs)
	}

	spanRewriteFilter := replayPinnedLogs(t, bin.Path, filepath.Join("..", "..", "fixtures", "logs-distinct-span-id-rewrite-filter", "collector.yaml"), filepath.Join("..", "..", "fixtures", "logs-distinct-span-id-rewrite-filter", "capture.json"))
	if logBodies(spanRewriteFilter.Exported)["health check"] != 2 || logBodies(spanRewriteFilter.Exported)["cart ok"] != 0 {
		t.Fatalf("span rewrite-then-filter export = %v", logBodies(spanRewriteFilter.Exported))
	}
	filterSpans := map[string]int{}
	for _, record := range spanRewriteFilter.Exported {
		filterSpans[record.SpanID]++
	}
	if filterSpans["bbbbbbbbbbbbbbbb"] != 1 || filterSpans["cccccccccccccccc"] != 1 {
		t.Fatalf("span rewrite-then-filter spans = %v", filterSpans)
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

func logsByBody(report *Report, body string) []LogResult {
	var out []LogResult
	for _, record := range report.Logs {
		if record.Body == body {
			out = append(out, record)
		}
	}
	return out
}

func logBySpan(report *Report, spanID string) LogResult {
	for _, record := range report.Logs {
		if record.SpanID == spanID {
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

type pinnedLogsRoutingResult struct {
	Status     int
	Exports    map[string][]capture.LogRecord
	Logs       string
	Hits       []map[string]any
	FilterHits []map[string]any
}

func replayPinnedLogsRouting(t *testing.T, binPath, configPath, capturePath string) pinnedLogsRoutingResult {
	t.Helper()
	return replayPinnedLogsRoutingHeader(t, binPath, configPath, capturePath, "", false)
}

func replayPinnedLogsRoutingHeader(t *testing.T, binPath, configPath, capturePath, header string, includeMetadata bool) pinnedLogsRoutingResult {
	t.Helper()
	dir := t.TempDir()
	port := freeTestPort(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", port)
	cfgPath := filepath.Join(dir, "collector.yaml")
	cfg, exportPaths, err := rewritePinnedLogsRoutingConfig(configPath, endpoint, dir, includeMetadata)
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
	req, err := http.NewRequest(http.MethodPost, "http://"+endpoint+"/v1/logs", bytes.NewReader(payload))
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
	exports := map[string][]capture.LogRecord{}
	for pipeline, path := range exportPaths {
		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				exports[pipeline] = nil
				continue
			}
			t.Fatal(err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			exports[pipeline] = nil
			continue
		}
		records, err := capture.LogsInExport(raw)
		if err != nil {
			t.Fatal(err)
		}
		exports[pipeline] = records
	}
	text := string(logs)
	return pinnedLogsRoutingResult{
		Status:     resp.StatusCode,
		Exports:    exports,
		Logs:       text,
		Hits:       routeHits(text),
		FilterHits: conditionHits(text),
	}
}

func rewritePinnedLogsRoutingConfig(path, endpoint, exportDir string, includeMetadata bool) ([]byte, map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, nil, err
	}
	httpCfg := map[string]any{"endpoint": endpoint}
	if includeMetadata {
		httpCfg["include_metadata"] = true
	}
	root["receivers"] = map[string]any{
		"otlp": map[string]any{
			"protocols": map[string]any{
				"http": httpCfg,
			},
		},
	}
	service, _ := root["service"].(map[string]any)
	if service == nil {
		service = map[string]any{}
	}
	pipelines, _ := service["pipelines"].(map[string]any)
	exporters := map[string]any{}
	exportPaths := map[string]string{}
	for name, item := range pipelines {
		pipe, _ := item.(map[string]any)
		if pipe == nil {
			continue
		}
		receivers := stringListAny(pipe["receivers"])
		exps := stringListAny(pipe["exporters"])
		if containsString(receivers, "otlp") {
			pipe["receivers"] = []any{"otlp"}
		}
		if containsPrefix(exps, "routing") {
			pipe["exporters"] = keepPrefix(exps, "routing")
			pipelines[name] = pipe
			continue
		}
		exporterID := "file/" + strings.ReplaceAll(name, "/", "_")
		exportPath := filepath.Join(exportDir, strings.ReplaceAll(name, "/", "_")+".json")
		exporters[exporterID] = map[string]any{
			"path":           exportPath,
			"flush_interval": "200ms",
		}
		exportPaths[name] = exportPath
		pipe["exporters"] = []any{exporterID}
		pipelines[name] = pipe
	}
	root["exporters"] = exporters
	service["pipelines"] = pipelines
	service["telemetry"] = map[string]any{
		"logs": map[string]any{
			"level":    "debug",
			"encoding": "json",
		},
	}
	root["service"] = service
	out, err := yaml.Marshal(root)
	return out, exportPaths, err
}

func routeHits(logs string) []map[string]any {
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
		if row["msg"] == "TransformContext after statement execution" {
			hits = append(hits, row)
		}
	}
	return hits
}

func routeNamedForBody(hits []map[string]any, body, condition string, matched bool) bool {
	statement := "route() where " + condition
	for _, hit := range hits {
		if hit["statement"] != statement {
			continue
		}
		if hit["condition matched"] != matched {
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

func matchedRouteContexts(hits []map[string]any, body string) []string {
	var out []string
	for _, hit := range hits {
		if hit["condition matched"] != true {
			continue
		}
		ctx, _ := hit["TransformContext"].(map[string]any)
		record, _ := ctx["log_record"].(map[string]any)
		if record["body"] != body {
			continue
		}
		raw, _ := json.Marshal(record)
		out = append(out, string(raw))
	}
	return out
}

func resourceRouteHadLogRecord(hits []map[string]any) bool {
	return routeContextHasLogRecord(hits, `route() where resource.attributes["service.name"] == "checkout"`)
}

func copyRouteHadLogRecord(hits []map[string]any) bool {
	return routeContextHasLogRecord(hits, "route() where true")
}

func metadataRouteHadLogRecord(hits []map[string]any) bool {
	return routeContextHasLogRecord(hits, `route() where otelcol.client.metadata["x-tenant"][0] == "acme"`)
}

func routeContextHasLogRecord(hits []map[string]any, statement string) bool {
	for _, hit := range hits {
		if hit["statement"] != statement {
			continue
		}
		ctx, _ := hit["TransformContext"].(map[string]any)
		if _, ok := ctx["log_record"]; ok {
			return true
		}
	}
	return false
}

func stringListAny(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsString(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func containsPrefix(ids []string, prefix string) bool {
	for _, id := range ids {
		if id == prefix || strings.HasPrefix(id, prefix+"/") {
			return true
		}
	}
	return false
}

func keepPrefix(ids []string, prefix string) []any {
	var out []any
	for _, id := range ids {
		if id == prefix || strings.HasPrefix(id, prefix+"/") {
			out = append(out, id)
		}
	}
	return out
}
