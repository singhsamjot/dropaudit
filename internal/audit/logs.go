package audit

import (
	"encoding/json"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

type conditionHit struct {
	Component     string
	Condition     string
	SpanID        string
	TraceID       string
	ParentSpanID  string
	Name          string
	Attributes    map[string]string
	LogIdentity   string
	LogBody       string
	LogSpanID     string
	LogTraceID    string
	LogAttributes map[string]string
	Match         bool
}

type routeHit struct {
	Component   string
	Statement   string
	Condition   string
	SpanID      string
	TraceID     string
	LogIdentity string
	Match       bool
}

type logScan struct {
	Conditions     []conditionHit
	Routes         []routeHit
	MemoryPressure bool
	QueuePressure  bool
	QueueComponent string
	PolicyByTrace  map[string]string
}

func scanLogs(logs string) logScan {
	scan := logScan{PolicyByTrace: map[string]string{}}
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "refusing data") || strings.Contains(lower, "high memory usage") {
				scan.MemoryPressure = true
			}
			if queueLine(lower) {
				scan.QueuePressure = true
			}
			continue
		}
		var row map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&row); err != nil {
			continue
		}
		msg, _ := row["msg"].(string)
		lower := strings.ToLower(msg)
		caller, _ := row["caller"].(string)
		component, _ := row["otelcol.component.id"].(string)
		if strings.Contains(lower, "refusing data") || strings.Contains(strings.ToLower(caller), "memorylimiter") && strings.Contains(lower, "refus") {
			scan.MemoryPressure = true
		}
		if queueLine(lower) || queueLine(strings.ToLower(fmtAny(row["error"]))) {
			scan.QueuePressure = true
			if component != "" {
				scan.QueueComponent = component
			}
		}
		if msg == "condition evaluation result" {
			hit := conditionHit{
				Component: component,
				Condition: stringField(row, "condition"),
				Match:     boolField(row, "match"),
			}
			if ctx, ok := row["TransformContext"].(map[string]any); ok {
				if span, ok := ctx["span"].(map[string]any); ok {
					hit.SpanID, _ = capture.NormalizeID(stringField(span, "span_id"))
					hit.TraceID, _ = capture.NormalizeID(stringField(span, "trace_id"))
					hit.ParentSpanID, _ = capture.NormalizeID(stringField(span, "parent_span_id"))
					if hit.ParentSpanID == "" {
						hit.ParentSpanID, _ = capture.NormalizeID(stringField(span, "parentSpanId"))
					}
					hit.Name = stringField(span, "name")
					hit.Attributes = capture.FlattenDebugMap(span["attributes"])
				}
				hit.LogIdentity = capture.IdentityFromDebug(ctx)
				hit.LogBody, hit.LogTraceID, hit.LogSpanID, hit.LogAttributes = logFieldsFromDebug(ctx)
			}
			scan.Conditions = append(scan.Conditions, hit)
		}
		if msg == "TransformContext after statement execution" {
			kind, _ := row["otelcol.component.kind"].(string)
			if kind == "connector" || configComponentIsRouting(component) {
				hit := routeHit{
					Component: component,
					Statement: stringField(row, "statement"),
					Match:     boolField(row, "condition matched"),
				}
				hit.Condition = routeCondition(hit.Statement)
				if ctx, ok := row["TransformContext"].(map[string]any); ok {
					if span, ok := ctx["span"].(map[string]any); ok {
						hit.SpanID, _ = capture.NormalizeID(stringField(span, "span_id"))
						hit.TraceID, _ = capture.NormalizeID(stringField(span, "trace_id"))
					}
					hit.LogIdentity = capture.IdentityFromDebug(ctx)
				}
				scan.Routes = append(scan.Routes, hit)
			}
		}
		if policy := reportedPolicy(row); policy != "" {
			if traceID := reportedTrace(row); traceID != "" {
				scan.PolicyByTrace[traceID] = policy
			}
		}
	}
	return scan
}

func queueLine(lower string) bool {
	return strings.Contains(lower, "sending_queue is full") ||
		strings.Contains(lower, "queue is full") ||
		strings.Contains(lower, "dropped data") && strings.Contains(lower, "queue") ||
		strings.Contains(lower, "exporter queue")
}

func reportedPolicy(row map[string]any) string {
	msg, _ := row["msg"].(string)
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "policy") {
		return ""
	}
	if !strings.Contains(lower, "sampl") && !strings.Contains(lower, "drop") && !strings.Contains(lower, "decision") {
		return ""
	}
	for _, key := range []string{"policy", "policy_name", "tailsampling.policy"} {
		if s := stringField(row, key); s != "" {
			return s
		}
	}
	return ""
}

func reportedTrace(row map[string]any) string {
	for _, key := range []string{"trace_id", "traceID", "traceId", "id"} {
		if s := stringField(row, key); s != "" {
			if id, err := capture.NormalizeID(s); err == nil && len(id) == 32 {
				return id
			}
		}
	}
	return ""
}

func configComponentIsRouting(id string) bool {
	if id == "routing" {
		return true
	}
	return len(id) > 8 && id[:8] == "routing/"
}

func routeCondition(statement string) string {
	const prefix = "route() where "
	if strings.HasPrefix(statement, prefix) {
		return strings.TrimSpace(statement[len(prefix):])
	}
	return statement
}

func matchingRouteCondition(scan logScan, component, traceID, spanID string) string {
	var matched []string
	var evaluated []string
	seenEval := map[string]struct{}{}
	for _, hit := range scan.Routes {
		if component != "" && hit.Component != component {
			continue
		}
		if hit.SpanID != spanID || (hit.TraceID != "" && hit.TraceID != traceID) {
			continue
		}
		if hit.Match && hit.Condition != "" {
			matched = append(matched, hit.Condition)
		}
		if hit.Condition != "" {
			if _, ok := seenEval[hit.Condition]; !ok {
				seenEval[hit.Condition] = struct{}{}
				evaluated = append(evaluated, hit.Condition)
			}
		}
	}
	if len(matched) == 1 {
		return matched[0]
	}
	if len(matched) == 0 && len(evaluated) == 1 {
		return evaluated[0]
	}
	return ""
}

func matchingCondition(scan logScan, component, traceID, spanID string) string {
	return matchingConditionForSpan(scan, component, capture.Span{TraceID: traceID, SpanID: spanID})
}

func matchingConditionForCollapsedSpan(scan logScan, component string, span capture.Span) string {
	if span.Name == "" {
		return ""
	}
	var named string
	var fallback string
	for _, hit := range scan.Conditions {
		if hit.Component != component || !hit.Match {
			continue
		}
		if hit.TraceID != "" && hit.TraceID != span.TraceID {
			continue
		}
		if hit.Name != span.Name || hit.Condition == "" {
			continue
		}
		if fallback == "" {
			fallback = hit.Condition
		}
		if collapsedConditionMatches(span, hit) {
			named = hit.Condition
			break
		}
	}
	if named != "" {
		return named
	}
	return fallback
}

func collapsedConditionMatches(span capture.Span, hit conditionHit) bool {
	if span.ParentSpanID != "" && hit.ParentSpanID != "" && span.ParentSpanID != hit.ParentSpanID {
		return false
	}
	if len(span.Attributes) == 0 || len(hit.Attributes) == 0 {
		return true
	}
	for key, value := range span.Attributes {
		if strings.HasPrefix(key, "aggregation.") {
			continue
		}
		if other, ok := hit.Attributes[key]; ok && other != value {
			return false
		}
	}
	return true
}

func matchingConditionForSpan(scan logScan, component string, span capture.Span) string {
	var named string
	var fallback string
	for _, hit := range scan.Conditions {
		if hit.Component != component || !hit.Match {
			continue
		}
		if hit.SpanID != span.SpanID || (hit.TraceID != "" && hit.TraceID != span.TraceID) {
			continue
		}
		if fallback == "" {
			fallback = hit.Condition
		}
		if span.Name != "" && hit.Name == span.Name && named == "" {
			named = hit.Condition
		}
	}
	if named != "" {
		return named
	}
	return fallback
}

func matchingLogRouteCondition(scan logScan, component, identity string) string {
	if identity == "" {
		return ""
	}
	var matched []string
	var evaluated []string
	seenEval := map[string]struct{}{}
	for _, hit := range scan.Routes {
		if component != "" && hit.Component != component {
			continue
		}
		if hit.LogIdentity != identity {
			continue
		}
		if hit.Match && hit.Condition != "" {
			matched = append(matched, hit.Condition)
		}
		if hit.Condition != "" {
			if _, ok := seenEval[hit.Condition]; !ok {
				seenEval[hit.Condition] = struct{}{}
				evaluated = append(evaluated, hit.Condition)
			}
		}
	}
	if len(matched) == 1 {
		return matched[0]
	}
	if len(matched) == 0 && len(evaluated) == 1 {
		return evaluated[0]
	}
	return ""
}

func matchingLogCondition(scan logScan, component, identity string) string {
	if identity == "" {
		return ""
	}
	for _, hit := range scan.Conditions {
		if hit.Component != component || !hit.Match {
			continue
		}
		if hit.LogIdentity == identity {
			return hit.Condition
		}
	}
	return ""
}

// matchingLogConditionForRecord names a filter condition for a log record
// after log_dedup. That processor remints the timestamp on each replay, so
// the debug identity from the full run is not the identity prefix replay saw.
// The match uses the body, span id, and attributes the capture or this export
// carried. The command does not invent a log identity.
func matchingLogConditionForRecord(scan logScan, component string, record capture.LogRecord) string {
	if cond := matchingLogCondition(scan, component, record.Identity); cond != "" {
		return cond
	}
	if record.Body == "" {
		return ""
	}
	var named string
	for _, hit := range scan.Conditions {
		if hit.Component != component || !hit.Match || hit.Condition == "" {
			continue
		}
		if hit.LogBody != record.Body {
			continue
		}
		if record.SpanID != "" && hit.LogSpanID != "" && record.SpanID != hit.LogSpanID {
			continue
		}
		if record.TraceID != "" && hit.LogTraceID != "" && record.TraceID != hit.LogTraceID {
			continue
		}
		if !logAttributesKept(record.Attributes, hit.LogAttributes) {
			continue
		}
		if named != "" && named != hit.Condition {
			return named
		}
		named = hit.Condition
	}
	return named
}

func logFieldsFromDebug(ctx map[string]any) (body, traceID, spanID string, attrs map[string]string) {
	if ctx == nil {
		return "", "", "", nil
	}
	record, _ := ctx["log_record"].(map[string]any)
	if record == nil {
		return "", "", "", nil
	}
	body = debugLogBody(record["body"])
	traceID, _ = capture.NormalizeID(debugLogString(record["trace_id"]))
	spanID, _ = capture.NormalizeID(debugLogString(record["span_id"]))
	attrs = capture.FlattenDebugMap(record["attributes"])
	return body, traceID, spanID, attrs
}

func debugLogBody(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if m, ok := v.(map[string]any); ok {
		if s, ok := m["stringValue"].(string); ok {
			return s
		}
		if s, ok := m["string_value"].(string); ok {
			return s
		}
	}
	return ""
}

func debugLogString(v any) string {
	s, _ := v.(string)
	return s
}

func logAttributesKept(original, exported map[string]string) bool {
	if len(original) == 0 {
		return true
	}
	if len(exported) == 0 {
		return false
	}
	for key, value := range original {
		if logDedupAddedAttribute(key) {
			continue
		}
		other, ok := exported[key]
		if !ok || other != value {
			return false
		}
	}
	return true
}

func stringField(row map[string]any, key string) string {
	v, ok := row[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func boolField(row map[string]any, key string) bool {
	v, ok := row[key]
	if !ok {
		return false
	}
	b, _ := v.(bool)
	return b
}

func fmtAny(v any) string {
	if v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}
