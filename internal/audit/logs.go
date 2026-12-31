package audit

import (
	"encoding/json"
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

type conditionHit struct {
	Component string
	Condition string
	SpanID    string
	TraceID   string
	Match     bool
}

type logScan struct {
	Conditions     []conditionHit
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
		if err := json.Unmarshal([]byte(line), &row); err != nil {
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
				}
			}
			scan.Conditions = append(scan.Conditions, hit)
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

func matchingCondition(scan logScan, component, traceID, spanID string) string {
	for _, hit := range scan.Conditions {
		if hit.Component != component || !hit.Match {
			continue
		}
		if hit.SpanID == spanID && (hit.TraceID == "" || hit.TraceID == traceID) {
			return hit.Condition
		}
	}
	return ""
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
