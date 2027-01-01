package capture

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// LogRecord is one log record found in an OTLP JSON capture or export.
// A log record has no span-id equivalent. Identity uses the fields the
// capture and the Collector actually carry.
type LogRecord struct {
	Body                 string
	TimeUnixNano         string
	ObservedTimeUnixNano string
	SeverityNumber       string
	SeverityText         string
	TraceID              string
	SpanID               string
	Flags                string
	EventName            string
	Attributes           map[string]string
	ResourceAttributes   map[string]string
	ScopeName            string
	ScopeVersion         string
	Identity             string
}

type signalSet struct {
	traces  bool
	logs    bool
	metrics bool
}

func documentSignals(doc []byte) (signalSet, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(doc, &root); err != nil {
		return signalSet{}, err
	}
	return signalSet{
		traces:  hasKey(root, "resourceSpans", "resource_spans"),
		logs:    hasKey(root, "resourceLogs", "resource_logs"),
		metrics: hasKey(root, "resourceMetrics", "resource_metrics"),
	}, nil
}

func hasKey(root map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		if _, ok := root[key]; ok {
			return true
		}
	}
	return false
}

func logsIn(doc []byte) ([]LogRecord, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(doc, &root); err != nil {
		return nil, err
	}
	raw, ok := root["resourceLogs"]
	if !ok {
		raw = root["resource_logs"]
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var resources []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &resources); err != nil {
		return nil, fmt.Errorf("resourceLogs: %w", err)
	}
	var out []LogRecord
	for _, resource := range resources {
		resourceAttrs := attributesFromResource(resource["resource"])
		scopeRaw := resource["scopeLogs"]
		if len(scopeRaw) == 0 {
			scopeRaw = resource["scope_logs"]
		}
		if len(scopeRaw) == 0 {
			scopeRaw = resource["instrumentationLibraryLogs"]
		}
		if len(scopeRaw) == 0 {
			continue
		}
		var scopes []map[string]json.RawMessage
		if err := json.Unmarshal(scopeRaw, &scopes); err != nil {
			return nil, fmt.Errorf("scopeLogs: %w", err)
		}
		for _, scope := range scopes {
			scopeName, scopeVersion := scopeNameVersion(scope["scope"])
			recordRaw := scope["logRecords"]
			if len(recordRaw) == 0 {
				recordRaw = scope["log_records"]
			}
			if len(recordRaw) == 0 {
				continue
			}
			var records []map[string]any
			dec := json.NewDecoder(strings.NewReader(string(recordRaw)))
			dec.UseNumber()
			if err := dec.Decode(&records); err != nil {
				return nil, fmt.Errorf("logRecords: %w", err)
			}
			for _, record := range records {
				parsed, err := parseLogRecord(record, resourceAttrs, scopeName, scopeVersion)
				if err != nil {
					return nil, err
				}
				out = append(out, parsed)
			}
		}
	}
	return out, nil
}

func parseLogRecord(record map[string]any, resourceAttrs map[string]string, scopeName, scopeVersion string) (LogRecord, error) {
	traceID, err := optionalID(anyString(record, "traceId", "trace_id"))
	if err != nil {
		return LogRecord{}, fmt.Errorf("trace id: %w", err)
	}
	spanID, err := optionalID(anyString(record, "spanId", "span_id"))
	if err != nil {
		return LogRecord{}, fmt.Errorf("span id: %w", err)
	}
	out := LogRecord{
		Body:                 bodyString(record["body"]),
		TimeUnixNano:         anyNumberString(record, "timeUnixNano", "time_unix_nano"),
		ObservedTimeUnixNano: anyNumberString(record, "observedTimeUnixNano", "observed_time_unix_nano"),
		SeverityNumber:       anyNumberString(record, "severityNumber", "severity_number"),
		SeverityText:         anyString(record, "severityText", "severity_text"),
		TraceID:              traceID,
		SpanID:               spanID,
		Flags:                anyNumberString(record, "flags"),
		EventName:            anyString(record, "eventName", "event_name"),
		Attributes:           attributesFromList(record["attributes"]),
		ResourceAttributes:   resourceAttrs,
		ScopeName:            scopeName,
		ScopeVersion:         scopeVersion,
	}
	out.Identity = logIdentity(out)
	return out, nil
}

func optionalID(id string) (string, error) {
	normalized, err := normalizeID(id)
	if err != nil {
		return "", err
	}
	if isZeroID(normalized) {
		return "", nil
	}
	return normalized, nil
}

func isZeroID(id string) bool {
	if id == "" {
		return true
	}
	for _, c := range id {
		if c != '0' {
			return false
		}
	}
	return true
}

// IdentityFromDebug builds the same identity from a Collector TransformContext log_record.
func IdentityFromDebug(ctx map[string]any) string {
	if ctx == nil {
		return ""
	}
	record, _ := ctx["log_record"].(map[string]any)
	if record == nil {
		return ""
	}
	resourceAttrs := map[string]string{}
	if resource, ok := ctx["resource"].(map[string]any); ok {
		resourceAttrs = flattenDebugMap(resource["attributes"])
	}
	scopeName, scopeVersion := "", ""
	if scope, ok := ctx["scope"].(map[string]any); ok {
		scopeName, _ = scope["name"].(string)
		scopeVersion, _ = scope["version"].(string)
	}
	traceID, _ := optionalID(debugString(record["trace_id"]))
	spanID, _ := optionalID(debugString(record["span_id"]))
	parsed := LogRecord{
		Body:                 debugBody(record["body"]),
		TimeUnixNano:         debugNumber(record["time_unix_nano"]),
		ObservedTimeUnixNano: debugNumber(record["observed_time_unix_nano"]),
		SeverityNumber:       debugNumber(record["severity_number"]),
		SeverityText:         debugString(record["severity_text"]),
		TraceID:              traceID,
		SpanID:               spanID,
		Flags:                debugNumber(record["flags"]),
		EventName:            debugString(record["event_name"]),
		Attributes:           flattenDebugMap(record["attributes"]),
		ResourceAttributes:   resourceAttrs,
		ScopeName:            scopeName,
		ScopeVersion:         scopeVersion,
	}
	if parsed.ObservedTimeUnixNano == "0" {
		parsed.ObservedTimeUnixNano = ""
	}
	if parsed.SeverityNumber == "0" {
		parsed.SeverityNumber = ""
	}
	if parsed.Flags == "0" {
		parsed.Flags = ""
	}
	return logIdentity(parsed)
}

func logIdentity(record LogRecord) string {
	parts := []string{
		"resource=" + canonicalMap(record.ResourceAttributes),
		"scope=" + record.ScopeName + "/" + record.ScopeVersion,
		"body=" + record.Body,
		"time=" + record.TimeUnixNano,
		"observed=" + record.ObservedTimeUnixNano,
		"severity=" + record.SeverityNumber + "/" + record.SeverityText,
		"trace=" + record.TraceID,
		"span=" + record.SpanID,
		"flags=" + record.Flags,
		"event=" + record.EventName,
		"attrs=" + canonicalMap(record.Attributes),
	}
	return strings.Join(parts, "|")
}

func attributesFromResource(raw json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return map[string]string{}
	}
	var resource map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&resource); err != nil {
		return map[string]string{}
	}
	return attributesFromList(resource["attributes"])
}

func scopeNameVersion(raw json.RawMessage) (string, string) {
	if len(raw) == 0 {
		return "", ""
	}
	var scope map[string]any
	if err := json.Unmarshal(raw, &scope); err != nil {
		return "", ""
	}
	name, _ := scope["name"].(string)
	version, _ := scope["version"].(string)
	return name, version
}

func attributesFromList(v any) map[string]string {
	out := map[string]string{}
	list, _ := v.([]any)
	for _, item := range list {
		kv, _ := item.(map[string]any)
		if kv == nil {
			continue
		}
		key, _ := kv["key"].(string)
		if key == "" {
			continue
		}
		out[key] = anyValueString(kv["value"])
	}
	return out
}

// FlattenDebugMap reads attributes from a Collector debug TransformContext.
func FlattenDebugMap(v any) map[string]string {
	return flattenDebugMap(v)
}

func flattenDebugMap(v any) map[string]string {
	out := map[string]string{}
	m, _ := v.(map[string]any)
	for key, value := range m {
		out[key] = debugScalar(value)
	}
	return out
}

func bodyString(v any) string {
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
		return anyValueString(v)
	}
	return debugScalar(v)
}

func debugBody(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return debugScalar(v)
}

func anyValueString(v any) string {
	if v == nil {
		return ""
	}
	m, ok := v.(map[string]any)
	if !ok {
		return debugScalar(v)
	}
	if s, ok := m["stringValue"].(string); ok {
		return s
	}
	if s, ok := m["string_value"].(string); ok {
		return s
	}
	if n, ok := numberString(m["intValue"]); ok {
		return n
	}
	if n, ok := numberString(m["int_value"]); ok {
		return n
	}
	if b, ok := m["boolValue"].(bool); ok {
		return strconv.FormatBool(b)
	}
	if b, ok := m["bool_value"].(bool); ok {
		return strconv.FormatBool(b)
	}
	if n, ok := m["doubleValue"].(float64); ok {
		return strconv.FormatFloat(n, 'g', -1, 64)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(raw)
}

func anyString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func anyNumberString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := numberString(v); ok {
				return s
			}
		}
	}
	return ""
}

func numberString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case json.Number:
		return t.String(), true
	case float64:
		return strconv.FormatInt(int64(t), 10), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	default:
		return "", false
	}
}

func debugString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return debugNumber(v)
}

func debugNumber(v any) string {
	if s, ok := numberString(v); ok {
		return s
	}
	return ""
}

func debugScalar(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	default:
		raw, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(raw)
	}
}

func canonicalMap(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+m[key])
	}
	return strings.Join(parts, ",")
}
