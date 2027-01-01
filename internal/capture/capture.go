package capture

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Span is one span found in an OTLP JSON capture or Collector export.
type Span struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	Name         string
	Attributes   map[string]string
}

// Load reads a single OTLP JSON export or newline-delimited exports.
// Duplicate span identities are kept. A capture can already carry two spans
// that share trace_id and span_id.
func Load(path string) ([]json.RawMessage, []Span, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	docs, err := splitDocuments(raw)
	if err != nil {
		return nil, nil, err
	}
	var spans []Span
	for i, doc := range docs {
		found, err := spansIn(doc)
		if err != nil {
			return nil, nil, fmt.Errorf("capture document %d: %w", i+1, err)
		}
		spans = append(spans, found...)
	}
	return docs, spans, nil
}

// Capture is one OTLP JSON file, including the signals it actually contains.
type Capture struct {
	Docs       []json.RawMessage
	Spans      []Span
	Logs       []LogRecord
	HasTraces  bool
	HasLogs    bool
	HasMetrics bool
}

// LoadCapture reads a capture and records which OTLP signals are present.
func LoadCapture(path string) (*Capture, error) {
	docs, spans, err := Load(path)
	if err != nil {
		return nil, err
	}
	out := &Capture{Docs: docs, Spans: spans}
	for i, doc := range docs {
		signal, err := documentSignals(doc)
		if err != nil {
			return nil, fmt.Errorf("capture document %d: %w", i+1, err)
		}
		out.HasTraces = out.HasTraces || signal.traces
		out.HasLogs = out.HasLogs || signal.logs
		out.HasMetrics = out.HasMetrics || signal.metrics
		found, err := logsIn(doc)
		if err != nil {
			return nil, fmt.Errorf("capture document %d: %w", i+1, err)
		}
		out.Logs = append(out.Logs, found...)
	}
	return out, nil
}

// SpansInExport reads spans from one OTLP JSON traces document.
func SpansInExport(doc []byte) ([]Span, error) {
	return spansIn(doc)
}

// SpansFromExport reads every span from one or more OTLP JSON traces documents.
// Duplicate identities are kept. A Collector export can carry two spans that
// share trace_id and span_id after a rewrite.
func SpansFromExport(raw []byte) ([]Span, error) {
	docs, err := splitDocuments(raw)
	if err != nil {
		return nil, err
	}
	var out []Span
	for i, doc := range docs {
		found, err := spansIn(doc)
		if err != nil {
			return nil, fmt.Errorf("export document %d: %w", i+1, err)
		}
		out = append(out, found...)
	}
	return out, nil
}

// LogsInExport reads every log record from one or more OTLP JSON logs documents.
// Duplicate records are kept. A log record has no span-id equivalent.
func LogsInExport(raw []byte) ([]LogRecord, error) {
	docs, err := splitDocuments(raw)
	if err != nil {
		return nil, err
	}
	var out []LogRecord
	for i, doc := range docs {
		found, err := logsIn(doc)
		if err != nil {
			return nil, fmt.Errorf("export document %d: %w", i+1, err)
		}
		out = append(out, found...)
	}
	return out, nil
}

func splitDocuments(raw []byte) ([]json.RawMessage, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return nil, fmt.Errorf("capture is empty")
	}
	if trim[0] == '{' && !bytes.Contains(trim, []byte("\n{")) {
		if !json.Valid(trim) {
			return nil, fmt.Errorf("capture is not valid JSON")
		}
		return []json.RawMessage{append([]byte(nil), trim...)}, nil
	}
	var docs []json.RawMessage
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return nil, fmt.Errorf("capture line %d is not valid JSON", lineNo)
		}
		docs = append(docs, append([]byte(nil), line...))
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("capture is empty")
	}
	return docs, nil
}

func spansIn(doc []byte) ([]Span, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(doc, &root); err != nil {
		return nil, err
	}
	raw, ok := root["resourceSpans"]
	if !ok {
		raw = root["resource_spans"]
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var resources []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &resources); err != nil {
		return nil, fmt.Errorf("resourceSpans: %w", err)
	}
	var out []Span
	for _, resource := range resources {
		scopeRaw := resource["scopeSpans"]
		if len(scopeRaw) == 0 {
			scopeRaw = resource["scope_spans"]
		}
		if len(scopeRaw) == 0 {
			scopeRaw = resource["instrumentationLibrarySpans"]
		}
		if len(scopeRaw) == 0 {
			continue
		}
		var scopes []map[string]json.RawMessage
		if err := json.Unmarshal(scopeRaw, &scopes); err != nil {
			return nil, fmt.Errorf("scopeSpans: %w", err)
		}
		for _, scope := range scopes {
			spanRaw := scope["spans"]
			if len(spanRaw) == 0 {
				continue
			}
			var spans []map[string]any
			if err := json.Unmarshal(spanRaw, &spans); err != nil {
				return nil, fmt.Errorf("spans: %w", err)
			}
			for _, span := range spans {
				traceID, err := normalizeID(firstString(span, "traceId", "trace_id"))
				if err != nil {
					return nil, fmt.Errorf("trace id: %w", err)
				}
				spanID, err := normalizeID(firstString(span, "spanId", "span_id"))
				if err != nil {
					return nil, fmt.Errorf("span id: %w", err)
				}
				if traceID == "" || spanID == "" {
					return nil, fmt.Errorf("span is missing trace id or span id")
				}
				parentID, err := normalizeID(firstString(span, "parentSpanId", "parent_span_id"))
				if err != nil {
					return nil, fmt.Errorf("parent span id: %w", err)
				}
				out = append(out, Span{
					TraceID:      traceID,
					SpanID:       spanID,
					ParentSpanID: parentID,
					Name:         firstString(span, "name"),
					Attributes:   attributesFromList(span["attributes"]),
				})
			}
		}
	}
	return out, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// NormalizeID accepts OTLP JSON hex or protobuf JSON base64 and returns lowercase hex.
func NormalizeID(id string) (string, error) {
	return normalizeID(id)
}

func normalizeID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", nil
	}
	if isHex(id) {
		return strings.ToLower(id), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(id)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(id)
	}
	if err != nil {
		return "", fmt.Errorf("%q is not a hex or base64 id", id)
	}
	return hex.EncodeToString(decoded), nil
}

func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
