# dropaudit

**Replay an OpenTelemetry capture through a pinned Collector and name which processor dropped each missing span.**

A trace can be complete in the application and missing in the backend because a Collector dropped it. Internal metrics count drops per processor. They do not say which span disappeared, or which filter condition matched.

dropaudit takes a Collector config and an OTLP JSON capture, runs `otelcol-contrib` 0.167.0, and reports each span in the capture as exported or dropped. It does not reimplement OTTL, tail sampling, or the memory limiter.

## See it on your machine

You need Go 1.22 or later and the pinned Collector. No backend account is involved.

```bash
scripts/fetch-collector.sh
export DROPAUDIT_COLLECTOR="$PWD/.cache/otelcol-contrib"
go run ./cmd/dropaudit demo
```

The demo runs three local fixtures:

- a health-check span dropped by a filter, and a sibling span that is exported
- a tail-sampling drop, kept separate from a filter drop
- a span that was never in the capture, which is not blamed on the Collector

`fixtures/otelcol-contrib-version.txt` records `otelcol-contrib --version` for the release these fixtures were checked against.

## Use it

```bash
go run ./cmd/dropaudit --config collector.yaml --capture traces.json
go run ./cmd/dropaudit --config collector.yaml --capture traces.json --span-id ffffffffffffffff
```

For each span in the capture, the result is exported or dropped. If it was dropped, the result names the processor.

- A filter condition is named only when the Collector's own debug evaluation identifies that condition for that span.
- A tail-sampling decision names the policy only when the processor reports one. Collector Contrib 0.167.0 records a policy name on sampled spans when `processor.tailsamplingprocessor.recordpolicy` is enabled. It does not report a policy name for a dropped trace, so that policy stays unnamed.
- A probabilistic decision is reported as a decision. It is not a rule that will fire the same way next time.
- A memory-limiter or queue refusal is reported as pressure, not as a matching rule.
- When the cause cannot be named, the result says unknown.
- A span id that is not in the capture is reported as not in the capture.

The audit keeps the traces processors from the config. It replaces receivers with a local OTLP HTTP receiver and exporters with a file exporter, so the replay does not contact a backend. It raises the Collector log level to read the Collector's own evaluation. The first version audits one traces pipeline.

## The idea is not new

Operators already find a disappearance by raising the log level, adding a debug exporter, and replaying a capture while turning processors on one at a time. These tools already cover parts of the same ground:

| Tool | What it already does |
| --- | --- |
| Collector internal metrics | Count spans, logs, and metric points dropped by a filter instance. The count is per component id, not per condition, and not per span. |
| OTTL debug logs | At debug level, log whether a condition matched and the context it saw. Useful for one expression. Noisy, and not a report over a capture. |
| Debug exporter and [otlp_json_file replay](https://oneuptime.com/blog/post/2026-11-23-how-to-replay-saved-otlp-json-files-with-the-alpha-file-receiver-for-offline-investigation/view) | Show what left a pipeline. Finding the dropping processor means adding processors back one at a time and comparing ids. |
| [otelcat](https://github.com/saromanov/otelcat) and [otlp-replay](https://pkg.go.dev/github.com/MadVikingGod/otlp-replay) | Replay a capture to an OTLP endpoint. They do not explain a drop. |
| [Signal Studio](https://github.com/canonical/signal-studio) | Lints Collector YAML, watches live drop rates, and predicts which metrics a filter would keep or drop from a sampled catalog. Its published rules do not attribute a missing trace span to a processor and a condition. |
| [otel-tail-sampling-test](https://github.com/andy-paine/otel-tail-sampling-test) | Runs the real tail-sampling processor against fixtures and checks sampled or not sampled. It does not explain a filter, a memory limiter, or a pipeline of several processors. |
| zpages and Collector logs | Show pipeline state and errors. They are not a per-span drop audit. |

[contrib issue #44479](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/44479) already asked for a per-span filter audit and was closed as inactive on 26 Jun 2026, without the feature. A closed feature request is not an empty field.

What this command adds is a per-span answer from a real Collector run: this span, this processor, and the reason when the Collector can give one.

## Limits of this version

- It is not the first Collector debugger, the first replay tool, or a replacement for Signal Studio, the debug exporter, or the Collector's own metrics.
- It does not explain a span the SDK never exported, a span dropped before the Collector, or a span the backend lost.
- A capture plus a config does not diagnose a live cluster. Sampling, batching, and memory pressure depend on timing the capture may not contain.
- The first version covers traces, one pinned Collector Contrib release, and one traces pipeline. Connectors, routing, and exporters that fail after acceptance are not covered; those results stay unknown or are refused.
- A probabilistic sampling drop is a decision from this replay. It is not a stable property of that span.
- The idea is not new.

## Develop

```bash
scripts/fetch-collector.sh
export DROPAUDIT_COLLECTOR="$PWD/.cache/otelcol-contrib"
go test ./...
go build -o dropaudit ./cmd/dropaudit
```

CI fetches the same pinned Collector, checks `otelcol-contrib --version` against the fixture file, runs the tests, and runs the demo.

## License

[MIT](LICENSE)
