# dropaudit

**Replay an OpenTelemetry capture through a pinned Collector and name which processor dropped each missing span or log record.**

A trace or log can be complete in the application and missing in the backend because a Collector dropped it. Internal metrics count drops per processor. They do not say which span or log record disappeared, or which filter condition matched.

dropaudit takes a Collector config and an OTLP JSON capture, runs `otelcol-contrib` 0.167.0, and reports each span in a traces capture as exported, dropped, rewritten when a processor changed `span_id` or `trace_id` and this Collector still exported the span, or partial when one routed destination exported the span and another dropped it. It also reports each log record in a logs capture as exported, dropped, rewritten when a processor changed a field used in log identity and this Collector still exported the record, or partial when one routed destination exported the record and another dropped it. It does not reimplement OTTL, tail sampling, the memory limiter, `span_pruning`, or `log_dedup`.

## See it on your machine

You need Go 1.22 or later and the pinned Collector. No backend account is involved.

```bash
scripts/fetch-collector.sh
export DROPAUDIT_COLLECTOR="$PWD/.cache/otelcol-contrib"
go run ./cmd/dropaudit demo
```

The demo runs fifty-one traces fixtures and forty-four logs fixtures:

- a health-check span dropped by a filter, and a sibling span that is exported
- a capture that already carries two spans with the same `trace_id` and `span_id`, where a filter drops `GET /health` and `GET /pay` is exported
- the same duplicate-identity capture on a traces route, where `GET /health` is dropped on `traces/health` and `GET /pay` is exported from `traces/other`
- a tail-sampling drop, kept separate from a filter drop
- a default `groupbytrace` hold on a complete capture, reported from the export after that hold
- `groupbytrace` followed by a health-check filter, named as that filter, with the sibling span exported
- a destination `groupbytrace` hold on a complete capture, reported from the destination export after that hold
- a span that was never in the capture, which is not blamed on the Collector
- a span that matches a route and is exported by that pipeline
- a span that matches no route, with no `default_pipelines`, reported from what the pinned Collector exported
- the same unmatched span with `default_pipelines` set, exported by the default pipeline
- a span that takes a route and is then dropped by a filter on the destination pipeline, named as that filter
- the traces `action: copy` example, where one span can leave through more than one pipeline
- the same copy table with `filter/health` on `traces/prod`, where one destination can drop a span that another destination still exports
- a route that names two traces pipelines
- a copy route that sends a span to a destination that drops it while another destination still exports it
- a traces transform that rewrites a span id, reported as rewritten rather than dropped
- a traces transform that rewrites a trace id, reported from that export rather than as a drop
- a destination transform that rewrites a routed span id, reported from that destination export rather than as a drop
- a span-id rewrite followed by a filter, named as that filter
- a destination span-id rewrite followed by a destination filter, named as that filter
- a traces transform that rewrites a span id onto an identity another exported span already carries, reported from that export rather than as a drop
- a destination transform that rewrites a routed span onto an identity another exported span already carries, reported from that destination export rather than as a drop
- a colliding span-id rewrite followed by a filter, named as that filter
- a colliding span-id rewrite followed by a route, reported from each destination that received that span
- a colliding span-id rewrite followed by a copy route, without reporting a sibling on a destination that never received it
- a colliding span-id rewrite followed by a destination filter, named as that filter for that span only
- a colliding span-id rewrite followed by a destination rename, reported from that destination export rather than as a drop
- a colliding span-id rewrite followed by a destination rename onto an unused name, reported from that destination export rather than as a drop
- a colliding span-id rewrite followed by a destination rename and then a destination filter, named as that filter
- a traces destination fan-out, named from every exporter that exported the span
- the same destination fan-out with a destination filter, named as that filter
- five similar `SELECT` leaves collapsed by `span_pruning`, with the parent `GET /checkout` still exported
- the same capture with `filter/select`, named as that filter for the collapsed leaves
- the same capture with `filter/checkout`, named as that filter for the parent
- two `SELECT` leaves below the `span_pruning` aggregate threshold, still exported
- two groups of similar `SELECT` leaves under one parent, collapsed into two summary spans with the same name, with the parent still exported
- the same two-group capture with `filter/select1`, named as that filter for the `SELECT 1` leaves
- the same two-group capture with `filter/select`, named as that filter for both groups of collapsed leaves
- two parents with different names and five similar `SELECT` leaves each, with `max_parent_depth: 0`, collapsed into two summary spans with the same name
- two non-root `handler` parents, each with five similar `SELECT` leaves, collapsed into a summary `handler` and a summary `SELECT`, with the root still exported
- the same parent-aggregation capture with `filter/handler`, named as that filter for the original `handler` parents
- one `handler` parent with five similar `SELECT` leaves, still exporting that parent
- five similar `SELECT` leaves routed to a destination that runs `span_pruning`, with the parent still exported from that destination
- the same destination capture with `filter/select`, named as that filter for the collapsed leaves
- two `SELECT` groups routed to a destination that runs `span_pruning`, collapsed into two summary spans with the same name
- two non-root `handler` parents with five similar `SELECT` leaves each, routed to a destination that runs `span_pruning`
- a copy route with `span_pruning` on `traces/prod` and no processor on `traces/backup`, keeping the original `SELECT` ids on `traces/backup`
- the same destination collapse with two exporters, naming every exporter that exported the parent
- five similar `SELECT` leaves collapsed by `span_pruning` on a routing input pipeline, with the parent still exported from the destination that received it
- the same input-pipeline capture with a destination `filter/select`, named as that filter for the collapsed leaves
- a health-check log dropped by a filter, with `cart ok` and `payment failed` exported
- two identical health logs, both dropped, which cannot be told apart
- the same health body with distinct span ids, so those two log records can be told apart
- a log that matches a route and is exported by that pipeline
- a log that matches no route, with no `default_pipelines`, reported from what the pinned Collector exported
- a log that takes a route and is then dropped by a filter on the destination pipeline, named as that filter
- two identical routed logs, both exported, which cannot be told apart
- the logs `action: copy` example, where one log can leave through more than one pipeline
- a logs transform that rewrites the health body, reported as rewritten rather than dropped
- an attributes rewrite that then takes a logs route, reported from that export rather than as a drop
- a destination transform that rewrites a routed log, reported from that destination export rather than as a drop
- a copy destination rewrite, reported from the destination that exported the rewritten record
- a destination rewrite followed by a destination filter, named as that filter
- two identical health logs through `log_dedup`, reported from the export
- the same health body with distinct span ids through `log_dedup`, where the omitted span id is dropped
- `log_dedup` followed by a health-check filter, named as that filter
- `log_dedup` followed by a health-check filter on a distinct health log, named as that filter
- a destination `log_dedup` collapse, reported from that destination export
- a destination `log_dedup` collapse followed by a destination filter, named as that filter
- `log_dedup` followed by a cart rewrite, reported from the export rather than as a drop
- `log_dedup` followed by an attributes rewrite, reported from the export rather than as a drop
- a destination `log_dedup` collapse followed by a destination cart rewrite, reported from that destination export rather than as a drop
- `log_dedup` followed by a cart rewrite and then a filter, named as that filter
- an input-pipeline `log_dedup` collapse followed by a destination attributes rewrite, reported from that destination export rather than as a drop
- an input-pipeline `log_dedup` collapse followed by a destination cart rewrite, reported from that destination export rather than as a drop
- an input-pipeline `log_dedup` collapse followed by a destination health-check filter, named as that filter
- an input-pipeline `log_dedup` collapse followed by a destination cart rewrite and then a destination filter, named as that filter
- an attributes rewrite of logs whose health records have different span ids, reported as rewritten rather than dropped
- the same attributes rewrite followed by a cart filter, named as that filter
- an attributes rewrite of identical health logs, including the distinguishable `cart ok` record, reported as rewritten rather than dropped
- the same identical-health attributes rewrite followed by a cart filter, named as that filter
- a `groupbyattrs` rewrite of identical health logs, reported as rewritten rather than dropped
- the same `groupbyattrs` rewrite followed by a health filter, named as that filter
- a resource rewrite of identical health logs, reported as rewritten rather than dropped
- the same resource rewrite followed by a health filter, named as that filter
- a logs transform that rewrites body and time, reported as rewritten rather than dropped
- the same body-and-time rewrite followed by a cart filter, named as that filter
- a destination transform that rewrites body and time, reported from that destination export rather than as a drop
- a logs transform that rewrites the span ids of logs that can be told apart by those span ids, reported as rewritten rather than dropped
- the same span-id rewrite followed by a cart filter, named as that filter
- a destination transform that rewrites those span ids, reported from that destination export rather than as a drop
- a logs transform that rewrites body, time, and `http.route`, reported as rewritten rather than dropped
- the same body, time, and route rewrite followed by a cart filter, named as that filter
- a destination transform that rewrites body, time, and `http.route`, reported from that destination export rather than as a drop

`fixtures/otelcol-contrib-version.txt` records `otelcol-contrib --version` for the release these fixtures were checked against.

## Use it

```bash
go run ./cmd/dropaudit --config collector.yaml --capture traces.json
go run ./cmd/dropaudit --config collector.yaml --capture traces.json --span-id ffffffffffffffff
go run ./cmd/dropaudit --config collector.yaml --capture logs.json
```

For each span in a traces capture, the result is exported, dropped, rewritten when a processor changed `span_id` or `trace_id` and this Collector still exported the span, or partial when one destination exported the span and another dropped it. If a destination dropped it, the result names the processor. A traces identity rewrite is not a drop. A `span_pruning` collapse is not a rewrite of the original leaf span ids. The rewriting processor is named from prefix replay, including a processor on a destination pipeline. The rewritten `span_id` or `trace_id` is the identity the export actually carried. A name rewrite whose `trace_id` and `span_id` stayed the same can stay reported as exported, including after a colliding span-id rewrite. That destination export is paired by the rewritten identity when the destination wrote one span with that identity. If two exported spans still cannot be told apart, the result says so. The renamed span is not reported as dropped. For each log record in a logs capture, the result is exported, dropped, rewritten when a processor changed a field used in log identity and this Collector still exported the record, or partial when one destination exported the record and another dropped it. If a destination dropped it, the result names the processor. A rewrite is not a drop. The rewriting processor is named from prefix replay, including a processor on a destination pipeline. The rewritten fields are the fields the export actually carried. A log record has no span-id equivalent. Pairing prefers a span id when both records carry one, and body and time when those can be told apart. When a processor rewrites body and time, pairing uses fields the capture still carries when those can be told apart. When a processor rewrites a logs span id, pairing uses fields the capture still carries when those can be told apart. When a processor rewrites body, time, and `http.route`, pairing uses remaining fields those records still carry when those can be told apart. When two records produce the same identity, the result says they cannot be told apart. When two records still produce the same identity after a rewrite, the result says they cannot be told apart.

- A filter condition is named only when the Collector's own debug evaluation identifies that condition for that span or log record.
- A tail-sampling decision names the policy only when the processor reports one. Collector Contrib 0.167.0 records a policy name on sampled spans when `processor.tailsamplingprocessor.recordpolicy` is enabled. It does not report a policy name for a dropped trace, so that policy stays unnamed.
- A probabilistic decision is reported as a decision. It is not a rule that will fire the same way next time.
- A memory-limiter or queue refusal is reported as pressure, not as a matching rule.
- When the cause cannot be named, the result says unknown.
- A span id that is not in the capture is reported as not in the capture.

The audit keeps the traces or logs processors from the config. It replaces receivers with a local OTLP HTTP receiver and exporters with a file exporter, so the replay does not contact a backend. A traces capture is posted to `/v1/traces`. A logs capture is posted to `/v1/logs`. It raises the Collector log level to read the Collector's own evaluation. This version audits one traces pipeline, or one traces routing connector and the traces pipelines that connector names, or one logs pipeline, or one logs routing connector and the logs pipelines that connector names. That traces audit covers span routes, resource routes, and `action: copy` on that connector. That logs audit covers one logs routing connector, including `action: copy` on that connector. A route that depends on `otelcol.client.metadata`, `otelcol.grpc.metadata`, or the deprecated `request` context is refused unless this replay carries that metadata. A capture does not contain HTTP or gRPC headers. A capture whose signal does not match the pipeline is refused. A `groupbytrace` hold on a complete capture is reported from the export after that hold. When `wait_duration` is omitted, this Collector uses 1s. Replay waits longer than that hold, including prefix replay and a destination `groupbytrace`. A `span_pruning` collapse is reported from the export: a parent whose `trace_id` and `span_id` stayed in the export stays exported, and original leaf span ids that this Collector replaced with a summary span are not reported as rewritten. A collapsed leaf is reported dropped and named `span_pruning`. The result says this Collector replaced the original span with a summary span. When this Collector wrote more than one summary span with the same name, each collapsed leaf is paired to the summary this export carried, using the parent and the attributes that summary kept. A collapsed leaf is also paired when that summary's parent is itself a summary span. A capture parent id that this Collector replaced is not a reason to refuse that pairing. If this Collector replaced similar parent spans with a summary parent, those original parent span ids are reported dropped and named `span_pruning`. If a later filter omits one summary, the result names that filter for that group's collapsed leaves. If a later filter omits every summary with that name, the result names that filter. If a later filter omits a summary parent, the result names that filter for that original parent. The collapsed leaves stay named `span_pruning` unless a later filter also omits the leaf summary. If a later filter omits the parent, the result names that filter as a drop. A destination `span_pruning` collapse is reported from that destination export, using the same pairing. Original leaf span ids that this destination replaced with a summary span are dropped and named `span_pruning` on that destination. An original parent that this destination replaced is dropped and named `span_pruning` on that destination. The parent stays exported on that destination when this Collector still exported that parent. A surviving summary with the same name is not the original span. If a copy destination did not prune, those original ids stay exported from that copy destination. If the pruning destination fans out, the result names every exporter that exported the parent and does not name an exporter as having exported those original leaf ids. If a later destination filter omits the summary, the result names that filter for the collapsed leaves on that destination. A `span_pruning` collapse on a routing input pipeline is reported from the export. Original leaf span ids that this Collector replaced with a summary span are dropped and named `span_pruning`. The parent stays exported on the destination that received it when this Collector still exported that parent. If a later destination filter omits the summary, the result names that filter for the collapsed leaves. The command does not invent a span id. That result is from this replay of the capture. It does not diagnose a live cluster.

For each span, the result names every destination pipeline that exported it. If a destination pipeline exports to more than one exporter, the result names every exporter that exported the span. If a destination received the span and then dropped it, the result names that processor when prefix replay can name it, even when another destination exported the same span. One export is not the whole answer. A span dropped on the destination pipeline names that processor when prefix replay can name it. A processor that rewrites `span_id` or `trace_id` is not named as a dropper when this Collector exported the rewritten span. That includes a processor on a destination pipeline. The rewriting processor is named from prefix replay. The rewritten `span_id` or `trace_id` is the identity that export carried. A rewrite onto an identity another exported span already carries is reported from that export. The result can say those spans now share an identity. If a colliding rewrite is followed by a route, each span is reported from the destinations that received that span. A rewritten span is paired to a destination by rewritten identity and name. A sibling is not reported as exported, or as dropped, on a destination that never received it. That includes `action: copy`. A destination name rewrite whose `trace_id` and `span_id` stayed the same stays exported, including after a colliding span-id rewrite. That destination export is paired by the rewritten identity when the destination wrote one span with that identity. If two exported spans still cannot be told apart, the result says so. The renamed span is not reported as dropped. If a rewrite is followed by a filter that omits the rewritten span, the result names that filter from the rewritten identity. If that filter is on a destination pipeline, the result names that filter for that span only. When two exported spans still share an identity and prefix replay cannot pair them uniquely, the result says those identities cannot be told apart. A capture can already carry two spans with the same `trace_id` and `span_id`. The command keeps every capture span. When those spans have different names, an export is paired by identity and name. A sibling export is not proof that the other span was exported. If two spans still cannot be told apart, the result says so. The dropped span is not reported as exported. `--span-id` still explains a span id from the capture. A rewritten export id that was never in the capture stays not in the capture. The command does not invent a span id. A span that matches no route is reported from what this pinned Collector exported. A route condition is named only when the Collector identifies it.

For each log record, the result names every destination pipeline that exported it. If a destination received the record and then dropped it, the result names that processor when prefix replay can name it, even when another destination exported the same record. One export is not the whole answer. A log record that this pinned Collector omitted from every export is reported from that export. A processor that rewrites a field used in log identity is not named as a dropper when this Collector exported the rewritten record. That includes a processor on a destination pipeline. The rewriting processor is named from prefix replay. The rewritten fields are the fields that export carried. If a destination rewrite is followed by a destination filter that omits the rewritten record, the result names that filter from the rewritten identity. A log-record route condition is named only when the Collector identifies that condition for that record. A resource-context route can be reported from the export. The command does not claim that a resource evaluation identified one log record. A copy `route() where true` evaluation is not reported as identifying one log record. When two records produce the same identity, the result says they cannot be told apart. When two records still produce the same identity after a rewrite, the result says they cannot be told apart. Pairing prefers a span id when both records carry one, and body and time when those can be told apart. When a processor rewrites body and time, pairing uses fields the capture still carries when those can be told apart. When a processor rewrites a logs span id, pairing uses fields the capture still carries when those can be told apart. A `log_dedup` collapse is reported from the export. When `interval` is omitted, this Collector uses 10s. Replay waits longer than that interval, including prefix replay and a destination `log_dedup`. `log_dedup` remints the timestamp on each replay, so a survivor is paired by body, resource, scope, severity, kept attributes, and a span or trace id when both records carry one. A log record this Collector replaced through `log_dedup` is reported rewritten when that survivor is still in the export. A distinguishable log record this Collector omitted is dropped and named `log_dedup`. If a later filter omits the rewritten survivor, the result names that filter rather than reporting the original records as rewritten. If a later processor rewrites that survivor and this Collector still exported the rewritten record, the result is rewritten rather than dropped. That includes a destination processor. If that destination processor rewrites an input-pipeline `log_dedup` survivor and this Collector still exported the rewritten record, the result names `log_dedup` plus that destination processor. If a destination filter omits that survivor, the result names that filter. If a later filter then omits that rewritten record, the result names that filter. The command does not invent a log identity.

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
| [otelsight](https://github.com/otelsight/otelsight) | Runs Collector processors and connectors, including the routing connector, and diffs what a config change drops. |

[contrib issue #44479](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/44479) already asked for a per-span filter audit and was closed as inactive on 26 Jun 2026, without the feature. A closed feature request is not an empty field.

dropaudit still answers one capture, one span or one log record, from a real Collector run. It does not replace that diff.

## Limits of this version

- It is not the first Collector debugger, the first replay tool, or a replacement for Signal Studio, otelsight, the debug exporter, or the Collector's own metrics.
- It does not explain a span the SDK never exported, a span dropped before the Collector, or a span the backend lost.
- A capture plus a config does not diagnose a live cluster. Sampling, batching, and memory pressure depend on timing the capture may not contain. A `groupbytrace` hold on a complete capture is reported from the export after that hold. That result does not diagnose a live cluster, and a capture may not contain later spans a live `groupbytrace` would assemble.
- This version covers traces and logs, one pinned Collector Contrib release, one traces pipeline, one traces routing connector including `action: copy` on that connector, one logs pipeline, and one logs routing connector including `action: copy` on that connector. A traces destination pipeline that exports to more than one exporter is covered by naming every exporter that exported the span. A route that depends on request metadata is refused unless this replay carries that metadata; a capture does not contain HTTP or gRPC headers. Two identical log records cannot be told apart. Two spans that share `trace_id`, `span_id`, and name cannot be told apart. A capture whose signal does not match the pipeline is refused. Metrics, a mixed traces-and-logs audit, other connectors, a second routing connector, fan-out from the input pipeline, logs destination fan-out, and exporters that fail after acceptance are not covered; those results stay unknown or are refused.
- A log record has no span-id equivalent. Distinct `time_unix_nano` or `span_id` values can make records distinguishable when the capture and this Collector carry those fields. Pairing prefers a span id when both records carry one, and body and time when those can be told apart. When a processor rewrites body and time, pairing uses fields the capture still carries when those can be told apart. When a processor rewrites a logs span id, pairing uses fields the capture still carries when those can be told apart. When a processor rewrites body, time, and `http.route`, pairing uses remaining fields those records still carry when those can be told apart. The command does not invent an id. Logs routes are not matched by span id.
- A traces identity rewrite is not a drop. If a processor changes `span_id` or `trace_id` and this Collector still exported the span, the result names that processor from prefix replay and reports the rewritten `span_id` or `trace_id` the export carried. That includes a destination processor. A rewrite onto an identity another exported span already carries is reported from that export. The result can say those spans now share an identity. If a colliding rewrite is followed by a route, each span is reported from the destinations that received that span. A rewritten span is paired to a destination by rewritten identity and name. A sibling is not reported as exported, or as dropped, on a destination that never received it. That includes `action: copy`. If a rewrite is followed by a filter that omits the rewritten span, the result names that filter from the rewritten identity. If that filter is on a destination pipeline, the result names that filter for that span only. A real filter drop stays a drop. When two exported spans still share an identity and prefix replay cannot pair them uniquely, the result says those identities cannot be told apart. A name rewrite whose `trace_id` and `span_id` stayed the same can stay reported as exported, including after a colliding span-id rewrite. That destination export is paired by the rewritten identity when the destination wrote one span with that identity. If two exported spans still cannot be told apart, the result says so. The renamed span is not reported as dropped. A capture that already carries two spans with the same `trace_id` and `span_id` is kept. When those spans have different names, an export is paired by identity and name. A sibling export is not proof that the other span was exported. If two spans still cannot be told apart, the result says so. The dropped span is not reported as exported. A `span_pruning` collapse is reported from the export. The parent stays exported when this Collector still exported that parent. Original leaf span ids that were replaced by a summary span are not reported as rewritten. A collapsed leaf is reported dropped and named `span_pruning`. The result says this Collector replaced the original span with a summary span. When this Collector wrote more than one summary span with the same name, each collapsed leaf is paired to the summary this export carried, using the parent and the attributes that summary kept. A collapsed leaf is also paired when that summary's parent is itself a summary span. A capture parent id that this Collector replaced is not a reason to refuse that pairing. If this Collector replaced similar parent spans with a summary parent, those original parent span ids are reported dropped and named `span_pruning`. A later filter that omits one summary is named for that group's collapsed leaves. A later filter that omits every summary with that name is named as that filter. A later filter that omits a summary parent is named for that original parent. The collapsed leaves stay named `span_pruning` unless a later filter also omits the leaf summary. A later filter that omits the parent is named as a drop. The command does not invent a span id. `--span-id` still explains a span id from the capture. The summary span id was never in the capture, so it stays not in the capture. If a traces destination pipeline exports to more than one exporter, the result names every exporter that exported the span. A destination `span_pruning` collapse is reported from that destination export. Original leaf span ids that this destination replaced with a summary span are dropped and named `span_pruning` on that destination. An original parent that this destination replaced is dropped and named `span_pruning` on that destination. The parent stays exported on that destination when this Collector still exported that parent. A surviving summary with the same name is not the original span. If a copy destination did not prune, those original ids stay exported from that copy destination. If the pruning destination fans out, the result names every exporter that exported the parent and does not name an exporter as having exported those original leaf ids. If a later destination filter omits the summary, the result names that filter for the collapsed leaves on that destination. A `span_pruning` collapse on a routing input pipeline is reported from the export. Original leaf span ids that this Collector replaced with a summary span are dropped and named `span_pruning`. The parent stays exported on the destination that received it when this Collector still exported that parent. If a later destination filter omits the summary, the result names that filter for the collapsed leaves. Logs destination fan-out is refused. Outlier preservation is left for later.
- An ambiguous match is not, by itself, proof that this Collector exported the span. If the final export does not contain the survivor, the result is a drop.
- A logs rewrite is not a drop. If a processor changes a field used in log identity and this Collector still exported the record, the result names that processor from prefix replay and reports the rewritten fields the export carried. That includes a destination processor, and it includes an attributes, `groupbyattrs`, or resource rewrite even without `log_dedup`. Pairing prefers a span id when both records carry one, and body and time when those can be told apart. When a processor rewrites body and time and this Collector still exported the rewritten record, the result is rewritten rather than dropped. Pairing then uses fields the capture still carries when those can be told apart. When a processor rewrites a logs span id and this Collector still exported the rewritten record, the result is rewritten rather than dropped. Pairing then uses fields the capture still carries when those can be told apart. When a processor rewrites body, time, and `http.route` and this Collector still exported the rewritten record, the result is rewritten rather than dropped. Pairing then uses remaining fields those records still carry when those can be told apart. If two records still cannot be told apart, the result says so. If a later filter omits that rewritten record, the result names that filter. If a destination rewrite is followed by a destination filter that omits the rewritten record, the result names that filter from the rewritten identity. A real filter drop stays a drop. A `log_dedup` collapse is reported from the export. When `interval` is omitted, this Collector uses 10s. Replay waits longer than that interval. A log record this Collector replaced through `log_dedup` is reported rewritten when that survivor is still in the export. A distinguishable log record this Collector omitted is dropped and named `log_dedup`. If a later filter omits the rewritten survivor, the result names that filter. If a later processor rewrites that survivor and this Collector still exported the rewritten record, the result is rewritten rather than dropped. That includes a destination processor. If that destination processor rewrites an input-pipeline `log_dedup` survivor and this Collector still exported the rewritten record, the result names `log_dedup` plus that destination processor. If a destination filter omits that survivor, the result names that filter. If a later filter then omits that rewritten record, the result names that filter. The command does not invent a log identity.
- A log-record route is named only when the Collector identifies it. A resource-context route can be reported from the export. The command does not claim that a resource evaluation identified one log record. A copy `route() where true` evaluation is not reported as identifying one log record.
- A span or log record exported by one destination can still be dropped by another. One export is not the whole answer.
- A span or log record that matched no route is reported from this replay. The command does not invent a route condition the Collector did not identify.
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
