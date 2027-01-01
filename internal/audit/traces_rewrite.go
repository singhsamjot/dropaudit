package audit

import (
	"strings"

	"github.com/singhsamjot/dropaudit/internal/capture"
	"github.com/singhsamjot/dropaudit/internal/collector"
)

// spanFate is what prefix replay found for one capture span.
type spanFate struct {
	Capture       capture.Span
	Current       capture.Span
	Rewriters     []string
	DropProcessor string
	Ambiguous     bool
	Seen          bool
}

func followSpanFates(spans []capture.Span, prefixes [][]capture.Span, processors []string) []spanFate {
	fates := make([]spanFate, len(spans))
	for i, span := range spans {
		fates[i] = spanFate{Capture: span, Current: span}
	}
	if len(prefixes) == 0 {
		return fates
	}
	used := map[string]int{}
	start := countSpanKeys(prefixes[0])
	for i := range fates {
		id := key(fates[i].Capture)
		if used[id] < start[id] {
			fates[i].Seen = true
			fates[i].Current = spanWithKey(prefixes[0], id, used[id])
			used[id]++
		}
	}
	for p, proc := range processors {
		if p+1 >= len(prefixes) {
			break
		}
		applySpanPrefix(&fates, prefixes[p+1], proc)
	}
	return fates
}

func applySpanPrefix(fates *[]spanFate, next []capture.Span, processor string) {
	used := make([]bool, len(next))
	matched := make([]bool, len(*fates))
	matchSpanPrefix(fates, next, used, matched, true)
	matchSpanPrefix(fates, next, used, matched, false)
	var goneIdx []int
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous || matched[i] {
			continue
		}
		goneIdx = append(goneIdx, i)
	}
	var born []capture.Span
	for i, span := range next {
		if !used[i] {
			born = append(born, span)
		}
	}
	gone := make([]capture.Span, len(goneIdx))
	for i, idx := range goneIdx {
		gone[i] = (*fates)[idx].Current
	}
	pairs, ambiguous := pairRewrittenSpans(gone, born)
	for gi, idx := range goneIdx {
		fate := &(*fates)[idx]
		if bi, ok := pairs[gi]; ok {
			fate.Current = born[bi]
			if spanIdentityChanged(gone[gi], born[bi]) {
				fate.Rewriters = append(fate.Rewriters, processor)
			}
			continue
		}
		if ambiguous && len(born) > 0 {
			fate.Ambiguous = true
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		fate.DropProcessor = processor
	}
}

func matchSpanPrefix(fates *[]spanFate, next []capture.Span, used, matched []bool, requireName bool) {
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous || matched[i] {
			continue
		}
		for j, span := range next {
			if used[j] || key(span) != key(fate.Current) {
				continue
			}
			if requireName && span.Name != fate.Current.Name {
				continue
			}
			used[j] = true
			matched[i] = true
			fate.Current = span
			break
		}
	}
}

func spanWithKey(spans []capture.Span, id string, n int) capture.Span {
	seen := 0
	for _, span := range spans {
		if key(span) != id {
			continue
		}
		if seen == n {
			return span
		}
		seen++
	}
	if len(spans) == 0 {
		return capture.Span{}
	}
	return spans[0]
}

func pairRewrittenSpans(gone, born []capture.Span) (map[int]int, bool) {
	pairs := map[int]int{}
	if len(gone) == 0 || len(born) == 0 {
		return pairs, false
	}
	if pairSpansByUniqueKey(gone, born, pairs, func(s capture.Span) string { return s.SpanID }) {
		return pairs, false
	}
	if pairSpansByUniqueKey(gone, born, pairs, func(s capture.Span) string { return s.Name }) {
		return pairs, false
	}
	if pairSpansByUniqueKey(gone, born, pairs, func(s capture.Span) string { return s.TraceID }) {
		return pairs, false
	}
	if len(gone) == 1 && len(born) == 1 {
		pairs[0] = 0
		return pairs, false
	}
	return pairs, true
}

func pairSpansByUniqueKey(gone, born []capture.Span, pairs map[int]int, keyFn func(capture.Span) string) bool {
	goneKeys := map[string]int{}
	bornKeys := map[string][]int{}
	for _, span := range gone {
		k := keyFn(span)
		if k == "" {
			return false
		}
		goneKeys[k]++
	}
	for i, span := range born {
		k := keyFn(span)
		if k == "" {
			return false
		}
		bornKeys[k] = append(bornKeys[k], i)
	}
	for k, n := range goneKeys {
		if n != 1 || len(bornKeys[k]) != 1 {
			return false
		}
	}
	if len(goneKeys) != len(gone) {
		return false
	}
	for i, span := range gone {
		pairs[i] = bornKeys[keyFn(span)][0]
	}
	return len(pairs) == len(gone)
}

func spanIdentityChanged(before, after capture.Span) bool {
	return before.TraceID != after.TraceID || before.SpanID != after.SpanID
}

func rewrittenSpanDetail(before, after capture.Span) string {
	var parts []string
	if before.SpanID != after.SpanID && after.SpanID != "" {
		parts = append(parts, "span="+after.SpanID)
	}
	if before.TraceID != after.TraceID && after.TraceID != "" {
		parts = append(parts, "trace="+after.TraceID)
	}
	return strings.Join(parts, " ")
}

func indistinguishableSpanDetail() string {
	return "these span identities cannot be told apart"
}

func sharedSpanIdentityDetail() string {
	return "these spans now share an identity"
}

func withSharedSpanIdentity(detail string, exported []capture.Span, current capture.Span) string {
	if countSpanKeys(exported)[key(current)] < 2 {
		return detail
	}
	shared := sharedSpanIdentityDetail()
	if detail == "" {
		return shared
	}
	if strings.Contains(detail, shared) {
		return detail
	}
	return detail + "  " + shared
}

func countSpanKeys(spans []capture.Span) map[string]int {
	out := map[string]int{}
	for _, span := range spans {
		out[key(span)]++
	}
	return out
}

func pipelineExportedSpans(run *collector.Result, name string) []capture.Span {
	if run == nil || run.ExportedSpansByPipeline == nil {
		return nil
	}
	return run.ExportedSpansByPipeline[name]
}

func exportedSpanCount(spans []capture.Span, span capture.Span) int {
	if span.SpanID == "" {
		return 0
	}
	n := 0
	id := key(span)
	for _, got := range spans {
		if key(got) == id {
			n++
		}
	}
	return n
}

func spanFateByCapture(fates []spanFate, span capture.Span) spanFate {
	id := key(span)
	for _, fate := range fates {
		if key(fate.Capture) == id {
			return fate
		}
	}
	return spanFate{}
}

func exportedHasSpan(exported map[string]capture.Span, span capture.Span) bool {
	if exported == nil || span.SpanID == "" {
		return false
	}
	_, ok := exported[key(span)]
	return ok
}
