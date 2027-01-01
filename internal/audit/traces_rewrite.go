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
	Collapsed     bool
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
	used := make([]bool, len(prefixes[0]))
	matched := make([]bool, len(fates))
	pairCapturePrefix(&fates, prefixes[0], used, matched, true)
	pairCapturePrefix(&fates, prefixes[0], used, matched, false)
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
	followCollapsedSpans(fates, next, used, matched, processor)
	matchSpanPrefix(fates, next, used, matched, true)
	matchSpanPrefix(fates, next, used, matched, false)
	var goneIdx []int
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous || fate.Collapsed || matched[i] {
			continue
		}
		goneIdx = append(goneIdx, i)
	}
	var born []capture.Span
	var bornIdx []int
	for i, span := range next {
		if !used[i] {
			born = append(born, span)
			bornIdx = append(bornIdx, i)
		}
	}
	gone := make([]capture.Span, len(goneIdx))
	for i, idx := range goneIdx {
		gone[i] = (*fates)[idx].Current
	}
	collapsed := collapseSpanGroups(gone, born, next)
	remainGone := make([]int, 0, len(goneIdx))
	remainGoneSpans := make([]capture.Span, 0, len(goneIdx))
	usedBorn := map[int]bool{}
	for gi, idx := range goneIdx {
		if bi, ok := collapsed[gi]; ok {
			fate := &(*fates)[idx]
			fate.Collapsed = true
			fate.Current = born[bi]
			usedBorn[bi] = true
			used[bornIdx[bi]] = true
			continue
		}
		remainGone = append(remainGone, idx)
		remainGoneSpans = append(remainGoneSpans, gone[gi])
	}
	remainBorn := make([]capture.Span, 0, len(born))
	for bi, span := range born {
		if usedBorn[bi] {
			continue
		}
		remainBorn = append(remainBorn, span)
	}
	pairs, ambiguous := pairRewrittenSpans(remainGoneSpans, remainBorn)
	for gi, idx := range remainGone {
		fate := &(*fates)[idx]
		if bi, ok := pairs[gi]; ok {
			fate.Current = remainBorn[bi]
			if spanIdentityChanged(remainGoneSpans[gi], remainBorn[bi]) {
				fate.Rewriters = append(fate.Rewriters, processor)
			}
			continue
		}
		if ambiguous && len(remainBorn) > 0 {
			fate.Ambiguous = true
			fate.Rewriters = append(fate.Rewriters, processor)
			continue
		}
		fate.DropProcessor = processor
	}
}

// followCollapsedSpans keeps every collapsed leaf on the summary span this
// Collector exported. Several capture spans can share that one summary.
func followCollapsedSpans(fates *[]spanFate, next []capture.Span, used, matched []bool, processor string) {
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Collapsed || fate.DropProcessor != "" {
			continue
		}
		found := collapsedSummaryIndex(next, fate.Current)
		if found >= 0 {
			used[found] = true
			matched[i] = true
			fate.Current = next[found]
			continue
		}
		fate.DropProcessor = processor
		matched[i] = true
	}
}

// collapsedSummaryIndex finds the summary span this prefix exported for a
// collapsed leaf. span_pruning mints a new summary span id on each replay, so
// later prefixes are followed by the parent this export carried and the
// attributes that summary kept, not by a span id from an earlier prefix.
func collapsedSummaryIndex(next []capture.Span, current capture.Span) int {
	return matchingSummaryIndex(next, next, current)
}

// collapseSpanGroups records a many-to-one replacement observed in this prefix
// export. Similar leaf spans that left, plus a summary span this export carried
// for that parent and the attributes that summary kept, are a collapse. Two
// summaries with the same name stay two groups. A capture parent id that this
// Collector replaced is not a reason to refuse that pairing. The command does
// not reimplement the prune and does not invent a span id.
func collapseSpanGroups(gone, born, next []capture.Span) map[int]int {
	out := map[int]int{}
	if len(gone) < 2 || len(born) == 0 {
		return out
	}
	groups := map[int][]int{}
	for gi, leaf := range gone {
		bi := matchingSummaryIndex(born, next, leaf)
		if bi < 0 {
			continue
		}
		groups[bi] = append(groups[bi], gi)
	}
	for bi, goneIdx := range groups {
		if len(goneIdx) < 2 {
			continue
		}
		for _, gi := range goneIdx {
			out[gi] = bi
		}
	}
	return out
}

func matchingSummaryIndex(candidates, present []capture.Span, span capture.Span) int {
	if span.TraceID == "" || span.Name == "" {
		return -1
	}
	preferSummary := false
	for _, candidate := range candidates {
		if isSummarySpan(candidate) {
			preferSummary = true
			break
		}
	}
	requireParent := parentStillPresent(present, span.ParentSpanID)
	found := -1
	for j, candidate := range candidates {
		if preferSummary && !isSummarySpan(candidate) {
			continue
		}
		if !summaryMatchesCollapsedSpan(span, candidate, requireParent) {
			continue
		}
		if found >= 0 {
			return -1
		}
		found = j
	}
	return found
}

// parentStillPresent reports whether this export still carried the capture
// parent. A parent id that this Collector replaced is not, by itself, a reason
// to refuse pairing a collapsed leaf to the summary this export carried.
func parentStillPresent(present []capture.Span, parentID string) bool {
	if parentID == "" {
		return false
	}
	for _, span := range present {
		if span.SpanID == parentID {
			return true
		}
	}
	return false
}

func isSummarySpan(span capture.Span) bool {
	if span.Attributes == nil {
		return false
	}
	return span.Attributes["aggregation.is_summary"] == "true"
}

func summaryMatchesCollapsedSpan(span, candidate capture.Span, requireParent bool) bool {
	if candidate.TraceID != span.TraceID || candidate.Name != span.Name {
		return false
	}
	if requireParent && span.ParentSpanID != "" && candidate.ParentSpanID != "" && span.ParentSpanID != candidate.ParentSpanID {
		return false
	}
	return keptAttributesMatch(span, candidate)
}

func keptAttributesMatch(span, candidate capture.Span) bool {
	if len(span.Attributes) == 0 || len(candidate.Attributes) == 0 {
		return true
	}
	for key, value := range span.Attributes {
		if strings.HasPrefix(key, "aggregation.") {
			continue
		}
		if other, ok := candidate.Attributes[key]; ok && other != value {
			return false
		}
	}
	for key, value := range candidate.Attributes {
		if strings.HasPrefix(key, "aggregation.") {
			continue
		}
		if other, ok := span.Attributes[key]; ok && other != value {
			return false
		}
	}
	return true
}

func pairCapturePrefix(fates *[]spanFate, start []capture.Span, used, matched []bool, requireName bool) {
	for i := range *fates {
		if matched[i] {
			continue
		}
		for j, span := range start {
			if used[j] || key(span) != key((*fates)[i].Capture) {
				continue
			}
			if requireName && span.Name != (*fates)[i].Capture.Name {
				continue
			}
			used[j] = true
			matched[i] = true
			(*fates)[i].Seen = true
			(*fates)[i].Current = span
			break
		}
	}
}

func matchSpanPrefix(fates *[]spanFate, next []capture.Span, used, matched []bool, requireName bool) {
	for i := range *fates {
		fate := &(*fates)[i]
		if !fate.Seen || fate.DropProcessor != "" || fate.Ambiguous || fate.Collapsed || matched[i] {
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
	if pairSpansByUniqueTraceAndName(gone, born, pairs) {
		return pairs, false
	}
	if len(gone) == 1 && len(born) == 1 {
		if gone[0].Name == "" || born[0].Name == "" || gone[0].Name == born[0].Name {
			pairs[0] = 0
			return pairs, false
		}
		return pairs, false
	}
	return pairs, true
}

func pairSpansByUniqueTraceAndName(gone, born []capture.Span, pairs map[int]int) bool {
	return pairSpansByUniqueKey(gone, born, pairs, func(s capture.Span) string {
		if s.TraceID == "" || s.Name == "" {
			return ""
		}
		return s.TraceID + "\x00" + s.Name
	})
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

func collapsedSpanDetail() string {
	return "this Collector replaced the original span with a summary span"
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

func spanFateByCapture(fates []spanFate, span capture.Span) spanFate {
	return spanFateForDest(fates, span)
}

// spanMatch is how one span was found among spans that may share an identity.
type spanMatch struct {
	Found     bool
	Ambiguous bool
}

// exportedSpanMatch finds a span by identity, then by name when two spans share
// that identity. A unique identity still matches after a name rewrite, unless a
// sibling already carries that exported name. When two spans still share an
// identity and a name, the match is ambiguous.
func exportedSpanMatch(spans []capture.Span, span capture.Span, siblings []capture.Span) spanMatch {
	if span.SpanID == "" {
		return spanMatch{}
	}
	var same []capture.Span
	id := key(span)
	for _, got := range spans {
		if key(got) == id {
			same = append(same, got)
		}
	}
	if len(same) == 0 {
		return spanMatch{}
	}
	if span.Name != "" {
		named := 0
		for _, got := range same {
			if got.Name == span.Name {
				named++
			}
		}
		captureNamed := namedCaptureSiblings(siblings, span)
		if captureNamed > 1 {
			if named == 0 {
				return spanMatch{}
			}
			return spanMatch{Found: true, Ambiguous: true}
		}
		if named == 1 {
			return spanMatch{Found: true}
		}
		if named > 1 {
			return spanMatch{Found: true, Ambiguous: true}
		}
		if siblingOwnsExportedSpan(siblings, span, same[0]) || captureSiblingSharesIdentity(siblings, span) {
			return spanMatch{}
		}
		if len(same) == 1 {
			return spanMatch{Found: true}
		}
		return spanMatch{}
	}
	if captureSiblingSharesIdentity(siblings, span) {
		return spanMatch{Found: true, Ambiguous: true}
	}
	if len(same) == 1 {
		return spanMatch{Found: true}
	}
	return spanMatch{Found: true, Ambiguous: true}
}

func namedCaptureSiblings(siblings []capture.Span, span capture.Span) int {
	if span.Name == "" {
		return 0
	}
	n := 0
	for _, other := range siblings {
		if key(other) == key(span) && other.Name == span.Name {
			n++
		}
	}
	return n
}

func captureSiblingSharesIdentity(siblings []capture.Span, span capture.Span) bool {
	for _, other := range siblings {
		if key(other) != key(span) {
			continue
		}
		if other.Name != span.Name {
			return true
		}
	}
	return false
}

func captureExportNameCount(exported []capture.Span, span capture.Span) int {
	n := 0
	for _, got := range exported {
		if key(got) == key(span) && got.Name == span.Name {
			n++
		}
	}
	return n
}

func spanNeedsIsolate(exported []capture.Span, span capture.Span, siblings []capture.Span) bool {
	match := exportedSpanMatch(exported, span, siblings)
	if !match.Found || match.Ambiguous {
		return true
	}
	if namedCaptureSiblings(siblings, span) > 1 && captureExportNameCount(exported, span) < namedCaptureSiblings(siblings, span) {
		return true
	}
	return false
}

func indistinguishableCaptureSpan(span capture.Span, siblings []capture.Span) bool {
	return namedCaptureSiblings(siblings, span) > 1
}

func spansWithKey(spans []capture.Span, id string) []capture.Span {
	var out []capture.Span
	for _, span := range spans {
		if key(span) == id {
			out = append(out, span)
		}
	}
	return out
}

// destExportedSpanMatch pairs a destination export after destination processors
// may have rewritten the span name. When this destination received one span
// with the rewritten identity and wrote one span with that identity, the
// export is that span even if the name changed. If two exported spans still
// share the identity and prefix replay cannot pair them by name, the match is
// ambiguous.
func destExportedSpanMatch(exported, received []capture.Span, span capture.Span, siblings []capture.Span) spanMatch {
	got := exportedSpanMatch(exported, span, siblings)
	if got.Found || span.SpanID == "" {
		return got
	}
	id := key(span)
	exportedSame := spansWithKey(exported, id)
	receivedSame := spansWithKey(received, id)
	if len(exportedSame) == 1 && len(receivedSame) == 1 {
		return spanMatch{Found: true}
	}
	if len(exportedSame) > 1 {
		return spanMatch{Found: true, Ambiguous: true}
	}
	return got
}

func destNameUnpaired(received, exported []capture.Span) bool {
	used := make([]bool, len(exported))
	matched := make([]bool, len(received))
	matchReceivedSpans(received, exported, used, matched, true)
	for _, ok := range matched {
		if !ok {
			return true
		}
	}
	return false
}

func siblingOwnsExportedSpan(siblings []capture.Span, span, exported capture.Span) bool {
	if exported.Name == "" {
		return false
	}
	for _, other := range siblings {
		if key(other) != key(exported) {
			continue
		}
		if key(other) == key(span) && other.Name == span.Name {
			continue
		}
		if other.Name == exported.Name {
			return true
		}
	}
	return false
}

func currentSpanMatches(spans []capture.Span, fates []spanFate) []capture.Span {
	out := make([]capture.Span, len(spans))
	for i, span := range spans {
		fate := spanFateByCapture(fates, span)
		if fate.Seen && fate.Current.SpanID != "" {
			out[i] = fate.Current
			continue
		}
		out[i] = span
	}
	return out
}

func destDroppedUnpaired(received, exported []capture.Span) bool {
	used := make([]bool, len(exported))
	matched := make([]bool, len(received))
	matchReceivedSpans(received, exported, used, matched, true)
	matchReceivedSpans(received, exported, used, matched, false)
	for _, ok := range matched {
		if !ok {
			return true
		}
	}
	return false
}

func matchReceivedSpans(received, exported []capture.Span, used, matched []bool, requireName bool) {
	for i, span := range received {
		if matched[i] {
			continue
		}
		same := 0
		for j, got := range exported {
			if used[j] || key(got) != key(span) {
				continue
			}
			if requireName && got.Name != span.Name {
				continue
			}
			same++
		}
		if !requireName && same != 1 {
			continue
		}
		if requireName && same == 0 {
			continue
		}
		if requireName && same > 1 {
			continue
		}
		for j, got := range exported {
			if used[j] || key(got) != key(span) {
				continue
			}
			if requireName && got.Name != span.Name {
				continue
			}
			used[j] = true
			matched[i] = true
			break
		}
	}
}

func spanFateForDest(fates []spanFate, span capture.Span) spanFate {
	if span.SpanID == "" {
		return spanFate{}
	}
	var same []spanFate
	id := key(span)
	for _, fate := range fates {
		if key(fate.Capture) == id {
			same = append(same, fate)
		}
	}
	if len(same) == 0 {
		return spanFate{}
	}
	if len(same) == 1 {
		return same[0]
	}
	if span.Name == "" {
		out := same[0]
		out.Ambiguous = true
		return out
	}
	var named []spanFate
	for _, fate := range same {
		if fate.Capture.Name == span.Name {
			named = append(named, fate)
		}
	}
	if len(named) == 1 {
		return named[0]
	}
	if len(named) > 1 {
		out := named[0]
		out.Ambiguous = true
		return out
	}
	return spanFate{}
}
