package audit

import (
	"testing"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

func TestPairRewrittenSpansUsesAFieldTheCaptureCarries(t *testing.T) {
	gone := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
	}
	born := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /health"},
	}
	pairs, ambiguous := pairRewrittenSpans(gone, born)
	if ambiguous {
		t.Fatal("unique name should pair the rewritten health span")
	}
	if pairs[0] != 0 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenSpansDoesNotInventAnID(t *testing.T) {
	gone := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
	}
	born := []capture.Span{
		{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "aaaaaaaaaaaaaaaa", Name: "changed-a"},
		{TraceID: "cccccccccccccccccccccccccccccccc", SpanID: "cccccccccccccccc", Name: "changed-b"},
	}
	pairs, ambiguous := pairRewrittenSpans(gone, born)
	if !ambiguous {
		t.Fatalf("unmatched fields were paired: %v", pairs)
	}
	if len(pairs) != 0 {
		t.Fatalf("invented pairs = %v", pairs)
	}
}

func TestFollowSpanFatesNamesAFilterAfterARewriteWhenTheExportIsEmpty(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
	}
	prefixes := [][]capture.Span{
		{{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"}},
		{{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /health"}},
		nil,
	}
	fates := followSpanFates(spans, prefixes, []string{"transform/spanid", "filter/rewritten"})
	if len(fates) != 1 {
		t.Fatalf("fates = %+v", fates)
	}
	if fates[0].DropProcessor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.SpanID != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("rewritten span id = %q", fates[0].Current.SpanID)
	}
	if len(fates[0].Rewriters) != 1 || fates[0].Rewriters[0] != "transform/spanid" {
		t.Fatalf("rewriters = %v", fates[0].Rewriters)
	}
}

func TestFollowSpanFatesKeepsACollidingRewrite(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	prefixes := [][]capture.Span{
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"transform/spanid"})
	if len(fates) != 2 {
		t.Fatalf("fates = %+v", fates)
	}
	if fates[0].DropProcessor != "" {
		t.Fatalf("health drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.SpanID != "2222222222222222" || fates[0].Current.Name != "GET /health" {
		t.Fatalf("rewritten health = %+v", fates[0].Current)
	}
	if len(fates[0].Rewriters) != 1 || fates[0].Rewriters[0] != "transform/spanid" {
		t.Fatalf("rewriters = %v", fates[0].Rewriters)
	}
	if fates[1].Current.Name != "GET /cart" || len(fates[1].Rewriters) != 0 {
		t.Fatalf("cart fate = %+v", fates[1])
	}
}

func TestFollowSpanFatesNamesAFilterAfterACollidingRewrite(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	prefixes := [][]capture.Span{
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"transform/spanid", "filter/rewritten"})
	if fates[0].DropProcessor != "filter/rewritten" {
		t.Fatalf("health drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.SpanID != "2222222222222222" || fates[0].Current.Name != "GET /health" {
		t.Fatalf("rewritten health = %+v", fates[0].Current)
	}
	if fates[1].DropProcessor != "" || fates[1].Current.Name != "GET /cart" {
		t.Fatalf("cart fate = %+v", fates[1])
	}
}

func TestFollowSpanFatesDoesNotInventASpanWhenNamesCollide(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
	}
	prefixes := [][]capture.Span{
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /health"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"transform/spanid"})
	for _, fate := range fates {
		if !fate.Ambiguous {
			t.Fatalf("shared identity was paired uniquely: %+v", fate)
		}
		if fate.Current.SpanID == "aaaaaaaaaaaaaaaa" && fate.Capture.SpanID != "aaaaaaaaaaaaaaaa" {
			t.Fatalf("invented pairing %+v", fate)
		}
	}
}

func TestExportedSpanMatchPairsASharedIdentityByName(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	health := capture.Span{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"}
	got := exportedSpanMatch(spans, health, spans)
	if !got.Found || got.Ambiguous {
		t.Fatalf("health match = %+v", got)
	}
	cart := capture.Span{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"}
	got = exportedSpanMatch(spans, cart, spans)
	if !got.Found || got.Ambiguous {
		t.Fatalf("cart match = %+v", got)
	}
	other := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	got = exportedSpanMatch(other, health, spans)
	if got.Found {
		t.Fatal("health span was paired to a destination that exported only the cart span")
	}
	healthOnly := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
	}
	got = exportedSpanMatch(healthOnly, cart, spans)
	if got.Found {
		t.Fatal("cart span was paired to a destination that exported only the rewritten health span")
	}
	renamed := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "rewritten"},
	}
	got = exportedSpanMatch(renamed, capture.Span{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"}, nil)
	if !got.Found || got.Ambiguous {
		t.Fatalf("unique identity name rewrite = %+v", got)
	}
}

func TestDestExportedSpanMatchPairsANameRewriteByRewrittenIdentity(t *testing.T) {
	siblings := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	health := siblings[0]
	received := []capture.Span{health}
	renamedCart := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	got := destExportedSpanMatch(renamedCart, received, health, siblings)
	if !got.Found || got.Ambiguous {
		t.Fatalf("dest rename onto GET /cart = %+v", got)
	}
	renamedReady := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /ready"},
	}
	got = destExportedSpanMatch(renamedReady, received, health, siblings)
	if !got.Found || got.Ambiguous {
		t.Fatalf("dest rename onto GET /ready = %+v", got)
	}
}

func TestDestExportedSpanMatchDoesNotPairASiblingWhenTheDestinationReceivedTwoSpans(t *testing.T) {
	siblings := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	received := siblings
	exported := []capture.Span{siblings[1]}
	got := destExportedSpanMatch(exported, received, siblings[0], siblings)
	if got.Found {
		t.Fatalf("dropped health span was paired to the sibling cart export: %+v", got)
	}
}

func TestDestExportedSpanMatchSaysWhenTwoExportsCannotBeToldApart(t *testing.T) {
	siblings := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	exported := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	got := destExportedSpanMatch(exported, siblings, siblings[0], siblings)
	if !got.Found || !got.Ambiguous {
		t.Fatalf("two dest exports with the same identity and name = %+v", got)
	}
}

func TestExportedSpanMatchDoesNotTreatASiblingExportAsTheOtherSpan(t *testing.T) {
	captureSpans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /pay"},
	}
	exported := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /pay"},
	}
	got := exportedSpanMatch(exported, captureSpans[0], captureSpans)
	if got.Found {
		t.Fatal("health span was paired to a sibling export named GET /pay")
	}
	got = exportedSpanMatch(exported, captureSpans[1], captureSpans)
	if !got.Found || got.Ambiguous {
		t.Fatalf("pay match = %+v", got)
	}
}

func TestExportedSpanMatchDoesNotInventASpanWhenNamesCollide(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"},
	}
	got := exportedSpanMatch(spans, capture.Span{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /health"}, spans)
	if !got.Found || !got.Ambiguous {
		t.Fatalf("shared identity and name = %+v", got)
	}
}

func TestFollowSpanFatesCollapsesSimilarLeavesOntoTheSummarySpan(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000002", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000003", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000004", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000005", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000006", Name: "SELECT"},
	}
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Name: "SELECT"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning"})
	if fates[0].Collapsed || fates[0].DropProcessor != "" || fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("parent fate = %+v", fates[0])
	}
	for _, fate := range fates[1:] {
		if !fate.Collapsed {
			t.Fatalf("leaf was not collapsed: %+v", fate)
		}
		if fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed leaf was treated as rewritten: %+v", fate)
		}
		if fate.Current.Name != "SELECT" || fate.Current.TraceID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
			t.Fatalf("summary span = %+v", fate.Current)
		}
		if fate.Capture.SpanID == "bbbbbbbbbbbbbbbb" {
			t.Fatalf("invented capture span id: %+v", fate)
		}
	}
}

func TestFollowSpanFatesNamesAFilterThatOmitsTheSummarySpan(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000002", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000003", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000004", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000005", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000006", Name: "SELECT"},
	}
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Name: "SELECT"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning", "filter/select"})
	if fates[0].DropProcessor != "" {
		t.Fatalf("parent drop processor = %q", fates[0].DropProcessor)
	}
	for _, fate := range fates[1:] {
		if fate.DropProcessor != "filter/select" {
			t.Fatalf("collapsed leaf drop processor = %q", fate.DropProcessor)
		}
		if fate.Current.Name != "SELECT" {
			t.Fatalf("summary name = %q", fate.Current.Name)
		}
	}
}

func TestFollowSpanFatesPairsEachCollapsedLeafToTheSummaryThisExportCarried(t *testing.T) {
	spans := twoSelectGroups()
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summarySELECT("bbbbbbbbbbbbbbbb", "1111111111111111", "SELECT 1"),
			summarySELECT("cccccccccccccccc", "1111111111111111", "SELECT 2"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning"})
	if fates[0].Collapsed || fates[0].DropProcessor != "" || fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("parent fate = %+v", fates[0])
	}
	for i, fate := range fates[1:] {
		if !fate.Collapsed {
			t.Fatalf("leaf was not collapsed: %+v", fate)
		}
		if fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed leaf was treated as rewritten: %+v", fate)
		}
		want := "SELECT 1"
		wantID := "bbbbbbbbbbbbbbbb"
		if i >= 5 {
			want = "SELECT 2"
			wantID = "cccccccccccccccc"
		}
		if fate.Current.Attributes["db.statement"] != want {
			t.Fatalf("leaf %s paired to %+v, want %s", fate.Capture.SpanID, fate.Current, want)
		}
		if fate.Current.SpanID != wantID {
			t.Fatalf("leaf %s summary id = %q", fate.Capture.SpanID, fate.Current.SpanID)
		}
		if fate.Capture.SpanID == "bbbbbbbbbbbbbbbb" || fate.Capture.SpanID == "cccccccccccccccc" {
			t.Fatalf("invented capture span id: %+v", fate)
		}
	}
}

func TestFollowSpanFatesNamesAFilterThatOmitsOneSummary(t *testing.T) {
	spans := twoSelectGroups()
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summarySELECT("bbbbbbbbbbbbbbbb", "1111111111111111", "SELECT 1"),
			summarySELECT("cccccccccccccccc", "1111111111111111", "SELECT 2"),
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summarySELECT("dddddddddddddddd", "1111111111111111", "SELECT 2"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning", "filter/select1"})
	if fates[0].DropProcessor != "" {
		t.Fatalf("parent drop processor = %q", fates[0].DropProcessor)
	}
	for i, fate := range fates[1:] {
		if i < 5 {
			if fate.DropProcessor != "filter/select1" {
				t.Fatalf("SELECT 1 leaf drop processor = %q", fate.DropProcessor)
			}
			continue
		}
		if fate.DropProcessor != "" || !fate.Collapsed {
			t.Fatalf("SELECT 2 leaf fate = %+v", fate)
		}
		if fate.Current.Attributes["db.statement"] != "SELECT 2" {
			t.Fatalf("SELECT 2 leaf paired to %+v", fate.Current)
		}
	}
}

func TestFollowSpanFatesNamesAFilterThatOmitsEverySummaryWithThatName(t *testing.T) {
	spans := twoSelectGroups()
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summarySELECT("bbbbbbbbbbbbbbbb", "1111111111111111", "SELECT 1"),
			summarySELECT("cccccccccccccccc", "1111111111111111", "SELECT 2"),
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning", "filter/select"})
	if fates[0].DropProcessor != "" {
		t.Fatalf("parent drop processor = %q", fates[0].DropProcessor)
	}
	for _, fate := range fates[1:] {
		if fate.DropProcessor != "filter/select" {
			t.Fatalf("collapsed leaf drop processor = %q", fate.DropProcessor)
		}
	}
}

func TestFollowSpanFatesPairsCollapsedLeavesByParentWhenSummariesShareAName(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /checkout"},
		{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "cccccccccccccccc", Name: "GET /cart"},
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		spans = append(spans, leafSELECT("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", id, "aaaaaaaaaaaaaaaa", "SELECT 1"))
	}
	for _, id := range []string{"0000000000000014", "0000000000000015", "0000000000000016", "0000000000000017", "0000000000000018"} {
		spans = append(spans, leafSELECT("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", id, "cccccccccccccccc", "SELECT 1"))
	}
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "aaaaaaaaaaaaaaaa", Name: "GET /checkout"},
			{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "cccccccccccccccc", Name: "GET /cart"},
			summarySELECTOn("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "dddddddddddddddd", "aaaaaaaaaaaaaaaa", "SELECT 1"),
			summarySELECTOn("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "eeeeeeeeeeeeeeee", "cccccccccccccccc", "SELECT 1"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning"})
	if fates[0].DropProcessor != "" || fates[1].DropProcessor != "" {
		t.Fatalf("parent fates = %+v %+v", fates[0], fates[1])
	}
	for i, fate := range fates[2:] {
		if !fate.Collapsed || fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed leaf fate = %+v", fate)
		}
		wantParent := "aaaaaaaaaaaaaaaa"
		wantID := "dddddddddddddddd"
		if i >= 5 {
			wantParent = "cccccccccccccccc"
			wantID = "eeeeeeeeeeeeeeee"
		}
		if fate.Current.ParentSpanID != wantParent || fate.Current.SpanID != wantID {
			t.Fatalf("leaf %s paired to %+v", fate.Capture.SpanID, fate.Current)
		}
	}
}

func TestFollowSpanFatesPairsCollapsedLeavesWhenTheParentWasAlsoReplaced(t *testing.T) {
	spans := twoHandlerParents()
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summaryHandler("bbbbbbbbbbbbbbbb", "1111111111111111"),
			summarySELECTOn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cccccccccccccccc", "bbbbbbbbbbbbbbbb", "SELECT 1"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning"})
	if fates[0].Collapsed || fates[0].DropProcessor != "" || fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("root fate = %+v", fates[0])
	}
	for _, fate := range fates[1:3] {
		if !fate.Collapsed || fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed parent fate = %+v", fate)
		}
		if fate.Current.SpanID != "bbbbbbbbbbbbbbbb" || fate.Current.Name != "handler" {
			t.Fatalf("parent paired to %+v", fate.Current)
		}
	}
	for _, fate := range fates[3:] {
		if !fate.Collapsed {
			t.Fatalf("leaf was not collapsed: %+v", fate)
		}
		if fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed leaf was treated as rewritten: %+v", fate)
		}
		if fate.Current.SpanID != "cccccccccccccccc" || fate.Current.ParentSpanID != "bbbbbbbbbbbbbbbb" {
			t.Fatalf("leaf %s paired to %+v", fate.Capture.SpanID, fate.Current)
		}
		if fate.Capture.SpanID == "cccccccccccccccc" {
			t.Fatalf("invented capture span id: %+v", fate)
		}
	}
}

func TestFollowSpanFatesKeepsCollapsedLeavesOnSpanPruningWhenAFilterOmitsTheSummaryParent(t *testing.T) {
	spans := twoHandlerParents()
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summaryHandler("bbbbbbbbbbbbbbbb", "1111111111111111"),
			summarySELECTOn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cccccccccccccccc", "bbbbbbbbbbbbbbbb", "SELECT 1"),
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			summarySELECTOn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dddddddddddddddd", "bbbbbbbbbbbbbbbb", "SELECT 1"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning", "filter/handler"})
	if fates[0].DropProcessor != "" {
		t.Fatalf("root drop processor = %q", fates[0].DropProcessor)
	}
	for _, fate := range fates[1:3] {
		if fate.DropProcessor != "filter/handler" {
			t.Fatalf("collapsed parent drop processor = %q", fate.DropProcessor)
		}
	}
	for _, fate := range fates[3:] {
		if fate.DropProcessor != "" || !fate.Collapsed {
			t.Fatalf("collapsed leaf fate = %+v", fate)
		}
		if fate.Current.Name != "SELECT" {
			t.Fatalf("summary name = %q", fate.Current.Name)
		}
	}
}

func TestFollowSpanFatesKeepsASurvivingParentAndPairsItsCollapsedLeaves(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaa1", ParentSpanID: "1111111111111111", Name: "handler"},
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		spans = append(spans, leafSELECT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, "aaaaaaaaaaaaaaa1", "SELECT 1"))
	}
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaa1", ParentSpanID: "1111111111111111", Name: "handler"},
			summarySELECTOn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaa1", "SELECT 1"),
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning"})
	if fates[0].DropProcessor != "" || fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("root fate = %+v", fates[0])
	}
	if fates[1].Collapsed || fates[1].DropProcessor != "" || fates[1].Current.SpanID != "aaaaaaaaaaaaaaa1" {
		t.Fatalf("parent fate = %+v", fates[1])
	}
	for _, fate := range fates[2:] {
		if !fate.Collapsed || fate.Ambiguous || len(fate.Rewriters) != 0 {
			t.Fatalf("collapsed leaf fate = %+v", fate)
		}
		if fate.Current.ParentSpanID != "aaaaaaaaaaaaaaa1" {
			t.Fatalf("leaf %s paired to %+v", fate.Capture.SpanID, fate.Current)
		}
	}
}

func TestFollowSpanFatesDoesNotPairADroppedParentWithTheSummarySpan(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000002", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000003", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000004", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000005", Name: "SELECT"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "0000000000000006", Name: "SELECT"},
	}
	prefixes := [][]capture.Span{
		spans,
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Name: "SELECT"},
		},
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Name: "SELECT"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"span_pruning", "filter/checkout"})
	if fates[0].DropProcessor != "filter/checkout" {
		t.Fatalf("parent drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("parent was paired to another span: %+v", fates[0].Current)
	}
	if len(fates[0].Rewriters) != 0 {
		t.Fatalf("parent rewriters = %v", fates[0].Rewriters)
	}
	for _, fate := range fates[1:] {
		if !fate.Collapsed || fate.DropProcessor != "" {
			t.Fatalf("collapsed leaf fate = %+v", fate)
		}
	}
}

func TestPairRewrittenSpansDoesNotPairAParentWithASummaryByTraceID(t *testing.T) {
	gone := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
	}
	born := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "bbbbbbbbbbbbbbbb", Name: "SELECT"},
	}
	pairs, ambiguous := pairRewrittenSpans(gone, born)
	if len(pairs) != 0 {
		t.Fatalf("paired a dropped parent with the summary span: %v ambiguous=%v", pairs, ambiguous)
	}
}

func TestFollowSpanFatesPairsATraceIDRewriteBySpanID(t *testing.T) {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
	}
	prefixes := [][]capture.Span{
		{
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
		{
			{TraceID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SpanID: "1111111111111111", Name: "GET /health"},
			{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "2222222222222222", Name: "GET /cart"},
		},
	}
	fates := followSpanFates(spans, prefixes, []string{"transform/traceid"})
	if len(fates) != 2 {
		t.Fatalf("fates = %+v", fates)
	}
	if fates[0].DropProcessor != "" {
		t.Fatalf("health drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.TraceID != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("rewritten trace id = %q", fates[0].Current.TraceID)
	}
	if fates[0].Current.SpanID != "1111111111111111" {
		t.Fatalf("health span id changed to %q", fates[0].Current.SpanID)
	}
	if len(fates[0].Rewriters) != 1 || fates[0].Rewriters[0] != "transform/traceid" {
		t.Fatalf("rewriters = %v", fates[0].Rewriters)
	}
	if fates[1].Current.SpanID != "2222222222222222" || len(fates[1].Rewriters) != 0 {
		t.Fatalf("cart fate = %+v", fates[1])
	}
}

func twoHandlerParents() []capture.Span {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaa1", ParentSpanID: "1111111111111111", Name: "handler"},
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "aaaaaaaaaaaaaaa2", ParentSpanID: "1111111111111111", Name: "handler"},
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		spans = append(spans, leafSELECT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, "aaaaaaaaaaaaaaa1", "SELECT 1"))
	}
	for _, id := range []string{"0000000000000007", "0000000000000008", "0000000000000009", "000000000000000a", "000000000000000b"} {
		spans = append(spans, leafSELECT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, "aaaaaaaaaaaaaaa2", "SELECT 1"))
	}
	return spans
}

func summaryHandler(id, parent string) capture.Span {
	return capture.Span{
		TraceID:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SpanID:       id,
		ParentSpanID: parent,
		Name:         "handler",
		Attributes: map[string]string{
			"aggregation.is_summary": "true",
			"aggregation.span_count": "2",
		},
	}
}

func twoSelectGroups() []capture.Span {
	spans := []capture.Span{
		{TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SpanID: "1111111111111111", Name: "GET /checkout"},
	}
	for _, id := range []string{"0000000000000002", "0000000000000003", "0000000000000004", "0000000000000005", "0000000000000006"} {
		spans = append(spans, leafSELECT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, "1111111111111111", "SELECT 1"))
	}
	for _, id := range []string{"0000000000000014", "0000000000000015", "0000000000000016", "0000000000000017", "0000000000000018"} {
		spans = append(spans, leafSELECT("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, "1111111111111111", "SELECT 2"))
	}
	return spans
}

func leafSELECT(trace, id, parent, statement string) capture.Span {
	return capture.Span{
		TraceID:      trace,
		SpanID:       id,
		ParentSpanID: parent,
		Name:         "SELECT",
		Attributes:   map[string]string{"db.system": "postgresql", "db.statement": statement},
	}
}

func summarySELECT(id, parent, statement string) capture.Span {
	return summarySELECTOn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", id, parent, statement)
}

func summarySELECTOn(trace, id, parent, statement string) capture.Span {
	return capture.Span{
		TraceID:      trace,
		SpanID:       id,
		ParentSpanID: parent,
		Name:         "SELECT",
		Attributes: map[string]string{
			"db.system":              "postgresql",
			"db.statement":           statement,
			"aggregation.is_summary": "true",
			"aggregation.span_count": "5",
		},
	}
}
