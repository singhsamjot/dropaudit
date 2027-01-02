package audit

import (
	"testing"

	"github.com/singhsamjot/dropaudit/internal/capture"
)

func TestPairRewrittenUsesAFieldTheCaptureCarries(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1700000000000000000", Identity: "health"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "1700000000000000000", Identity: "rewritten"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("unique time should pair the rewritten health log")
	}
	if pairs[0] != 0 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenDoesNotInventAnID(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "west-1", TimeUnixNano: "1", Identity: "west"},
		{Body: "no-region", TimeUnixNano: "2", Identity: "none"},
	}
	born := []capture.LogRecord{
		{Body: "changed-a", TimeUnixNano: "9", Identity: "a"},
		{Body: "changed-b", TimeUnixNano: "8", Identity: "b"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if !ambiguous {
		t.Fatalf("unmatched fields were paired: %v", pairs)
	}
	if len(pairs) != 0 {
		t.Fatalf("invented pairs = %v", pairs)
	}
}

func TestFollowLogFatesNamesAFilterAfterARewriteWhenTheExportIsEmpty(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "east-1", TimeUnixNano: "1700000000000000000", Identity: "east"},
	}
	prefixes := [][]capture.LogRecord{
		{{Body: "east-1", TimeUnixNano: "1700000000000000000", Identity: "east"}},
		{{Body: "rewritten", TimeUnixNano: "1700000000000000000", Identity: "rewritten"}},
		nil,
	}
	fates := followLogFates(records, prefixes, []string{"transform/dest", "filter/rewritten"})
	if len(fates) != 1 {
		t.Fatalf("fates = %+v", fates)
	}
	if fates[0].DropProcessor != "filter/rewritten" {
		t.Fatalf("drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Current.Body != "rewritten" {
		t.Fatalf("rewritten identity body = %q", fates[0].Current.Body)
	}
	if len(fates[0].Rewriters) != 1 || fates[0].Rewriters[0] != "transform/dest" {
		t.Fatalf("rewriters = %v", fates[0].Rewriters)
	}
}

func TestPairRewrittenPrefersSpanIDWhenBothRecordsCarryOne(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", SpanID: "1111111111111111", Identity: "health-a"},
		{Body: "health check", TimeUnixNano: "1", SpanID: "2222222222222222", Identity: "health-b"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart"},
	}
	born := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", SpanID: "2222222222222222", Identity: "health-b-rewritten"},
		{Body: "health check", TimeUnixNano: "1", SpanID: "1111111111111111", Identity: "health-a-rewritten"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart-rewritten"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("span ids and the cart body and time should pair these rewritten logs")
	}
	if pairs[0] != 1 || pairs[1] != 0 || pairs[2] != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenUsesFieldsTheCaptureStillCarriesWhenBodyAndTimeChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("kept attributes should pair rewritten logs whose body and time changed")
	}
	for i, record := range gone {
		bi, ok := pairs[i]
		if !ok {
			t.Fatalf("record %d was not paired: %v", i, pairs)
		}
		if born[bi].Attributes["http.route"] != record.Attributes["http.route"] {
			t.Fatalf("record %d paired to %+v", i, born[bi])
		}
	}
}

func TestPairRewrittenDoesNotInventAnIDWhenBodyAndTimeChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "west-1", TimeUnixNano: "1", Identity: "west"},
		{Body: "no-region", TimeUnixNano: "2", Identity: "none"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "9", Identity: "a"},
		{Body: "rewritten", TimeUnixNano: "8", Identity: "b"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if !ambiguous {
		t.Fatalf("records with no remaining fields were paired: %v", pairs)
	}
	if len(pairs) != 0 {
		t.Fatalf("invented pairs = %v", pairs)
	}
}

func TestPairRewrittenUsesRemainingFieldsWhenBodyTimeAndRouteChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("remaining fields should pair rewritten logs whose body, time, and route changed")
	}
	if pairs[0] != 0 || pairs[1] != 1 || pairs[2] != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenUsesKeptRouteWhenBodyTimeAndResourceChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("kept route should pair rewritten logs whose body, time, and resource changed")
	}
	for i, record := range gone {
		bi, ok := pairs[i]
		if !ok {
			t.Fatalf("record %d was not paired: %v", i, pairs)
		}
		if born[bi].Attributes["http.route"] != record.Attributes["http.route"] {
			t.Fatalf("record %d paired to %+v", i, born[bi])
		}
	}
}

func TestPairRewrittenKeepsIdenticalRewrittenLogsAsAGroup(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("identical rewritten records should stay a group")
	}
	if len(pairs) != 3 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenUsesFieldsTheCaptureStillCarriesWhenSpanIDChanges(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", SpanID: "1111111111111111", TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Identity: "health-a", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", SpanID: "2222222222222222", TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Identity: "health-b", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	born := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", SpanID: "bbbbbbbbbbbbbbbb", TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Identity: "health-a-rewritten", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", SpanID: "cccccccccccccccc", TraceID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Identity: "health-b-rewritten", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("remaining fields should pair rewritten logs whose span ids changed")
	}
	if pairs[2] != 2 {
		t.Fatalf("cart pair = %v", pairs)
	}
	if _, ok := pairs[0]; !ok {
		t.Fatalf("health records were not kept as a remaining-field group: %v", pairs)
	}
	if _, ok := pairs[1]; !ok {
		t.Fatalf("health records were not kept as a remaining-field group: %v", pairs)
	}
	if born[pairs[0]].SpanID == "1111111111111111" || born[pairs[1]].SpanID == "2222222222222222" {
		t.Fatalf("rewritten span ids were not used: %v", pairs)
	}
}

func TestPairRewrittenDoesNotInventAnIDWhenSpanIDChanges(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "west-1", TimeUnixNano: "1", SpanID: "1111111111111111", Identity: "west"},
		{Body: "no-region", TimeUnixNano: "2", SpanID: "2222222222222222", Identity: "none"},
	}
	born := []capture.LogRecord{
		{Body: "changed-a", TimeUnixNano: "9", SpanID: "bbbbbbbbbbbbbbbb", Identity: "a"},
		{Body: "changed-b", TimeUnixNano: "8", SpanID: "cccccccccccccccc", Identity: "b"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if !ambiguous {
		t.Fatalf("records with no remaining fields were paired: %v", pairs)
	}
	if len(pairs) != 0 {
		t.Fatalf("invented pairs = %v", pairs)
	}
}

func TestFollowLogFatesNamesAFilterAfterASpanIDRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", SpanID: "1111111111111111", Identity: "health-a", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", SpanID: "2222222222222222", Identity: "health-b", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "1", SpanID: "bbbbbbbbbbbbbbbb", Identity: "health-a-rewritten", Attributes: map[string]string{"http.route": "/health"}},
			{Body: "health check", TimeUnixNano: "1", SpanID: "cccccccccccccccc", Identity: "health-b-rewritten", Attributes: map[string]string{"http.route": "/health"}},
			{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
		},
		{
			{Body: "health check", TimeUnixNano: "1", SpanID: "bbbbbbbbbbbbbbbb", Identity: "health-a-rewritten", Attributes: map[string]string{"http.route": "/health"}},
			{Body: "health check", TimeUnixNano: "1", SpanID: "cccccccccccccccc", Identity: "health-b-rewritten", Attributes: map[string]string{"http.route": "/health"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"transform/span", "filter/cart"})
	if fates[2].DropProcessor != "filter/cart" {
		t.Fatalf("cart drop processor = %q", fates[2].DropProcessor)
	}
	if fates[0].DropProcessor != "" || fates[1].DropProcessor != "" {
		t.Fatalf("health fates = %+v %+v", fates[0], fates[1])
	}
	if fates[0].Current.SpanID != "bbbbbbbbbbbbbbbb" && fates[0].Current.SpanID != "cccccccccccccccc" {
		t.Fatalf("rewritten health span = %q", fates[0].Current.SpanID)
	}
	if fates[1].Current.SpanID != "bbbbbbbbbbbbbbbb" && fates[1].Current.SpanID != "cccccccccccccccc" {
		t.Fatalf("rewritten health span = %q", fates[1].Current.SpanID)
	}
}

func TestPairRewrittenUsesRemainingFieldsWhenBodyTimeRouteAndResourceChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("remaining fields should pair rewritten logs whose body, time, route, and resource changed")
	}
	if pairs[0] != 0 || pairs[1] != 1 || pairs[2] != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenUsesRemainingFieldsWhenBodyTimeRouteAndObservedTimeChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "11", ObservedTimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "12", ObservedTimeUnixNano: "1", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "13", ObservedTimeUnixNano: "1", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("remaining fields should pair rewritten logs whose body, time, route, and observed time changed")
	}
	if pairs[0] != 0 || pairs[1] != 1 || pairs[2] != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestPairRewrittenDoesNotInventAnIDWhenBodyTimeRouteAndResourceChange(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "west-1", TimeUnixNano: "1", Identity: "west"},
		{Body: "no-region", TimeUnixNano: "2", Identity: "none"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "9", Identity: "a"},
		{Body: "rewritten", TimeUnixNano: "8", Identity: "b"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if !ambiguous {
		t.Fatalf("records with no remaining fields were paired: %v", pairs)
	}
	if len(pairs) != 0 {
		t.Fatalf("invented pairs = %v", pairs)
	}
}

func TestPairRewrittenKeepsIdenticalBodyTimeRouteAndResourceRewritesAsAGroup(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		{Body: "rewritten", TimeUnixNano: "9", Identity: "same", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("identical rewritten records should stay a group")
	}
	if len(pairs) != 3 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestFollowLogFatesNamesAFilterAfterABodyTimeRouteAndResourceRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		},
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "rewritten"}, ScopeName: "dropaudit.fixture"},
		},
	}
	fates := followLogFates(records, prefixes, []string{"transform/all", "filter/cart"})
	if fates[1].DropProcessor != "filter/cart" {
		t.Fatalf("cart drop processor = %q", fates[1].DropProcessor)
	}
	if fates[0].DropProcessor != "" || fates[2].DropProcessor != "" {
		t.Fatalf("kept fates = %+v %+v", fates[0], fates[2])
	}
	if fates[0].Current.TimeUnixNano != "11" || fates[2].Current.TimeUnixNano != "13" {
		t.Fatalf("rewritten kept fields = %+v %+v", fates[0].Current, fates[2].Current)
	}
}

func TestFollowLogFatesNamesAFilterAfterABodyTimeAndRouteRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		},
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		},
	}
	fates := followLogFates(records, prefixes, []string{"transform/all", "filter/cart"})
	if fates[1].DropProcessor != "filter/cart" {
		t.Fatalf("cart drop processor = %q", fates[1].DropProcessor)
	}
	if fates[0].DropProcessor != "" || fates[2].DropProcessor != "" {
		t.Fatalf("kept fates = %+v %+v", fates[0], fates[2])
	}
	if fates[0].Current.TimeUnixNano != "11" || fates[2].Current.TimeUnixNano != "13" {
		t.Fatalf("rewritten kept fields = %+v %+v", fates[0].Current, fates[2].Current)
	}
}

func TestFollowLogFatesNamesAFilterAfterABodyAndTimeRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		{Body: "payment failed", TimeUnixNano: "3", Identity: "pay", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "12", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		},
		{
			{Body: "rewritten", TimeUnixNano: "11", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/health"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
			{Body: "rewritten", TimeUnixNano: "13", Identity: "pay-rewritten", Attributes: map[string]string{"http.route": "/pay"}, ResourceAttributes: map[string]string{"service.name": "checkout"}, ScopeName: "dropaudit.fixture"},
		},
	}
	fates := followLogFates(records, prefixes, []string{"transform/all", "filter/cart"})
	if fates[1].DropProcessor != "filter/cart" {
		t.Fatalf("cart drop processor = %q", fates[1].DropProcessor)
	}
	if fates[0].DropProcessor != "" || fates[2].DropProcessor != "" {
		t.Fatalf("kept fates = %+v %+v", fates[0], fates[2])
	}
	if fates[0].Current.Attributes["http.route"] != "/health" || fates[2].Current.Attributes["http.route"] != "/pay" {
		t.Fatalf("rewritten kept fields = %+v %+v", fates[0].Current, fates[2].Current)
	}
}

func TestPairRewrittenUsesBodyAndTimeWhenThoseCanBeToldApart(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health"},
		{Body: "health check", TimeUnixNano: "1", Identity: "health"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart"},
	}
	born := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten"},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart-rewritten"},
		{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("cart can be told apart by body and time")
	}
	if pairs[2] != 1 {
		t.Fatalf("cart pair = %v", pairs)
	}
	if _, ok := pairs[0]; !ok {
		t.Fatalf("identical health records were not kept as a group: %v", pairs)
	}
	if _, ok := pairs[1]; !ok {
		t.Fatalf("identical health records were not kept as a group: %v", pairs)
	}
}

func TestFollowLogFatesRewritesAttributesWithoutLogDedup(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
			{Body: "cart ok", TimeUnixNano: "2", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"attributes/route"})
	for i, fate := range fates {
		if fate.DropProcessor != "" || fate.Ambiguous {
			t.Fatalf("fate %d = %+v", i, fate)
		}
		if fate.Current.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("fate %d = %+v", i, fate)
		}
	}
}

func TestFollowLogFatesNamesAFilterAfterAnAttributesRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
			{Body: "cart ok", TimeUnixNano: "2", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
		},
		{
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
			{Body: "health check", TimeUnixNano: "1", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"attributes/route", "filter/cart"})
	if fates[2].DropProcessor != "filter/cart" {
		t.Fatalf("cart drop processor = %q", fates[2].DropProcessor)
	}
	if fates[0].DropProcessor != "" || fates[1].DropProcessor != "" {
		t.Fatalf("health fates = %+v %+v", fates[0], fates[1])
	}
}

func TestIdenticalRewrittenLogsStayIndistinguishable(t *testing.T) {
	gone := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "same"},
		{Body: "health check", TimeUnixNano: "1", Identity: "same"},
	}
	born := []capture.LogRecord{
		{Body: "rewritten", TimeUnixNano: "1", Identity: "rewritten"},
		{Body: "rewritten", TimeUnixNano: "1", Identity: "rewritten"},
	}
	pairs, ambiguous := pairRewritten(gone, born)
	if ambiguous {
		t.Fatal("identical rewritten records should stay a group")
	}
	if len(pairs) != 2 {
		t.Fatalf("pairs = %v", pairs)
	}
}

func TestLogDedupSurvivorDoesNotInventAnIdentity(t *testing.T) {
	original := capture.LogRecord{
		Body:       "health check",
		SpanID:     "2222222222222222",
		Attributes: map[string]string{"http.route": "/health"},
	}
	survivor := capture.LogRecord{
		Body:         "health check",
		SpanID:       "1111111111111111",
		TimeUnixNano: "9",
		Attributes:   map[string]string{"http.route": "/health", "log_count": "2"},
	}
	if logDedupSurvivorMatch(original, survivor) {
		t.Fatal("a survivor with another span id was treated as this log record")
	}
	kept := original
	kept.SpanID = "1111111111111111"
	if !logDedupSurvivorMatch(kept, survivor) {
		t.Fatal("the kept span id should pair to the survivor this export carried")
	}
}

func TestFollowLogFatesRewritesASurvivorAfterLogDedup(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
			{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "health check", TimeUnixNano: "20", Identity: "health-dedup-2", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
			{Body: "rewritten", TimeUnixNano: "20", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"log_dedup", "transform/cart"})
	if fates[0].DropProcessor != "" || fates[0].Current.Body != "health check" {
		t.Fatalf("health fate = %+v", fates[0])
	}
	if fates[1].DropProcessor != "" || fates[1].Current.Body != "rewritten" {
		t.Fatalf("cart fate = %+v", fates[1])
	}
	if len(fates[1].Rewriters) != 2 || fates[1].Rewriters[0] != "log_dedup" || fates[1].Rewriters[1] != "transform/cart" {
		t.Fatalf("cart rewriters = %v", fates[1].Rewriters)
	}
}

func TestFollowLogFatesRewritesAttributesAfterLogDedup(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
			{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "health check", TimeUnixNano: "20", Identity: "health-rewritten", Attributes: map[string]string{"http.route": "/rewritten", "log_count": "2"}},
			{Body: "cart ok", TimeUnixNano: "20", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/rewritten", "log_count": "1"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"log_dedup", "attributes/route"})
	for i, fate := range fates {
		if fate.DropProcessor != "" {
			t.Fatalf("fate %d dropped as %q", i, fate.DropProcessor)
		}
		if fate.Current.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("fate %d = %+v", i, fate)
		}
	}
}

func TestFollowLogFatesNamesAFilterAfterARewriteThatFollowedLogDedup(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
			{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "health check", TimeUnixNano: "20", Identity: "health-dedup-2", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
			{Body: "rewritten", TimeUnixNano: "20", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "health check", TimeUnixNano: "30", Identity: "health-dedup-3", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"log_dedup", "transform/cart", "filter/rewritten"})
	if fates[1].DropProcessor != "filter/rewritten" {
		t.Fatalf("cart drop processor = %q", fates[1].DropProcessor)
	}
	if fates[1].Current.Body != "rewritten" {
		t.Fatalf("cart rewritten identity body = %q", fates[1].Current.Body)
	}
	if fates[0].DropProcessor != "" {
		t.Fatalf("health fate = %+v", fates[0])
	}
}

func TestFollowDedupedDestLogFatesRewritesASurvivorOnTheDestination(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-0", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
		{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-0", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "20", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/rewritten", "log_count": "2"}},
			{Body: "cart ok", TimeUnixNano: "20", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/rewritten", "log_count": "1"}},
		},
	}
	fates := followDedupedDestLogFates(records, prefixes, []string{"attributes/route"})
	for i, fate := range fates {
		if !fate.Deduped {
			t.Fatalf("fate %d was not treated as a log_dedup survivor", i)
		}
		if fate.DropProcessor != "" {
			t.Fatalf("fate %d dropped as %q", i, fate.DropProcessor)
		}
		if fate.Current.Attributes["http.route"] != "/rewritten" {
			t.Fatalf("fate %d = %+v", i, fate)
		}
		if len(fate.Rewriters) != 1 || fate.Rewriters[0] != "attributes/route" {
			t.Fatalf("fate %d rewriters = %v", i, fate.Rewriters)
		}
	}
}

func TestFollowDedupedDestLogFatesNamesAFilterWhenTheSurvivorIsGone(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-0", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
		{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-0", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "cart ok", TimeUnixNano: "20", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
	}
	fates := followDedupedDestLogFates(records, prefixes, []string{"filter/health"})
	if fates[0].DropProcessor != "filter/health" {
		t.Fatalf("health drop processor = %q", fates[0].DropProcessor)
	}
	if fates[1].DropProcessor != "" || !fates[1].Deduped {
		t.Fatalf("cart fate = %+v", fates[1])
	}
}

func TestFollowDedupedDestLogFatesNamesAFilterAfterADestinationRewrite(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-0", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
		{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-0", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "20", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
			{Body: "rewritten", TimeUnixNano: "20", Identity: "cart-rewritten", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "health check", TimeUnixNano: "30", Identity: "health-dedup-2", Attributes: map[string]string{"http.route": "/health", "log_count": "2"}},
		},
	}
	fates := followDedupedDestLogFates(records, prefixes, []string{"transform/cart", "filter/rewritten"})
	if fates[1].DropProcessor != "filter/rewritten" {
		t.Fatalf("cart drop processor = %q", fates[1].DropProcessor)
	}
	if fates[1].Current.Body != "rewritten" {
		t.Fatalf("cart rewritten identity body = %q", fates[1].Current.Body)
	}
	if fates[0].DropProcessor != "" {
		t.Fatalf("health fate = %+v", fates[0])
	}
}

func TestFollowLogFatesNamesAFilterAfterLogDedupWhenTheSurvivorIsGone(t *testing.T) {
	records := []capture.LogRecord{
		{Body: "health check", TimeUnixNano: "1", Identity: "health", Attributes: map[string]string{"http.route": "/health"}},
		{Body: "cart ok", TimeUnixNano: "2", Identity: "cart", Attributes: map[string]string{"http.route": "/cart"}},
	}
	prefixes := [][]capture.LogRecord{
		records,
		{
			{Body: "health check", TimeUnixNano: "10", Identity: "health-dedup-1", Attributes: map[string]string{"http.route": "/health", "log_count": "1"}},
			{Body: "cart ok", TimeUnixNano: "10", Identity: "cart-dedup-1", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
		{
			{Body: "cart ok", TimeUnixNano: "20", Identity: "cart-dedup-2", Attributes: map[string]string{"http.route": "/cart", "log_count": "1"}},
		},
	}
	fates := followLogFates(records, prefixes, []string{"log_dedup", "filter/health"})
	if fates[0].DropProcessor != "filter/health" {
		t.Fatalf("health drop processor = %q", fates[0].DropProcessor)
	}
	if fates[0].Deduped && fates[0].DropProcessor == "" {
		t.Fatal("filtered health survivor stayed rewritten")
	}
	if fates[1].DropProcessor != "" || !fates[1].Deduped {
		t.Fatalf("cart fate = %+v", fates[1])
	}
}
