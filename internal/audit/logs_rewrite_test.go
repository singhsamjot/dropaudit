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
