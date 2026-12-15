package audit

import (
	"errors"
	"strings"
	"testing"
)

func validEntry(outcome string) Entry {
	return Entry{
		BlockHeight: 7,
		TxID:        "abc123",
		Record: &Record{
			Version:         RecordVersion,
			RunID:           "run-1",
			Time:            "2026-12-14T21:03:00Z",
			Operator:        "ana@lab",
			AttackerAddress: "ADDR",
			Profile:         "web-application-attacker",
			TargetKind:      KindURL,
			TargetHost:      "example.com",
			Authorization:   AuthorizationNone,
			Outcome:         outcome,
			Techniques:      []string{"T1595", "T1110"},
			ReportSHA256:    "deadbeef",
			ToolVersion:     "1.0.0",
		},
	}
}

func TestSummarizeCountsOnlyVerifiedBlocked(t *testing.T) {
	forged := Entry{Err: errors.New("bad"), Claimed: &Record{Outcome: OutcomeBlocked}}
	s := Summarize([]Entry{validEntry(OutcomeCompleted), validEntry(OutcomeBlocked), forged})

	if s.Total != 3 || s.Valid != 2 || s.Invalid != 1 {
		t.Fatalf("unexpected totals: %+v", s)
	}
	if s.Blocked != 1 {
		t.Fatalf("an unverified record's claimed outcome must not count, got Blocked=%d", s.Blocked)
	}
	if !strings.Contains(s.String(), "3 registro(s)") {
		t.Fatalf("unexpected status line: %q", s.String())
	}
	if (Stats{}).String() == "" {
		t.Fatal("empty stats must still produce a message")
	}
}

func TestSummaryShowsOutcomeTargetAndAuthorization(t *testing.T) {
	got := validEntry(OutcomeBlocked).Summary()
	for _, want := range []string{"BLOQUEADA", "web-application-attacker", "url example.com", "aut: none"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q is missing %q", got, want)
		}
	}
}

func TestDetailOfValidEntry(t *testing.T) {
	got := validEntry(OutcomeCompleted).Detail()
	for _, want := range []string{"VERIFICAÇÃO: OK", "run-1", "ana@lab", "T1595, T1110", "deadbeef", "Bloco: 7", "abc123"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail is missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "NÃO são confiáveis") {
		t.Error("a verified entry must not be labelled untrusted")
	}
}

// A tampered entry must be impossible to mistake for a good one, and must not
// present its claims as facts.
func TestDetailOfInvalidEntryIsLabelledUntrusted(t *testing.T) {
	e := Entry{
		BlockHeight: 9,
		TxID:        "ff00",
		Err:         errors.New("audit: invalid signature"),
		Claimed:     validEntry(OutcomeCompleted).Record,
	}

	if !strings.HasPrefix(e.Summary(), "[INVÁLIDO]") {
		t.Fatalf("summary must start with the invalid marker: %q", e.Summary())
	}
	got := e.Detail()
	if !strings.HasPrefix(got, "VERIFICAÇÃO FALHOU") || !strings.Contains(got, "NÃO são confiáveis") {
		t.Fatalf("invalid entry must be flagged first and its data marked untrusted:\n%s", got)
	}
	if strings.Contains(got, "VERIFICAÇÃO: OK") {
		t.Fatal("an invalid entry must never say it verified")
	}
}

func TestDetailOfUnreadableEntryStillIdentifiesIt(t *testing.T) {
	e := Entry{BlockHeight: 3, TxID: "aa11", Err: errors.New("audit: malformed record")}
	got := e.Detail()
	if !strings.Contains(got, "aa11") || !strings.Contains(got, "Bloco: 3") {
		t.Fatalf("an unreadable entry must still show where it is:\n%s", got)
	}
}

func TestFormatTimeFallsBackToRawText(t *testing.T) {
	if got := formatTime("not a date"); got != "not a date" {
		t.Fatalf("got %q", got)
	}
	if got := formatTime("2026-12-14T21:03:00Z"); got == "2026-12-14T21:03:00Z" {
		t.Fatal("a valid RFC 3339 time should be reformatted")
	}
}
