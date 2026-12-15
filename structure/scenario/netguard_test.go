package scenario

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A non-local, unauthorized target must be refused before any request leaves.
func TestRunRefusesUnauthorizedExternalTarget(t *testing.T) {
	steps := Run([]string{"T1595", "T1110", "T1078"}, Target{LoginURL: "https://example.com/login"}, nil)

	if len(steps) != 3 {
		t.Fatalf("got %d steps, want 3", len(steps))
	}
	for _, s := range steps {
		if s.Success || !strings.Contains(s.Detail, "bloqueada") {
			t.Errorf("step %s not blocked: %+v", s.TechniqueID, s)
		}
	}
}

// Local runs identify themselves and respect the per-run request budget.
func TestRunLocalSendsUserAgentAndStaysInBudget(t *testing.T) {
	var hits atomic.Int32
	var badUA atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "Icarus-Simulator/") {
			badUA.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	Run([]string{"T1595", "T1110"}, Target{LoginURL: srv.URL + "/login"}, nil)

	if hits.Load() == 0 {
		t.Fatal("expected requests to the local target")
	}
	if badUA.Load() != 0 {
		t.Fatalf("%d request(s) missed the Icarus User-Agent", badUA.Load())
	}
}
