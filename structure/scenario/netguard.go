package scenario

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"icarus/structure/guard"
)

// client is the only HTTP client scenarios use: short timeout, no redirects.
var client = guard.NewHTTPClient()

// BlockedPrefix starts the Detail of every step of a run the safety policy
// refused before sending any request.
const BlockedPrefix = "execução bloqueada pela política de segurança: "

// WasBlocked reports whether steps come from a run the safety policy refused
// (every step carries BlockedPrefix). An empty slice is not "blocked".
func WasBlocked(steps []StepResult) bool {
	if len(steps) == 0 {
		return false
	}
	for _, s := range steps {
		if !strings.HasPrefix(s.Detail, BlockedPrefix) {
			return false
		}
	}
	return true
}

// endpoints returns every URL this Target would send requests to.
func (t Target) endpoints() []string {
	var out []string
	if t.LoginURL != "" {
		out = append(out, t.LoginURL)
	}
	if t.FilesURL != "" {
		out = append(out, t.FilesURL)
	}
	return out
}

// allow is the defense-in-depth check run before every request: the host must
// be local, or the Target must carry proof of authorization from the lab
// package (ExternalAuthorized). It also spends one request from the budget
// and spaces out requests to external hosts.
func (t Target) allow(raw string) error {
	if !t.ExternalAuthorized && !guard.IsLocalURL(raw) {
		return fmt.Errorf("alvo %q recusado: não é local/privado e não foi autorizado (veja lab_targets.README.md)", raw)
	}
	if t.budget != nil {
		if err := t.budget.Take(); err != nil {
			return err
		}
	}
	if t.RequestDelay > 0 && !guard.IsLocalURL(raw) {
		time.Sleep(t.RequestDelay)
	}
	return nil
}

// preflight refuses the whole run up front if any endpoint is not permitted.
func (t Target) preflight() error {
	for _, e := range t.endpoints() {
		if !t.ExternalAuthorized && !guard.IsLocalURL(e) {
			return fmt.Errorf("alvo %q recusado: não é local/privado e não foi autorizado (veja lab_targets.README.md)", e)
		}
	}
	return nil
}

func (t Target) do(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", guard.UserAgent)
	// #nosec G704 -- not an open SSRF: every caller runs t.allow() first,
	// which only lets local hosts or hosts the operator proved they control.
	return client.Do(req)
}

func (t Target) get(raw string) (*http.Response, error) {
	if err := t.allow(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	return t.do(req)
}

func (t Target) postForm(raw string, values url.Values) (*http.Response, error) {
	if err := t.allow(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return t.do(req)
}
