// Package guard holds the safety policy that decides which network targets
// Icarus is allowed to touch. It exists because Icarus simulates attacker
// behaviour (credential guessing, scanning, ...) and must never be usable
// against infrastructure its operator does not control.
//
// The policy is deliberately simple and does not depend on hiding the code:
//
//   - Loopback and private-network targets (the operator's own lab) are
//     allowed by default.
//   - Any other host is refused unless the operator (1) explicitly states
//     they are authorized and (2) proves control of that host by publishing
//     a secret token either at /.well-known/icarus-authorization or in a
//     DNS TXT record. Only someone who can change the target can do both.
//   - Requests are capped per run, rate-limited for external hosts, never
//     follow redirects, and always identify themselves with UserAgent so
//     defenders can recognise and filter the traffic.
package guard

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// UserAgent identifies every request Icarus sends, so blue teams can
	// allow-list or detect it.
	UserAgent = "Icarus-Simulator/0.1 (authorized-security-testing)"

	// WellKnownPath is where an external target owner publishes the token.
	WellKnownPath = "/.well-known/icarus-authorization"

	// DNSPrefix is prepended to the host to form the TXT record name.
	DNSPrefix = "_icarus-authorization."

	// DNSValuePrefix precedes the token inside the TXT record value.
	DNSValuePrefix = "icarus-authorization="

	// MinTokenLength is the shortest token accepted as proof of ownership.
	MinTokenLength = 16

	// MaxRequestsPerRun caps the HTTP requests one scenario run may send.
	MaxRequestsPerRun = 60

	// ExternalRequestDelay spaces out requests sent to non-local hosts.
	ExternalRequestDelay = 250 * time.Millisecond
)

// Method says how a target was authorized.
type Method string

const (
	MethodLocal     Method = "local"
	MethodWellKnown Method = "well-known"
	MethodDNSTXT    Method = "dns-txt"
)

// Hooks replaced in tests.
var (
	lookupIP  = net.LookupIP
	lookupTXT = net.LookupTXT
)

// NewHTTPClient returns the only HTTP client Icarus uses against targets:
// short timeout and no redirect following (a redirect could otherwise move a
// request from an authorized host to an unauthorized one).
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isPrivateOrLoopback(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate()
}

// localSuffixes are hostname suffixes that are only treated as local if every
// address they resolve to is also private or loopback.
var localSuffixes = []string{".localhost", ".local", ".test", ".internal", ".lan"}

// IsLocalHost reports whether host is the operator's own local/private
// environment. IP literals are checked directly; names must be "localhost" or
// use a local suffix AND resolve only to private/loopback addresses (so a
// public record cannot masquerade as a ".local" name).
func IsLocalHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}

	if ip := net.ParseIP(host); ip != nil {
		return isPrivateOrLoopback(ip)
	}

	allowedName := host == "localhost"
	for _, suffix := range localSuffixes {
		if strings.HasSuffix(host, suffix) {
			allowedName = true
			break
		}
	}
	if !allowedName {
		return false
	}

	ips, err := lookupIP(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isPrivateOrLoopback(ip) {
			return false
		}
	}
	return true
}

// IsLocalURL is IsLocalHost for a full URL.
func IsLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return IsLocalHost(u.Hostname())
}

// Authorize decides whether rawURL may be targeted.
//
// Local targets pass with MethodLocal. External targets need acknowledged ==
// true and a token (>= MinTokenLength) that the host proves it published,
// either over HTTPS/HTTP at WellKnownPath or as a DNS TXT record.
func Authorize(ctx context.Context, rawURL, token string, acknowledged bool) (Method, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("guard: %q is not a valid http(s) URL", rawURL)
	}

	if IsLocalHost(u.Hostname()) {
		return MethodLocal, nil
	}

	if !acknowledged {
		return "", fmt.Errorf(
			"guard: %q is not a local/private target. External targets require "+
				"\"i_am_authorized\": true and an \"authorization_token\" in lab_targets.json "+
				"(see lab_targets.README.md)", u.Host)
	}
	if len(token) < MinTokenLength {
		return "", fmt.Errorf("guard: authorization_token for %q must be at least %d characters", u.Host, MinTokenLength)
	}

	wellKnown := u.Scheme + "://" + u.Host + WellKnownPath
	wkErr := checkWellKnown(ctx, wellKnown, token)
	if wkErr == nil {
		return MethodWellKnown, nil
	}

	dnsErr := checkDNS(u.Hostname(), token)
	if dnsErr == nil {
		return MethodDNSTXT, nil
	}

	return "", fmt.Errorf(
		"guard: could not verify you control %q. Publish your token at %s or as a TXT record "+
			"%s%s (value %s<token>). well-known: %v; dns: %v",
		u.Host, wellKnown, DNSPrefix, u.Hostname(), DNSValuePrefix, wkErr, dnsErr)
}

func tokensEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(a)), []byte(strings.TrimSpace(b))) == 1
}

func checkWellKnown(ctx context.Context, fullURL, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := NewHTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(body), "\n") {
		if tokensEqual(line, token) {
			return nil
		}
	}
	return errors.New("token not found in response")
}

func checkDNS(host, token string) error {
	records, err := lookupTXT(DNSPrefix + host)
	if err != nil {
		return err
	}
	for _, r := range records {
		if value, ok := strings.CutPrefix(strings.TrimSpace(r), DNSValuePrefix); ok && tokensEqual(value, token) {
			return nil
		}
	}
	return errors.New("no matching TXT record")
}

// Budget counts requests so one run cannot flood a target.
type Budget struct {
	mu        sync.Mutex
	remaining int
}

// NewBudget returns a Budget allowing n requests.
func NewBudget(n int) *Budget { return &Budget{remaining: n} }

// Take consumes one request, failing once the budget is exhausted.
func (b *Budget) Take() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.remaining <= 0 {
		return fmt.Errorf("guard: request budget (%d per run) exhausted", MaxRequestsPerRun)
	}
	b.remaining--
	return nil
}
