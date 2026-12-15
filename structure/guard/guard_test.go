package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testToken = "0123456789abcdef0123"

func TestIsLocalHost(t *testing.T) {
	lookupIP = func(host string) ([]net.IP, error) {
		switch host {
		case "app.local":
			return []net.IP{net.ParseIP("192.168.1.10")}, nil
		case "evil.local":
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		}
		return nil, errors.New("no such host")
	}
	defer func() { lookupIP = net.LookupIP }()

	cases := map[string]bool{
		"127.0.0.1":                     true,
		"::1":                           true,
		"10.1.2.3":                      true,
		"192.168.0.5":                   true,
		"172.20.0.1":                    true,
		"localhost":                     false, // lookup mocked to fail -> must not be trusted blindly
		"app.local":                     true,
		"evil.local":                    false, // .local name pointing at a public IP
		"8.8.8.8":                       false,
		"169.254.169.254":               false, // cloud metadata endpoint
		"example.com":                   false,
		"www.aguasdesaopedro.sp.gov.br": false,
		"":                              false,
	}
	for host, want := range cases {
		if got := IsLocalHost(host); got != want {
			t.Errorf("IsLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestAuthorizeRefusesExternalWithoutAcknowledgement(t *testing.T) {
	if _, err := Authorize(context.Background(), "https://example.com/login", testToken, false); err == nil {
		t.Fatal("expected external target without acknowledgement to be refused")
	}
}

func TestAuthorizeRefusesShortToken(t *testing.T) {
	if _, err := Authorize(context.Background(), "https://example.com/login", "short", true); err == nil {
		t.Fatal("expected short token to be refused")
	}
}

func TestAuthorizeAllowsLocalWithoutProof(t *testing.T) {
	m, err := Authorize(context.Background(), "http://127.0.0.1:8080/login", "", false)
	if err != nil || m != MethodLocal {
		t.Fatalf("got (%q, %v), want local", m, err)
	}
}

func TestCheckWellKnown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != UserAgent {
			http.Error(w, "bad UA", http.StatusForbidden)
			return
		}
		w.Write([]byte("# comment\n" + testToken + "\n"))
	}))
	defer srv.Close()

	if err := checkWellKnown(context.Background(), srv.URL, testToken); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := checkWellKnown(context.Background(), srv.URL, "ffffffffffffffffffff"); err == nil {
		t.Fatal("wrong token accepted")
	}
}

func TestCheckWellKnownDoesNotFollowRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(testToken))
	}))
	defer other.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer redirector.Close()

	if err := checkWellKnown(context.Background(), redirector.URL, testToken); err == nil {
		t.Fatal("redirect to another host must not count as proof")
	}
}

func TestCheckDNS(t *testing.T) {
	lookupTXT = func(name string) ([]string, error) {
		if name != DNSPrefix+"mine.example" {
			return nil, errors.New("not found")
		}
		return []string{"v=spf1 -all", DNSValuePrefix + testToken}, nil
	}
	defer func() { lookupTXT = net.LookupTXT }()

	if err := checkDNS("mine.example", testToken); err != nil {
		t.Fatalf("valid TXT rejected: %v", err)
	}
	if err := checkDNS("mine.example", "ffffffffffffffffffff"); err == nil {
		t.Fatal("wrong token accepted")
	}
	if err := checkDNS("other.example", testToken); err == nil {
		t.Fatal("record for another host accepted")
	}
}

func TestBudget(t *testing.T) {
	b := NewBudget(2)
	for i := 0; i < 2; i++ {
		if err := b.Take(); err != nil {
			t.Fatalf("take %d: %v", i, err)
		}
	}
	if err := b.Take(); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected budget exhaustion, got %v", err)
	}
}
