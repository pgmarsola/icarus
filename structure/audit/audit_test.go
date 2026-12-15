package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"icarus/structure/scenario"
	"icarus/structure/utils"
)

func signedFixture(t *testing.T) (*utils.GenericWallet, *Record, []byte, []byte, []byte) {
	t.Helper()

	wallet := utils.MakeGenericWallet()
	report := []byte("ciphertext-of-the-report")
	steps := []scenario.StepResult{{TechniqueID: "T1595"}, {TechniqueID: "T1110"}}
	target := scenario.Target{LoginURL: "http://127.0.0.1:8080/login"}

	rec, err := NewRecord(wallet, "credential-access-operator", target, steps, report)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}
	recordJSON, sig, err := Sign(wallet, rec)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return wallet, rec, recordJSON, sig, report
}

func TestSignVerifyRoundTrip(t *testing.T) {
	_, rec, recordJSON, sig, report := signedFixture(t)

	got, err := Verify(recordJSON, sig, report)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.RunID != rec.RunID || got.Outcome != OutcomeCompleted || got.Authorization != "local" {
		t.Fatalf("unexpected record: %+v", got)
	}
	if strings.Join(got.Techniques, ",") != "T1595,T1110" {
		t.Fatalf("techniques not recorded: %v", got.Techniques)
	}
}

func TestVerifyDetectsTamperedRecord(t *testing.T) {
	_, _, recordJSON, sig, report := signedFixture(t)

	// An attacker rewrites the outcome after the fact.
	forged := bytes.Replace(recordJSON, []byte(`"outcome":"completed"`), []byte(`"outcome":"blocked"`), 1)
	if bytes.Equal(forged, recordJSON) {
		t.Fatal("test bug: forged record equals the original")
	}
	if _, err := Verify(forged, sig, report); err == nil {
		t.Fatal("tampered record must fail verification")
	}
}

func TestVerifyDetectsTamperedSignature(t *testing.T) {
	_, _, recordJSON, sig, report := signedFixture(t)

	bad := append([]byte{}, sig...)
	bad[0] ^= 0xff
	if _, err := Verify(recordJSON, bad, report); err == nil {
		t.Fatal("tampered signature must fail verification")
	}
}

func TestVerifyDetectsReportSwap(t *testing.T) {
	_, _, recordJSON, sig, _ := signedFixture(t)

	if _, err := Verify(recordJSON, sig, []byte("a different ciphertext")); err == nil {
		t.Fatal("record must be bound to the report stored with it")
	}
}

// A record signed by one key but claiming another identity's address must be
// rejected, otherwise anyone could write entries "as" someone else.
func TestVerifyRejectsKeyAddressMismatch(t *testing.T) {
	_, rec, _, _, report := signedFixture(t)
	other := utils.MakeGenericWallet()

	rec.AttackerPublicKey = other.PublicKey // key no longer matches AttackerAddress
	recordJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := other.Sign(recordJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(recordJSON, sig, report); err == nil {
		t.Fatal("a public key that does not hash to the claimed address must be rejected")
	}
}

func TestDescribeNeverLeaksSecretsOrPaths(t *testing.T) {
	// userinfo, path, query and a token-like parameter must not survive.
	target := scenario.Target{
		LoginURL:           "https://admin:hunter2@app.example.com:8443/secret/path?token=abcdef0123456789",
		ExternalAuthorized: true,
		AuthorizationNote:  "dns-txt",
	}
	kind, host, auth := Describe(target)

	if kind != KindURL || host != "app.example.com:8443" || auth != "dns-txt" {
		t.Fatalf("got kind=%q host=%q auth=%q", kind, host, auth)
	}
	for _, leak := range []string{"hunter2", "admin", "secret", "token", "abcdef"} {
		if strings.Contains(host+kind+auth, leak) {
			t.Fatalf("audit target summary leaked %q", leak)
		}
	}
}

func TestDescribeKinds(t *testing.T) {
	synthetic := scenario.Target{SandboxDir: "C:/x", LoginURL: "http://127.0.0.1:1/login", FilesURL: "http://127.0.0.1:1/files"}
	if k, _, a := Describe(synthetic); k != KindSynthetic || a != "synthetic" {
		t.Fatalf("synthetic: got %q/%q", k, a)
	}

	folder := scenario.Target{SandboxDir: `C:\Users\someone\Documents\private`}
	k, host, a := Describe(folder)
	if k != KindFolder || host != "" || a != "local-folder" {
		t.Fatalf("folder: got %q/%q/%q", k, host, a)
	}

	// An external URL with no proof of authorization is recorded as such.
	unauthorized := scenario.Target{LoginURL: "https://example.com/login"}
	if k, _, a := Describe(unauthorized); k != KindURL || a != AuthorizationNone {
		t.Fatalf("unauthorized: got %q/%q", k, a)
	}
}

func TestBlockedRunIsRecordedAsBlocked(t *testing.T) {
	wallet := utils.MakeGenericWallet()
	steps := scenario.Run([]string{"T1595", "T1110"}, scenario.Target{LoginURL: "https://example.com/login"}, nil)

	rec, err := NewRecord(wallet, "p", scenario.Target{LoginURL: "https://example.com/login"}, steps, []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeBlocked || rec.Authorization != AuthorizationNone {
		t.Fatalf("expected a blocked run with no authorization, got %+v", rec)
	}
}
