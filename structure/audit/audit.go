// Package audit builds and verifies the audit trail of attack-lab runs.
//
// Every run writes one Record to the chain, in the same transaction as the
// encrypted report. The record says who ran what, against which kind of
// target, how that target was authorized and how it ended. It is signed with
// the attacker identity's key, so it cannot be altered or forged afterwards
// without detection, and it commits (by SHA-256) to the exact encrypted
// report it describes.
//
// The record is plaintext on purpose: an auditor must be able to review it
// without holding any decryption key. For that reason it never contains
// secrets (no authorization token, no credentials, no URL path or query, no
// local file paths); for URL targets it keeps only host and port.
package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"time"

	"icarus/structure/core"
	"icarus/structure/guard"
	"icarus/structure/scenario"
	"icarus/structure/utils"
)

// RecordVersion is the schema version written into every record.
const RecordVersion = 1

// ToolVersion identifies the Icarus build that produced a record. The main
// package sets it at start-up.
var ToolVersion = "dev"

// Target kinds.
const (
	KindSynthetic = "synthetic" // generated sandbox + loopback mock server
	KindFolder    = "folder"    // operator's local folder (read-only scan)
	KindURL       = "url"       // operator-configured HTTP(S) endpoint
)

// Outcomes.
const (
	OutcomeCompleted = "completed"
	OutcomeBlocked   = "blocked" // refused by the safety policy; nothing was sent
)

// AuthorizationNone marks a URL target that was neither local nor proven to
// belong to the operator. Such a run is always blocked.
const AuthorizationNone = "none"

// Record is the signed audit entry of one run.
type Record struct {
	Version int    `json:"version"`
	RunID   string `json:"run_id"`
	Time    string `json:"time"` // RFC 3339, UTC

	Operator string `json:"operator"` // OS user @ host that ran Icarus

	AttackerAddress   string `json:"attacker_address"`
	AttackerPublicKey []byte `json:"attacker_public_key"`
	Profile           string `json:"profile"`

	TargetKind    string `json:"target_kind"`
	TargetHost    string `json:"target_host,omitempty"` // host[:port] only; empty for folders
	Authorization string `json:"authorization"`         // local | well-known | dns-txt | none | ...

	Outcome    string   `json:"outcome"`
	Techniques []string `json:"techniques"`

	// ReportSHA256 is the hex SHA-256 of the encrypted report stored in the
	// same transaction, binding this record to that exact ciphertext.
	ReportSHA256 string `json:"report_sha256"`

	ToolVersion string `json:"tool_version"`
}

// Describe summarizes a scenario.Target for the audit record without leaking
// anything sensitive: no paths, no query strings, no credentials.
func Describe(t scenario.Target) (kind, host, authorization string) {
	switch {
	case t.LoginURL != "" && t.SandboxDir != "" && t.FilesURL != "":
		// The generated lab environment: sandbox folder plus its own
		// loopback mock server.
		return KindSynthetic, hostOf(t.LoginURL), "synthetic"
	case t.LoginURL != "":
		auth := t.AuthorizationNote
		if auth == "" {
			if guard.IsLocalURL(t.LoginURL) {
				auth = string(guard.MethodLocal)
			} else {
				auth = AuthorizationNone
			}
		}
		return KindURL, hostOf(t.LoginURL), auth
	default:
		return KindFolder, "", "local-folder"
	}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host // host[:port]; never includes userinfo, path or query
}

// NewRecord assembles a record for one finished run. encryptedReport is the
// ciphertext that will be stored next to it.
func NewRecord(wallet *utils.GenericWallet, profile string, target scenario.Target, steps []scenario.StepResult, encryptedReport []byte) (*Record, error) {
	runID := make([]byte, 16)
	if _, err := rand.Read(runID); err != nil {
		return nil, err
	}

	kind, host, authorization := Describe(target)

	outcome := OutcomeCompleted
	if scenario.WasBlocked(steps) {
		outcome = OutcomeBlocked
	}

	techniques := make([]string, 0, len(steps))
	for _, s := range steps {
		techniques = append(techniques, s.TechniqueID)
	}

	digest := sha256.Sum256(encryptedReport)

	return &Record{
		Version:           RecordVersion,
		RunID:             hex.EncodeToString(runID),
		Time:              time.Now().UTC().Format(time.RFC3339),
		Operator:          operator(),
		AttackerAddress:   string(wallet.Address()),
		AttackerPublicKey: append([]byte{}, wallet.PublicKey...),
		Profile:           profile,
		TargetKind:        kind,
		TargetHost:        host,
		Authorization:     authorization,
		Outcome:           outcome,
		Techniques:        techniques,
		ReportSHA256:      hex.EncodeToString(digest[:]),
		ToolVersion:       ToolVersion,
	}, nil
}

func operator() string {
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		return name + "@" + host
	}
	return name
}

// Sign serializes r and signs the exact bytes with the attacker's key. Store
// both returned values in the transaction; verification uses the stored bytes
// as-is, so there is no canonicalization to get wrong.
func Sign(wallet *utils.GenericWallet, r *Record) (recordJSON, signature []byte, err error) {
	recordJSON, err = json.Marshal(r)
	if err != nil {
		return nil, nil, err
	}
	signature, err = wallet.Sign(recordJSON)
	if err != nil {
		return nil, nil, err
	}
	return recordJSON, signature, nil
}

// Verify checks that recordJSON was signed by the key it names, that the key
// really belongs to the address it names, and returns the decoded record. If
// encryptedReport is non-nil it must also match the record's ReportSHA256.
func Verify(recordJSON, signature, encryptedReport []byte) (*Record, error) {
	var r Record
	if err := json.Unmarshal(recordJSON, &r); err != nil {
		return nil, fmt.Errorf("audit: malformed record: %w", err)
	}
	if r.Version != RecordVersion {
		return nil, fmt.Errorf("audit: unsupported record version %d", r.Version)
	}

	if len(r.AttackerPublicKey) == 0 {
		return nil, errors.New("audit: record has no public key")
	}
	derived := utils.GenericWallet{PublicKey: r.AttackerPublicKey}.Address()
	if !bytes.Equal(derived, []byte(r.AttackerAddress)) {
		return nil, errors.New("audit: public key does not match the attacker address")
	}

	if !utils.VerifySignature(r.AttackerPublicKey, recordJSON, signature) {
		return nil, errors.New("audit: invalid signature")
	}

	if encryptedReport != nil {
		digest := sha256.Sum256(encryptedReport)
		if hex.EncodeToString(digest[:]) != r.ReportSHA256 {
			return nil, errors.New("audit: record does not match the report stored with it")
		}
	}

	return &r, nil
}

// Entry is one audit record found on the chain.
type Entry struct {
	BlockHeight int64
	TxID        string
	Record      *Record // verified record; nil when Err != nil
	Err         error   // non-nil when the record failed verification

	// Claimed is the record as stored, decoded WITHOUT trusting it. It is set
	// only when verification failed, so an investigator can see what a
	// tampered or forged entry claimed. Never treat it as evidence.
	Claimed *Record
}

// Valid reports whether the entry passed verification.
func (e Entry) Valid() bool { return e.Err == nil }

// Entries walks the finalized chain from newest to oldest and returns every
// audit record it finds, each already verified. A record that fails
// verification is still returned (with Err set) so tampering is visible
// instead of silently skipped. Only finalized blocks are visited; a run
// appears once its block has enough confirmations.
func Entries(chain *core.Blockchain) []Entry {
	var out []Entry

	iter := chain.Interator()
	for {
		block := iter.Next()

		for _, tx := range block.Transactions {
			if len(tx.AuditRecord) == 0 {
				continue
			}

			entry := Entry{BlockHeight: int64(block.Height), TxID: hex.EncodeToString(tx.ID)}
			if !tx.VerifyID() {
				entry.Err = errors.New("audit: transaction ID does not match its content")
			} else {
				entry.Record, entry.Err = Verify(tx.AuditRecord, tx.AuditSignature, tx.EncryptedReport)
			}
			if entry.Err != nil {
				var claimed Record
				if json.Unmarshal(tx.AuditRecord, &claimed) == nil {
					entry.Claimed = &claimed
				}
			}
			out = append(out, entry)
		}

		if len(block.PrevHash) == 0 {
			break
		}
	}

	return out
}
