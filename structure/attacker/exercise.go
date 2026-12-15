package attacker

import (
	"fmt"
	"time"

	"icarus/structure/audit"
	core "icarus/structure/core"
	"icarus/structure/scenario"
	"icarus/structure/utils"
)

// TechniqueIDs returns the ordered list of MITRE technique IDs the
// attacker's profile is modeled on.
func (a *Attacker) TechniqueIDs() []string {
	profile, ok := Find(a.ProfileID)
	if !ok {
		return nil
	}
	ids := make([]string, 0, len(profile.Techniques))
	for _, t := range profile.Techniques {
		ids = append(ids, t.ID)
	}
	return ids
}

// RunExercise runs an attacker's full technique set against target,
// writes a human-readable Markdown report to ./lab_reports, encrypts the
// same report with the attacker's own key, and submits the ciphertext to
// chain as a mined, signed transaction. It returns the step-by-step
// results (for live UI feedback) and the path of the written document
// regardless of whether the on-chain submission succeeds, plus any error
// from document generation or on-chain submission.
func (a *Attacker) RunExercise(chain *core.Blockchain, minerWallet *utils.GenericWallet, target scenario.Target, targetDescription string, onStep func(scenario.StepResult)) (steps []scenario.StepResult, reportPath string, err error) {
	steps = scenario.Run(a.TechniqueIDs(), target, onStep)

	report := Report{
		AttackerAddress: a.Address,
		Profile:         a.Name,
		Target:          targetDescription,
		Steps:           steps,
		GeneratedAt:     time.Now(),
	}

	reportPath, err = WriteMarkdownReport(report)
	if err != nil {
		return steps, "", fmt.Errorf("attacker: failed to write report document: %w", err)
	}

	encrypted, err := Encrypt(a.Wallet, chain.ChainKeyShare, report)
	if err != nil {
		return steps, reportPath, fmt.Errorf("attacker: failed to encrypt report: %w", err)
	}

	// Audit trail: a signed, plaintext record of who ran what against which
	// target and how it was authorized. It is written even when the safety
	// policy blocked the run, so refused attempts leave a trace too. If it
	// cannot be produced the run is not recorded at all: an unaudited report
	// must never reach the chain.
	record, err := audit.NewRecord(a.Wallet, a.Name, target, steps, encrypted.Ciphertext)
	if err != nil {
		return steps, reportPath, fmt.Errorf("attacker: failed to build audit record: %w", err)
	}
	recordJSON, signature, err := audit.Sign(a.Wallet, record)
	if err != nil {
		return steps, reportPath, fmt.Errorf("attacker: failed to sign audit record: %w", err)
	}

	tx := core.NewAuditedAttackReportTransaction(a.Address, encrypted.Nonce, encrypted.Ciphertext, recordJSON, signature)

	if err := chain.AddBlock([]*core.Transaction{tx}, minerWallet); err != nil {
		return steps, reportPath, fmt.Errorf("attacker: failed to record report on chain: %w", err)
	}

	return steps, reportPath, nil
}
