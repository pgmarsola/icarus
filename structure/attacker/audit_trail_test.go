package attacker

import (
	"os"
	"testing"

	"icarus/structure/audit"
	"icarus/structure/core"
	"icarus/structure/lab"
	"icarus/structure/scenario"
	"icarus/structure/validator"
)

// Every run must leave a verifiable audit record on the chain, including a run
// the safety policy refused.
func TestRunExerciseWritesVerifiableAuditTrail(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)

	workDir := t.TempDir()
	originalWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	defer os.Chdir(originalWd)

	chain := core.InitBlockchain()
	defer chain.Database.Close()

	validators, err := validator.CreateValidators()
	if err != nil {
		t.Fatalf("CreateValidators: %v", err)
	}
	address := validators.GetAllAdresses()[0]
	minerWallet := validators.GetValidator(address)

	attackers, _ := CreateAttackers()
	a, err := attackers.NewAttacker("web-application-attacker")
	if err != nil {
		t.Fatalf("NewAttacker: %v", err)
	}

	sandbox, err := lab.NewSandbox()
	if err != nil {
		t.Fatalf("NewSandbox: %v", err)
	}
	defer sandbox.Cleanup()
	mock, err := lab.StartMockLoginServer()
	if err != nil {
		t.Fatalf("StartMockLoginServer: %v", err)
	}
	defer mock.Stop()

	allowed := scenario.Target{SandboxDir: sandbox.Root, LoginURL: mock.URL + "/login", FilesURL: mock.URL + "/files"}
	if _, _, err := a.RunExercise(chain, minerWallet, allowed, "sandbox", nil); err != nil {
		t.Fatalf("RunExercise (allowed): %v", err)
	}

	// An external, unauthorized target: refused by the policy, still audited.
	refused := scenario.Target{LoginURL: "https://example.com/login"}
	if _, _, err := a.RunExercise(chain, minerWallet, refused, "external", nil); err != nil {
		t.Fatalf("RunExercise (refused): %v", err)
	}

	// Mine filler blocks until the run blocks are finalized and visible.
	var entries []audit.Entry
	for i := 0; i < 12 && len(entries) < 2; i++ {
		tx := core.NewTransaction(address, address, 0, chain)
		if err := chain.AddBlock([]*core.Transaction{tx}, minerWallet); err != nil {
			t.Fatalf("filler AddBlock %d: %v", i, err)
		}
		entries = audit.Entries(chain)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 audit entries on the chain, got %d", len(entries))
	}

	byOutcome := map[string]audit.Entry{}
	for _, e := range entries {
		if !e.Valid() {
			t.Fatalf("audit entry failed verification: %v", e.Err)
		}
		if e.Record.AttackerAddress != a.Address {
			t.Fatalf("entry attributed to %q, want %q", e.Record.AttackerAddress, a.Address)
		}
		byOutcome[e.Record.Outcome] = e
	}

	done, blocked := byOutcome[audit.OutcomeCompleted], byOutcome[audit.OutcomeBlocked]
	if done.Record == nil || done.Record.TargetKind != audit.KindSynthetic {
		t.Fatalf("missing completed synthetic entry: %+v", done.Record)
	}
	if blocked.Record == nil || blocked.Record.Authorization != audit.AuthorizationNone ||
		blocked.Record.TargetHost != "example.com" {
		t.Fatalf("missing blocked entry for example.com: %+v", blocked.Record)
	}
}
