package attacker

import (
	"os"
	"path/filepath"
	"testing"

	core "icarus/structure/core"
	"icarus/structure/lab"
	"icarus/structure/scenario"
	"icarus/structure/utils"
	"icarus/structure/validator"
)

func TestRunExerciseAgainstLabSandboxEncryptsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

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

	// CreateAttackers returns a "file not found" error on first run, the
	// same way validator.CreateValidators and member.CreateMembers do; it
	// still returns a usable, empty registry, so that error is expected
	// and not fatal here.
	attackers, _ := CreateAttackers()
	a, err := attackers.NewAttacker("credential-access-operator")
	if err != nil {
		t.Fatalf("NewAttacker: %v", err)
	}

	target := scenario.Target{SandboxDir: sandbox.Root, LoginURL: mock.URL + "/login"}

	var steps []scenario.StepResult
	report := Report{
		AttackerAddress: a.Address,
		Profile:         a.Name,
		Target:          sandbox.Root,
	}
	report.Steps = scenario.Run(a.TechniqueIDs(), target, func(s scenario.StepResult) {
		steps = append(steps, s)
	})

	if len(report.Steps) == 0 {
		t.Fatalf("expected at least one step result")
	}

	foundBruteForceSuccess := false
	for _, s := range report.Steps {
		if s.TechniqueID == "T1110" && s.Success {
			foundBruteForceSuccess = true
		}
	}
	if !foundBruteForceSuccess {
		t.Fatalf("expected brute force technique to succeed against the lab mock server, got %+v", report.Steps)
	}

	chainKeyShare, err := utils.LoadOrCreateChainKeyShare()
	if err != nil {
		t.Fatalf("LoadOrCreateChainKeyShare: %v", err)
	}

	encrypted, err := Encrypt(a.Wallet, chainKeyShare, report)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypted, err := Decrypt(a.Wallet, chainKeyShare, encrypted)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if decrypted.AttackerAddress != a.Address {
		t.Fatalf("expected decrypted report to round-trip attacker address")
	}
	if len(decrypted.Steps) != len(report.Steps) {
		t.Fatalf("expected %d steps after round-trip, got %d", len(report.Steps), len(decrypted.Steps))
	}

	otherAttacker, err := attackers.NewAttacker("ransomware-operator")
	if err != nil {
		t.Fatalf("NewAttacker (other): %v", err)
	}
	if _, err := Decrypt(otherAttacker.Wallet, chainKeyShare, encrypted); err == nil {
		t.Fatalf("expected decryption with a different attacker's key to fail")
	}

	// The whole point of the two-party scheme: having only the attacker's
	// own wallet (correct key) but the wrong/missing chain share must also
	// fail to decrypt.
	wrongChainShare := make([]byte, utils.ChainKeyShareLength)
	if _, err := Decrypt(a.Wallet, wrongChainShare, encrypted); err == nil {
		t.Fatalf("expected decryption with the attacker's own key but the wrong chain key share to fail")
	}
}

// TestRunExerciseEndToEndWritesDocumentAndChainRecord exercises the exact
// path the desktop UI drives: create a chain, create an attacker, run a
// scenario against a fresh lab sandbox, and confirm both the on-disk
// Markdown document and the on-chain transaction are produced without
// error. This is a regression test for a bug where the chain's database
// was being closed moments after the chain was created (a stray defer in
// main.go), which surfaced here as "parent block not found for current
// tip" on the very first AddBlock call.
func TestRunExerciseEndToEndWritesDocumentAndChainRecord(t *testing.T) {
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
	addresses := validators.GetAllAdresses()
	if len(addresses) == 0 {
		t.Fatalf("expected genesis to have registered validators")
	}
	minerWallet := validators.GetValidator(addresses[0])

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

	target := scenario.Target{SandboxDir: sandbox.Root, LoginURL: mock.URL + "/login"}

	steps, reportPath, err := a.RunExercise(chain, minerWallet, target, sandbox.Root, nil)
	if err != nil {
		t.Fatalf("RunExercise: %v", err)
	}
	if len(steps) == 0 {
		t.Fatalf("expected at least one step result")
	}
	if reportPath == "" {
		t.Fatalf("expected a non-empty report path")
	}
	if _, err := os.Stat(filepath.Join(workDir, reportPath)); err != nil {
		t.Fatalf("expected report document to exist at %s: %v", reportPath, err)
	}
}

func TestSandboxConfinedToLabRoot(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

	sandbox, err := lab.NewSandbox()
	if err != nil {
		t.Fatalf("NewSandbox: %v", err)
	}
	defer sandbox.Cleanup()

	within, err := lab.IsWithinLab(sandbox.Root)
	if err != nil {
		t.Fatalf("IsWithinLab: %v", err)
	}
	if !within {
		t.Fatalf("expected generated sandbox to be within the lab root")
	}

	outsideWithin, err := lab.IsWithinLab(utils.GetTmpBasePath())
	if err != nil {
		t.Fatalf("IsWithinLab (outside): %v", err)
	}
	if outsideWithin {
		t.Fatalf("expected a path outside the lab subtree to be reported as not within it")
	}
}
