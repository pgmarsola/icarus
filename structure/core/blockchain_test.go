package core

import (
	"testing"

	"icarus/structure/utils"
	"icarus/structure/validator"
)

func isolatedHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

func firstValidatorWallet(t *testing.T) (*validator.Validators, string, *utils.GenericWallet) {
	t.Helper()
	validators, err := validator.CreateValidators()
	if err != nil {
		t.Fatalf("CreateValidators: %v", err)
	}
	addresses := validators.GetAllAdresses()
	if len(addresses) == 0 {
		t.Fatalf("expected genesis to have registered validators")
	}
	address := addresses[0]
	return validators, address, validators.GetValidator(address)
}

func TestFinalityWindow(t *testing.T) {
	isolatedHome(t)

	chain := InitBlockchain()
	defer chain.Database.Close()

	_, address, wallet := firstValidatorWallet(t)
	genesisHash := append([]byte{}, chain.LastHash...)

	for i := 0; i < ConfirmationDepth; i++ {
		tx := NewTransaction(address, address, 0, chain)
		if err := chain.AddBlock([]*Transaction{tx}, wallet); err != nil {
			t.Fatalf("AddBlock %d: %v", i, err)
		}
		if string(chain.LastHash) != string(genesisHash) {
			t.Fatalf("block %d: expected LastHash to stay at genesis until %d confirmations, finalized early", i, ConfirmationDepth)
		}
		if len(chain.Pending) != i+1 {
			t.Fatalf("block %d: expected %d pending blocks, got %d", i, i+1, len(chain.Pending))
		}
	}

	tx := NewTransaction(address, address, 0, chain)
	if err := chain.AddBlock([]*Transaction{tx}, wallet); err != nil {
		t.Fatalf("AddBlock confirming: %v", err)
	}

	if string(chain.LastHash) == string(genesisHash) {
		t.Fatalf("expected genesis to be finalized past its parent after %d confirmations", ConfirmationDepth)
	}
	if len(chain.Pending) != ConfirmationDepth {
		t.Fatalf("expected pending queue to stay at %d after finalizing one, got %d", ConfirmationDepth, len(chain.Pending))
	}
}

func TestAddBlockRejectsUnauthorizedSigner(t *testing.T) {
	isolatedHome(t)

	chain := InitBlockchain()
	defer chain.Database.Close()

	_, address, _ := firstValidatorWallet(t)
	rogueWallet := utils.MakeGenericWallet()

	tx := NewTransaction(address, address, 0, chain)
	err := chain.AddBlock([]*Transaction{tx}, rogueWallet)
	if err == nil {
		t.Fatalf("expected AddBlock to reject a signer that is not a registered validator")
	}
}

func TestVerifyBlockRejectsTamperedTransactions(t *testing.T) {
	isolatedHome(t)

	chain := InitBlockchain()
	defer chain.Database.Close()

	_, address, wallet := firstValidatorWallet(t)

	tx := NewTransaction(address, address, 0, chain)
	genesis, err := chain.GetBlock(chain.LastHash)
	if err != nil {
		t.Fatalf("GetBlock genesis: %v", err)
	}

	block := CreateBlock([]*Transaction{tx}, genesis.Hash, genesis.Height+1)
	if err := SignBlock(block, wallet); err != nil {
		t.Fatalf("SignBlock: %v", err)
	}
	if err := VerifyBlock(block, genesis); err != nil {
		t.Fatalf("expected freshly signed block to verify, got %v", err)
	}

	// Tamper with a transaction after signing without recomputing its ID:
	// the transaction's own content hash no longer matches its stored ID.
	block.Transactions[0].Outputs[0].Value = 999999

	if err := VerifyBlock(block, genesis); err != ErrInvalidTransactionID {
		t.Fatalf("expected ErrInvalidTransactionID for tampered transaction, got %v", err)
	}
}

func TestVerifyBlockRejectsDroppedTransaction(t *testing.T) {
	isolatedHome(t)

	chain := InitBlockchain()
	defer chain.Database.Close()

	_, address, wallet := firstValidatorWallet(t)

	tx1 := NewTransaction(address, address, 0, chain)
	tx2 := NewTransaction(address, address, 0, chain)
	genesis, err := chain.GetBlock(chain.LastHash)
	if err != nil {
		t.Fatalf("GetBlock genesis: %v", err)
	}

	block := CreateBlock([]*Transaction{tx1, tx2}, genesis.Hash, genesis.Height+1)
	if err := SignBlock(block, wallet); err != nil {
		t.Fatalf("SignBlock: %v", err)
	}

	// Drop a transaction after the Merkle root was computed over both: each
	// remaining transaction's own ID is still valid, but the set no longer
	// matches the committed root.
	block.Transactions = block.Transactions[:1]

	if err := VerifyBlock(block, genesis); err != ErrInvalidMerkleRoot {
		t.Fatalf("expected ErrInvalidMerkleRoot for dropped transaction, got %v", err)
	}
}

func TestVerifyBlockRejectsBadSignature(t *testing.T) {
	isolatedHome(t)

	chain := InitBlockchain()
	defer chain.Database.Close()

	_, address, wallet := firstValidatorWallet(t)

	tx := NewTransaction(address, address, 0, chain)
	genesis, err := chain.GetBlock(chain.LastHash)
	if err != nil {
		t.Fatalf("GetBlock genesis: %v", err)
	}

	block := CreateBlock([]*Transaction{tx}, genesis.Hash, genesis.Height+1)
	if err := SignBlock(block, wallet); err != nil {
		t.Fatalf("SignBlock: %v", err)
	}

	// Flip a byte of the signature.
	block.Signature[0] ^= 0xFF

	if err := VerifyBlock(block, genesis); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}
