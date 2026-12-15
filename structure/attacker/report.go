package attacker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"icarus/structure/scenario"
	"icarus/structure/utils"
	"io"
	"time"
)

// Report is the plaintext record of one scenario run, before it is
// encrypted for on-chain storage.
type Report struct {
	AttackerAddress string
	Profile         string
	Target          string
	Steps           []scenario.StepResult
	GeneratedAt     time.Time
}

// deriveKey derives a symmetric AES-256 key from *two* independent
// secrets: the attacker persona's own private scalar (the attacker's
// half, held only in the attacker's wallet) and chainKeyShare (the
// chain's half, held only by the running blockchain — see
// utils.LoadOrCreateChainKeyShare). Neither half alone reproduces the
// key: someone who only has the attacker's wallet file (e.g. after
// stealing it) cannot decrypt the report without also having the
// chain's share, and vice versa.
func deriveKey(wallet *utils.GenericWallet, chainKeyShare []byte) []byte {
	h := sha256.New()
	h.Write(wallet.PrivateKey.D.Bytes())
	h.Write(chainKeyShare)
	return h.Sum(nil)
}

// EncryptedReport is what actually gets embedded in the blockchain
// transaction: everything needed to verify/decrypt except the key itself.
type EncryptedReport struct {
	AttackerAddress string
	Nonce           []byte
	Ciphertext      []byte
}

// Encrypt serializes report to JSON and encrypts it with AES-256-GCM
// under a key derived jointly from the attacker's own wallet and the
// chain's key share (see deriveKey) — a two-party key, not just the
// attacker's own.
func Encrypt(wallet *utils.GenericWallet, chainKeyShare []byte, report Report) (*EncryptedReport, error) {
	plaintext, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(deriveKey(wallet, chainKeyShare))
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	return &EncryptedReport{
		AttackerAddress: report.AttackerAddress,
		Nonce:           nonce,
		Ciphertext:      ciphertext,
	}, nil
}

// Decrypt reverses Encrypt. wallet must be the same attacker's wallet, and
// chainKeyShare the same chain's key share, the report was encrypted
// with — having only one of the two is not enough (see deriveKey).
func Decrypt(wallet *utils.GenericWallet, chainKeyShare []byte, encrypted *EncryptedReport) (*Report, error) {
	if encrypted == nil {
		return nil, errors.New("attacker: nil encrypted report")
	}

	block, err := aes.NewCipher(deriveKey(wallet, chainKeyShare))
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, encrypted.Nonce, encrypted.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("attacker: failed to decrypt report (wrong key or tampered data): %w", err)
	}

	var report Report
	if err := json.Unmarshal(plaintext, &report); err != nil {
		return nil, err
	}

	return &report, nil
}
