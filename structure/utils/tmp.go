package utils

import (
	"crypto/rand"
	"os"
	"path/filepath"
)

func GetTmpBasePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		panic("Não foi possível obter o diretório do usuário: " + err.Error())
	}
	tmpDir := filepath.Join(home, ".tmp")
	err = os.MkdirAll(tmpDir, 0755)
	if err != nil {
		panic("Não foi possível criar a pasta .tmp: " + err.Error())
	}
	return tmpDir
}

func GetBlocksPath() string {
	blocksDir := filepath.Join(GetTmpBasePath(), "blocks")
	err := os.MkdirAll(blocksDir, 0755)
	if err != nil {
		panic("Não foi possível criar a pasta .tmp/blocks: " + err.Error())
	}
	return blocksDir
}

func GetWalletsFile() string {
	return filepath.Join(GetTmpBasePath(), "wallets.data")
}
func GetMembersFile() string {
	return filepath.Join(GetTmpBasePath(), "members.data")
}
func GetValidatorsFile() string {
	return filepath.Join(GetTmpBasePath(), "validators.data")
}
func GetAttackersFile() string {
	return filepath.Join(GetTmpBasePath(), "attackers.data")
}

// GetLabPath returns the root directory under which every attack-lab
// sandbox is created. It exists so sandbox generation and validation can
// be confined to one well-known subtree instead of touching arbitrary
// paths on the user's machine.
func GetLabPath() string {
	labDir := filepath.Join(GetTmpBasePath(), "lab")
	err := os.MkdirAll(labDir, 0755)
	if err != nil {
		panic("Não foi possível criar a pasta .tmp/lab: " + err.Error())
	}
	return labDir
}

// ChainKeyShareLength is the size, in bytes, of the chain's half of the
// two-party report encryption key (see LoadOrCreateChainKeyShare).
const ChainKeyShareLength = 32

func getChainKeyFile() string {
	return filepath.Join(GetTmpBasePath(), "chain.key")
}

// LoadOrCreateChainKeyShare returns the blockchain's own secret share of
// the report-encryption key, generating and persisting a fresh random one
// the first time it is called for a given chain.
//
// Every attack-lab report is encrypted with a key derived from *two*
// independent secrets: the attacker persona's own private key (kept in
// attackers.data, i.e. in the attacker's own wallet) and this chain-side
// share (kept only here, never written to attackers.data or handed to any
// attacker persona). Possessing just one half — say, exfiltrating only
// the attacker's wallet file — is not enough to decrypt a stolen report;
// both halves must be combined. This models the real-world "the attacker
// doesn't hold the whole key" property some KMS/escrow designs rely on.
func LoadOrCreateChainKeyShare() ([]byte, error) {
	path := getChainKeyFile()

	if data, err := os.ReadFile(path); err == nil {
		if len(data) == ChainKeyShareLength {
			return data, nil
		}
		// Unexpected/corrupt content: fall through and regenerate.
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	share := make([]byte, ChainKeyShareLength)
	if _, err := rand.Read(share); err != nil {
		return nil, err
	}

	if err := os.WriteFile(path, share, 0600); err != nil {
		return nil, err
	}

	return share, nil
}
