package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"math/big"
)

const (
	version = byte(0x00)
)

type GenericWallet struct {
	PrivateKey ecdsa.PrivateKey
	PublicKey  []byte
}

func (gw GenericWallet) MarshalJSON() ([]byte, error) {
	mapStringAny := map[string]any{
		"PrivateKey": map[string]any{
			"D": gw.PrivateKey.D,
			"PublicKey": map[string]any{
				"X": gw.PrivateKey.PublicKey.X,
				"Y": gw.PrivateKey.PublicKey.Y,
			},
			"X": gw.PrivateKey.X,
			"Y": gw.PrivateKey.Y,
		},
		"PublicKey": gw.PublicKey,
	}
	return json.Marshal(mapStringAny)
}

// UnmarshalJSON reconstructs the wallet from the shape produced by
// MarshalJSON. This is required (and was previously missing): ecdsa's
// Curve field is an interface and does not survive Go's default JSON
// (un)marshaling, so without explicitly restoring it here, a wallet
// loaded back from disk would carry a nil curve and panic the first time
// it tried to sign anything. Every wallet in this project is generated
// on the P-256 curve (see NewKeyPair), so that curve is restored
// explicitly regardless of what (if anything) was serialized for it.
func (gw *GenericWallet) UnmarshalJSON(data []byte) error {
	var raw struct {
		PrivateKey struct {
			D *big.Int
			X *big.Int
			Y *big.Int
		} `json:"PrivateKey"`
		PublicKey []byte `json:"PublicKey"`
	}

	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	curve := elliptic.P256()
	gw.PrivateKey = ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
			X:     raw.PrivateKey.X,
			Y:     raw.PrivateKey.Y,
		},
		D: raw.PrivateKey.D,
	}
	gw.PublicKey = raw.PublicKey

	return nil
}

func MakeGenericWallet() *GenericWallet {
	private, public := NewKeyPair()
	genericWallet := GenericWallet{private, public}

	return &genericWallet
}

func (gw GenericWallet) Address() []byte {
	pubHash := PublicKeyHash(gw.PublicKey)

	versionedHash := append([]byte{version}, pubHash...)
	checkSum := CheckSum(versionedHash)
	fullHash := append(versionedHash, checkSum...)
	address := Base58Encode(fullHash)

	return address
}
