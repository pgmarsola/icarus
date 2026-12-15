package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"log"
	"math/big"

	"github.com/mr-tron/base58"
	"golang.org/x/crypto/ripemd160"
)

const (
	checksumLength = 4
	// fieldByteLen is the fixed byte length of a P-256 field element/scalar.
	// Coordinates and signature values are zero-padded to this length so
	// they can be split back out unambiguously (big.Int.Bytes() drops
	// leading zero bytes, which would otherwise make encodings ambiguous).
	fieldByteLen = 32
)

func Base58Encode(input []byte) []byte {
	encode := base58.Encode(input)

	return []byte(encode)
}

func Base58Decode(input []byte) []byte {
	decode, err := base58.Decode(string(input[:]))

	if err != nil {
		log.Panic(err)
	}

	return decode
}

func NewKeyPair() (ecdsa.PrivateKey, []byte) {
	curve := elliptic.P256()

	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		log.Panic(err)
	}

	public := append(padToFieldLen(private.PublicKey.X.Bytes()), padToFieldLen(private.PublicKey.Y.Bytes())...)

	return *private, public
}

// padToFieldLen left-pads b with zero bytes to fieldByteLen so fixed-width
// values (curve coordinates, signature r/s) can be concatenated and later
// split back out at fixed offsets.
func padToFieldLen(b []byte) []byte {
	if len(b) >= fieldByteLen {
		return b[len(b)-fieldByteLen:]
	}
	out := make([]byte, fieldByteLen)
	copy(out[fieldByteLen-len(b):], b)
	return out
}

// Sign produces a deterministic-length ECDSA signature (r||s, each
// zero-padded to fieldByteLen) over the SHA-256 digest of data.
func (gw *GenericWallet) Sign(data []byte) ([]byte, error) {
	hash := sha256.Sum256(data)

	r, s, err := ecdsa.Sign(rand.Reader, &gw.PrivateKey, hash[:])
	if err != nil {
		return nil, err
	}

	signature := append(padToFieldLen(r.Bytes()), padToFieldLen(s.Bytes())...)
	return signature, nil
}

// VerifySignature checks an ECDSA signature (as produced by Sign) over the
// SHA-256 digest of data against the given P-256 public key (X||Y, each
// fieldByteLen bytes).
func VerifySignature(publicKey, data, signature []byte) bool {
	if len(publicKey) != 2*fieldByteLen || len(signature) != 2*fieldByteLen {
		return false
	}

	x := new(big.Int).SetBytes(publicKey[:fieldByteLen])
	y := new(big.Int).SetBytes(publicKey[fieldByteLen:])

	curve := elliptic.P256()
	if !curve.IsOnCurve(x, y) {
		return false
	}

	pub := ecdsa.PublicKey{Curve: curve, X: x, Y: y}

	r := new(big.Int).SetBytes(signature[:fieldByteLen])
	s := new(big.Int).SetBytes(signature[fieldByteLen:])

	hash := sha256.Sum256(data)

	return ecdsa.Verify(&pub, hash[:], r, s)
}

func PublicKeyHash(publicKey []byte) []byte {
	pubHash := sha256.Sum256(publicKey)

	hasher := ripemd160.New()
	_, err := hasher.Write(pubHash[:])
	if err != nil {
		log.Panic(err)
	}

	publicRipeMD := hasher.Sum(nil)

	return publicRipeMD
}

func CheckSum(payload []byte) []byte {
	firstHash := sha256.Sum256(payload)
	secondHash := sha256.Sum256(firstHash[:])

	return secondHash[:checksumLength]
}
