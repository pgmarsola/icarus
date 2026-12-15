package core

import (
	"bytes"
	"encoding/gob"
	"errors"
	"icarus/structure/utils"
	"icarus/structure/validator"
	"log"
	"time"
)

type Block struct {
	Hash         []byte
	Transactions []*Transaction
	PrevHash     []byte
	Nonce        int
	Height       int
	Timestamp    int64
	MerkleRoot   []byte

	// Validator is the public key of the miner/validator that produced
	// and signed this block.
	Validator []byte
	// Signature is the ECDSA signature, made with the validator's private
	// key, over Hash. It proves the block was produced by a member of the
	// network's validator set and was not altered afterwards.
	Signature []byte
}

var (
	ErrInvalidProofOfWork   = errors.New("block: invalid proof of work")
	ErrInvalidTransactionID = errors.New("block: a transaction's ID does not match its content")
	ErrInvalidMerkleRoot    = errors.New("block: merkle root does not match transactions")
	ErrInvalidHash          = errors.New("block: hash does not match block contents")
	ErrMissingSignature     = errors.New("block: missing validator signature")
	ErrInvalidSignature     = errors.New("block: signature does not match validator public key")
	ErrUnauthorizedSigner   = errors.New("block: signer is not an authorized network validator")
	ErrInvalidPrevHash      = errors.New("block: prev hash does not link to expected parent")
	ErrInvalidHeight        = errors.New("block: height is not parent height + 1")
	ErrNonMonotonicTime     = errors.New("block: timestamp does not advance past parent")
)

// HashTransactions returns the Merkle root of the block's transactions.
func (b *Block) HashTransactions() []byte {
	var txHashes [][]byte

	for _, tx := range b.Transactions {
		txHashes = append(txHashes, tx.ID)
	}

	tree := NewMerkleTreeFromHashes(txHashes)

	return tree.RootHash()
}

// CreateBlock builds and mines (proof-of-work) a new, unsigned block. The
// caller is expected to sign it with SignBlock before it can pass
// VerifyBlock and be accepted onto the chain.
func CreateBlock(txs []*Transaction, prevHash []byte, height int) *Block {
	block := &Block{
		Hash:         []byte{},
		Transactions: txs,
		PrevHash:     prevHash,
		Nonce:        0,
		Height:       height,
		Timestamp:    time.Now().UnixNano(),
	}
	block.MerkleRoot = block.HashTransactions()

	pow := NewProof(block)
	nonce, hash := pow.Run()
	block.Hash = hash[:]
	block.Nonce = nonce

	return block
}

// SignBlock has wallet sign the block's hash and records the wallet's
// public key as the block's validator. It must be called after mining
// (CreateBlock) and before the block is submitted to the chain.
func SignBlock(block *Block, wallet *utils.GenericWallet) error {
	signature, err := wallet.Sign(block.Hash)
	if err != nil {
		return err
	}

	block.Validator = append([]byte{}, wallet.PublicKey...)
	block.Signature = signature

	return nil
}

// VerifyBlock performs full validation of a block: proof-of-work, Merkle
// root integrity, hash integrity, validator signature, validator
// authorization, and linkage/ordering against its declared parent. parent
// may be nil only for the genesis block (PrevHash must then be empty).
func VerifyBlock(block *Block, parent *Block) error {
	if parent == nil {
		if len(block.PrevHash) != 0 {
			return ErrInvalidPrevHash
		}
		if block.Height != 0 {
			return ErrInvalidHeight
		}
	} else {
		if !bytes.Equal(block.PrevHash, parent.Hash) {
			return ErrInvalidPrevHash
		}
		if block.Height != parent.Height+1 {
			return ErrInvalidHeight
		}
		if block.Timestamp <= parent.Timestamp {
			return ErrNonMonotonicTime
		}
	}

	for _, tx := range block.Transactions {
		if !tx.VerifyID() {
			return ErrInvalidTransactionID
		}
	}

	if !bytes.Equal(block.MerkleRoot, block.HashTransactions()) {
		return ErrInvalidMerkleRoot
	}

	pow := NewProof(block)
	if !pow.Validate() {
		return ErrInvalidProofOfWork
	}

	expectedHash := pow.computeHash(block.Nonce)
	if !bytes.Equal(block.Hash, expectedHash) {
		return ErrInvalidHash
	}

	if len(block.Signature) == 0 || len(block.Validator) == 0 {
		return ErrMissingSignature
	}

	if !utils.VerifySignature(block.Validator, block.Hash, block.Signature) {
		return ErrInvalidSignature
	}

	signerAddress := string(utils.GenericWallet{PublicKey: block.Validator}.Address())
	if !validator.IsAuthorizedSigner(signerAddress) {
		return ErrUnauthorizedSigner
	}

	return nil
}

func Genesis(coinBase *Transaction, wallet *utils.GenericWallet) (*Block, error) {
	block := CreateBlock([]*Transaction{coinBase}, []byte{}, 0)
	if err := SignBlock(block, wallet); err != nil {
		return nil, err
	}
	return block, nil
}

func (b *Block) Serialize() []byte {
	var res bytes.Buffer
	encoder := gob.NewEncoder(&res)

	err := encoder.Encode(b)

	Handle(err)

	return res.Bytes()
}

func Deserialize(data []byte) *Block {
	var block Block
	decoder := gob.NewDecoder(bytes.NewReader(data))

	err := decoder.Decode(&block)

	Handle(err)

	return &block
}

func Handle(err error) {
	if err != nil {
		log.Panic(err)
	}
}
