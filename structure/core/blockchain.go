package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"icarus/structure/contracts"
	"icarus/structure/member"
	"icarus/structure/utils"
	"icarus/structure/validator"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/dgraph-io/badger"
)

func getBlocksFile() string {
	return filepath.Join(utils.GetBlocksPath(), "MANIFEST")
}

const (
	genesisData = "First Transaction from Genesis"

	// ConfirmationDepth is how many valid blocks must be mined on top of a
	// block before that block is finalized (committed to the canonical
	// chain and reflected in "lh"). This gives the chain a soft-finality
	// window: a block sitting in the pending queue can still be seen as
	// the current tip for mining purposes, but is only treated as
	// permanent history once 3 further valid, signed blocks build on it.
	ConfirmationDepth = 3
)

var (
	lastHashKey    = []byte("lh")
	pendingListKey = []byte("pending-list")

	ErrUnknownParentBlock = errors.New("blockchain: parent block not found for current tip")
	ErrUnauthorizedMiner  = errors.New("blockchain: miner is not a registered network validator")
)

type Validator struct {
	address string
}

type Blockchain struct {
	// LastHash is the hash of the last *finalized* block: the canonical,
	// safe-to-trust tip used by balance/UTXO queries and iteration.
	LastHash []byte
	Database *badger.DB
	// Pending holds the hashes, oldest first, of blocks that have already
	// been mined, signed and verified, but have not yet accumulated
	// ConfirmationDepth confirmations on top of them. They are already
	// persisted in Database, linked to LastHash by PrevHash, but are not
	// yet considered final.
	Pending [][]byte

	// ChainKeyShare is this chain's own secret half of the two-party
	// report-encryption key (see utils.LoadOrCreateChainKeyShare). It lives
	// only in memory plus its own file on disk — never inside a block,
	// never inside attackers.data — so holding an attacker's wallet alone
	// is never enough to decrypt that attacker's on-chain reports.
	ChainKeyShare []byte

	// mu serializes mutations of the fields above (LastHash/Pending) and
	// the AddBlock critical section as a whole, since both the background
	// miner and interactive actions (e.g. the attack lab recording a
	// report) call AddBlock concurrently on the same running chain.
	mu sync.Mutex

	// subs/subsMu back Subscribe/publish (see events.go).
	subs   []chan *BlockEvent
	subsMu sync.Mutex
}

type BlockchainInterator struct {
	CurrentHash []byte
	Database    *badger.DB
}

func DBExists() bool {
	if _, err := os.Stat(getBlocksFile()); os.IsNotExist(err) {
		return false
	}

	return true
}

func ContinueBlockchain(address string) *Blockchain {
	if DBExists() == false {
		fmt.Printf("No existing Blockchain found, please create one!")
		runtime.Goexit()
	}

	var lastHash []byte

	dbPath := utils.GetBlocksPath()
	opts := badger.DefaultOptions(dbPath)
	opts.Dir = dbPath
	opts.ValueDir = dbPath
	// See the matching comment in InitBlockchain: without this, reopening
	// a DB that wasn't shut down cleanly panics with "Value log truncate
	// required to run DB" instead of self-healing.
	opts.Truncate = true

	db, err := badger.Open(opts)

	Handle(err)

	err = db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get(lastHashKey)
		Handle(err)
		err1 := item.Value(func(val []byte) error {
			lastHash = append([]byte{}, val...)
			return nil
		})

		Handle(err1)
		return err
	})

	Handle(err)

	pending, err := loadPendingList(db)
	Handle(err)

	keyShare, err := utils.LoadOrCreateChainKeyShare()
	Handle(err)

	chain := Blockchain{LastHash: lastHash, Database: db, Pending: pending, ChainKeyShare: keyShare}
	return &chain
}

func (chain *Blockchain) FindUnspentTransactions(address string) []Transaction {
	var unspentTxs []Transaction
	spentTxOs := make(map[string][]int)

	iter := chain.Interator()

	for {
		block := iter.Next()

		for _, tx := range block.Transactions {
			txID := hex.EncodeToString(tx.ID)

		Outputs:
			for outIdx, out := range tx.Outputs {
				if spentTxOs[txID] != nil {
					for _, spentOut := range spentTxOs[txID] {
						if spentOut == outIdx {
							continue Outputs
						}
					}
				}

				if out.CanBeUnlocked(address) {
					unspentTxs = append(unspentTxs, *tx)
				}
			}

			if tx.IsCoinBase() == false {
				for _, in := range tx.Inputs {
					if in.CanUnlock(address) {
						inTxID := hex.EncodeToString(in.ID)
						spentTxOs[inTxID] = append(spentTxOs[inTxID], in.Output)
					}
				}
			}
		}

		if len(block.PrevHash) == 0 {
			break
		}
	}

	return unspentTxs
}

func (chain *Blockchain) FindUTXO(address string) []TxOutput {
	var UTXOs []TxOutput
	unspentTransactions := chain.FindUnspentTransactions(address)

	for _, tx := range unspentTransactions {
		for _, out := range tx.Outputs {
			if out.CanBeUnlocked(address) {
				UTXOs = append(UTXOs, out)
			}
		}
	}

	return UTXOs
}

func (chain *Blockchain) FindSpendableOutputs(address string, amount int) (int, map[string][]int) {
	unspentOuts := make(map[string][]int)
	unspentTxs := chain.FindUnspentTransactions(address)
	accumulated := 0

Work:
	for _, tx := range unspentTxs {
		txID := hex.EncodeToString(tx.ID)

		for outIdx, out := range tx.Outputs {
			if out.CanBeUnlocked(address) && accumulated < amount {
				accumulated += out.Value
				unspentOuts[txID] = append(unspentOuts[txID], outIdx)

				if accumulated >= amount {
					break Work
				}
			}
		}
	}

	return accumulated, unspentOuts
}

func InitBlockchain() *Blockchain {
	var lastHash []byte

	if DBExists() == true {
		fmt.Printf("Blockchain already exists")
		runtime.Goexit()
	}

	dbPath := utils.GetBlocksPath()
	opts := badger.DefaultOptions(dbPath)
	opts.Dir = dbPath
	opts.ValueDir = dbPath
	// Truncate lets Badger repair a value log left in an inconsistent
	// state by an ungraceful shutdown (crash, force-kill) instead of
	// refusing to open with "Value log truncate required to run DB".
	opts.Truncate = true

	db, err := badger.Open(opts)

	Handle(err)

	setName()

	err = db.Update(func(txn *badger.Txn) error {

		var genesisSigner *utils.GenericWallet
		for i := 0; i < 3; i++ {
			_, wallet := createValidators()
			if i == 0 {
				genesisSigner = wallet
			}
		}

		members, _ := member.CreateMembers()
		address := members.AddMember()
		members.SaveFiles()

		cbtx := CoinBaseTx(address, genesisData)

		genesis, err := Genesis(cbtx, genesisSigner)
		if err != nil {
			return err
		}

		if err := VerifyBlock(genesis, nil); err != nil {
			return err
		}

		contracts.Init()

		fmt.Println("Genesis created")

		err = txn.Set(genesis.Hash, genesis.Serialize())
		Handle(err)

		err = txn.Set(lastHashKey, genesis.Hash)
		lastHash = genesis.Hash

		return err
	})

	Handle(err)

	keyShare, err := utils.LoadOrCreateChainKeyShare()
	Handle(err)

	blockchain := Blockchain{LastHash: lastHash, Database: db, Pending: nil, ChainKeyShare: keyShare}

	return &blockchain
}

// tipHash returns the hash a new block should extend: the most recent
// pending (unfinalized) block if there is one, otherwise the last
// finalized block.
func (chain *Blockchain) tipHash() []byte {
	if len(chain.Pending) > 0 {
		return chain.Pending[len(chain.Pending)-1]
	}
	return chain.LastHash
}

// GetBlock fetches and deserializes a block by its hash, regardless of
// whether it has been finalized yet.
func (chain *Blockchain) GetBlock(hash []byte) (*Block, error) {
	var blockData []byte

	err := chain.Database.View(func(txn *badger.Txn) error {
		item, err := txn.Get(hash)
		if err != nil {
			return err
		}

		return item.Value(func(val []byte) error {
			blockData = append([]byte{}, val...)
			return nil
		})
	})

	if err != nil {
		return nil, err
	}

	return Deserialize(blockData), nil
}

// AddBlock mines, signs (with minerWallet), verifies and appends a new
// block containing transactions on top of the current chain tip. The
// signing wallet must belong to an authorized network validator or the
// block is rejected. Newly added blocks are not immediately treated as
// canonical: they enter a pending queue and only become part of the
// finalized chain (reflected in chain.LastHash) once ConfirmationDepth
// further valid blocks have been built on top of them.
func (chain *Blockchain) AddBlock(transactions []*Transaction, minerWallet *utils.GenericWallet) error {
	for _, tx := range transactions {
		if tx.ContractName != "" && tx.ContractMethod != "" {
			contract, err := contracts.Get(tx.ContractName)
			if err == nil {
				result, err := contract.Execute(tx.ContractMethod, tx.ContractParams)
				tx.ContractResult = result
				if err == nil {
					return nil
				}
			}
		}
	}

	if minerWallet == nil {
		return ErrUnauthorizedMiner
	}
	signerAddress := string(minerWallet.Address())
	if !validator.IsAuthorizedSigner(signerAddress) {
		return ErrUnauthorizedMiner
	}

	// Serializes the whole append: the background miner and interactive
	// actions (e.g. recording an attack-lab report) can both call AddBlock
	// on the same running chain, and LastHash/Pending are not otherwise
	// safe for concurrent mutation.
	chain.mu.Lock()
	defer chain.mu.Unlock()

	tipHash := chain.tipHash()

	parent, err := chain.GetBlock(tipHash)
	if err != nil {
		return ErrUnknownParentBlock
	}

	newBlock := CreateBlock(transactions, tipHash, parent.Height+1)

	if err := SignBlock(newBlock, minerWallet); err != nil {
		return err
	}

	if err := VerifyBlock(newBlock, parent); err != nil {
		return err
	}

	err = chain.Database.Update(func(txn *badger.Txn) error {
		return txn.Set(newBlock.Hash, newBlock.Serialize())
	})
	if err != nil {
		return err
	}

	chain.Pending = append(chain.Pending, newBlock.Hash)

	if err := chain.finalizeConfirmed(); err != nil {
		return err
	}

	if err := chain.persistPendingList(); err != nil {
		return err
	}

	chain.publish(newBlock)

	return nil
}

// finalizeConfirmed advances chain.LastHash ("lh") past any pending block
// that now has ConfirmationDepth blocks mined on top of it, and drops
// those hashes from the pending queue. It does not touch previously
// stored block data: blocks are already durable in Database once mined,
// finalization only moves the pointer that marks history as safe.
func (chain *Blockchain) finalizeConfirmed() error {
	for len(chain.Pending) > ConfirmationDepth {
		finalized := chain.Pending[0]
		chain.Pending = chain.Pending[1:]

		err := chain.Database.Update(func(txn *badger.Txn) error {
			return txn.Set(lastHashKey, finalized)
		})
		if err != nil {
			return err
		}

		chain.LastHash = finalized
	}

	return nil
}

func (chain *Blockchain) persistPendingList() error {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(chain.Pending); err != nil {
		return err
	}

	return chain.Database.Update(func(txn *badger.Txn) error {
		return txn.Set(pendingListKey, buf.Bytes())
	})
}

func loadPendingList(db *badger.DB) ([][]byte, error) {
	var pending [][]byte

	err := db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(pendingListKey)
		if err == badger.ErrKeyNotFound {
			return nil
		}
		if err != nil {
			return err
		}

		return item.Value(func(val []byte) error {
			return gob.NewDecoder(bytes.NewReader(val)).Decode(&pending)
		})
	})

	return pending, err
}

// Interator walks the *finalized* chain only, starting from LastHash, so
// consumers (balances, explorers) never see history that could still be
// reorganized before reaching ConfirmationDepth confirmations.
func (chain *Blockchain) Interator() *BlockchainInterator {
	chain.mu.Lock()
	lastHash := chain.LastHash
	chain.mu.Unlock()

	iter := &BlockchainInterator{lastHash, chain.Database}

	return iter
}

func (iter *BlockchainInterator) Next() *Block {
	var block *Block
	var blockData []byte

	err := iter.Database.View(func(txn *badger.Txn) error {
		item, err := txn.Get(iter.CurrentHash)

		Handle(err)

		err1 := item.Value(func(val []byte) error {
			blockData = append([]byte{}, val...)
			return nil
		})

		Handle(err1)

		block = Deserialize(blockData)

		return err
	})

	Handle(err)

	iter.CurrentHash = block.PrevHash
	return block
}

func setName() *string {
	var encoded bytes.Buffer
	var hash [32]byte

	target := big.NewInt(1)
	target.Lsh(target, uint(256-Difficulty))

	encode := gob.NewEncoder(&encoded)
	err := encode.Encode(target)
	Handle(err)

	hash = sha256.Sum256(encoded.Bytes())
	value := string(hash[:])

	return &value
}

// createValidators registers a freshly generated validator wallet with
// the network's validator set and returns both the lightweight Validator
// record and the full wallet (needed by callers that must sign with it,
// e.g. to sign the genesis block).
func createValidators() (*Validator, *utils.GenericWallet) {
	validators, _ := validator.CreateValidators()
	wallet := utils.MakeGenericWallet()
	address := string(wallet.Address())
	validators.Validators[address] = wallet
	validators.SaveFiles()

	value := Validator{address: address}

	return &value, wallet
}
