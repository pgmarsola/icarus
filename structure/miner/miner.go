package miner

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"runtime"

	blockchain "icarus/structure/core"
	"icarus/structure/utils"
	"icarus/structure/validator"

	"github.com/robfig/cron/v3"
)

type Miner struct {
	address string
	wallet  *utils.GenericWallet
}

var ExplorerHash []byte

// activeChain is the single blockchain instance the periodic mining task
// mines onto. It must be the same already-open *blockchain.Blockchain the
// rest of the app (RPC, attack lab) uses — Mine used to call
// blockchain.ContinueBlockchain on every tick instead, which opened a
// second BadgerDB handle on top of the one already held open by the GUI.
// BadgerDB refuses a second concurrent open of the same directory, so
// Handle(err) below would panic every ~30s and, unrecovered, take the
// whole process down. Reusing the chain passed in here avoids reopening
// the database at all.
var activeChain *blockchain.Blockchain

func Mine(chain *blockchain.Blockchain) {
	fmt.Println("Start Miner!")

	activeChain = chain

	c := cron.New(cron.WithChain(cron.SkipIfStillRunning(cron.DefaultLogger)))

	c.AddFunc("@every 30s", task)

	go c.Start()

	runtime.Goexit()
}

// randomMiner picks a random registered validator and returns it together
// with its wallet, so the caller can sign the block it mines with the
// validator's own private key.
func randomMiner() (*Miner, error) {
	validators, err := validator.CreateValidators()
	if err != nil {
		return nil, err
	}

	addresses := validators.GetAllAdresses()
	if len(addresses) == 0 {
		return nil, fmt.Errorf("miner: no registered validators to mine with")
	}

	// crypto/rand: validator selection must not be predictable.
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(addresses))))
	if err != nil {
		return nil, fmt.Errorf("miner: failed to pick a validator: %w", err)
	}
	address := addresses[n.Int64()]
	wallet := validators.GetValidator(address)

	return &Miner{address: address, wallet: wallet}, nil
}

func explorer(chain *blockchain.Blockchain) []byte {
	ExplorerHash = chain.LastHash
	return ExplorerHash
}

func task() {
	// A single mining tick must never bring the whole app down: recover
	// and log instead of letting a panic here propagate (an unrecovered
	// panic in any goroutine, including this cron job, kills the entire
	// process).
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("Miner: recuperado de um panic:", r)
		}
	}()

	fmt.Println("Minning...")

	if activeChain == nil {
		fmt.Println("Miner: nenhuma chain ativa, ignorando ciclo de mineração")
		return
	}

	miner, err := randomMiner()
	if err != nil {
		fmt.Println("Erro ao selecionar minerador:", err)
		return
	}

	explorer(activeChain)

	tx := blockchain.NewTransaction(miner.address, miner.address, 0, activeChain)

	if err := activeChain.AddBlock([]*blockchain.Transaction{tx}, miner.wallet); err != nil {
		fmt.Println("Bloco rejeitado:", err)
	}
}
