package attacker

import (
	"encoding/json"
	"fmt"
	"icarus/structure/utils"
	"log"
	"os"
	"time"
)

// Attacker is one persona instance: a MITRE-mapped profile bound to its
// own wallet, so every action it takes and every report it produces can
// be tied back to (and signed/encrypted with) that identity's own keys.
type Attacker struct {
	ProfileID string
	Name      string
	Address   string
	Wallet    *utils.GenericWallet
	CreatedAt int64
}

type Attackers struct {
	Attackers map[string]*Attacker
}

func CreateAttackers() (*Attackers, error) {
	attackers := Attackers{Attackers: make(map[string]*Attacker)}
	err := attackers.LoadFile()
	return &attackers, err
}

// NewAttacker creates and registers a fresh attacker persona of the given
// profile, with its own newly generated wallet.
func (as *Attackers) NewAttacker(profileID string) (*Attacker, error) {
	profile, ok := Find(profileID)
	if !ok {
		return nil, fmt.Errorf("attacker: unknown profile %q", profileID)
	}

	wallet := utils.MakeGenericWallet()
	address := string(wallet.Address())

	a := &Attacker{
		ProfileID: profile.ID,
		Name:      profile.Name,
		Address:   address,
		Wallet:    wallet,
		CreatedAt: time.Now().Unix(),
	}

	as.Attackers[address] = a

	return a, nil
}

func (as *Attackers) GetAllAddresses() []string {
	var addresses []string
	for address := range as.Attackers {
		addresses = append(addresses, address)
	}
	return addresses
}

func (as *Attackers) Get(address string) *Attacker {
	return as.Attackers[address]
}

func (as *Attackers) LoadFile() error {
	attackersFile := utils.GetAttackersFile()

	if _, err := os.Stat(attackersFile); os.IsNotExist(err) {
		return err
	}

	fileContent, err := os.ReadFile(attackersFile)
	if err != nil {
		return err
	}

	return json.Unmarshal(fileContent, as)
}

func (as *Attackers) SaveFiles() {
	jsonData, err := json.Marshal(as)
	if err != nil {
		log.Panic(err)
	}

	err = os.WriteFile(utils.GetAttackersFile(), jsonData, 0666)
	if err != nil {
		log.Panic(err)
	}
}
