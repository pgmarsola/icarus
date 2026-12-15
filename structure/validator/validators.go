package validator

import (
	"encoding/json"
	"icarus/structure/utils"
	"log"
	"os"
)

type Validators struct {
	Validators map[string]*utils.GenericWallet
}

func CreateValidators() (*Validators, error) {
	validators := Validators{}
	validators.Validators = make(map[string]*utils.GenericWallet)

	err := validators.LoadFile()

	return &validators, err
}

func (vs *Validators) AddValidator() string {
	validator := utils.MakeGenericWallet()
	address := string(validator.Address())
	vs.Validators[address] = validator

	return address
}

func (vs *Validators) GetAllAdresses() []string {
	var addresses []string

	for address := range vs.Validators {
		addresses = append(addresses, address)
	}

	return addresses
}

// GetValidator returns the wallet (including its private key, needed to
// sign blocks) registered for address, or nil if address is not a known
// validator.
func (vs *Validators) GetValidator(address string) *utils.GenericWallet {
	return vs.Validators[address]
}

// IsValidator reports whether address belongs to a member of the
// network's validator set, i.e. whether it is authorized to sign blocks.
func (vs *Validators) IsValidator(address string) bool {
	_, ok := vs.Validators[address]
	return ok
}

// IsAuthorizedSigner loads the current validator set from disk and
// reports whether address is a registered validator. It is the check the
// core package uses to reject blocks signed by unknown keys.
func IsAuthorizedSigner(address string) bool {
	validators, err := CreateValidators()
	if err != nil {
		return false
	}
	return validators.IsValidator(address)
}

func (vs *Validators) LoadFile() error {
	validatorFile := utils.GetValidatorsFile()

	if _, err := os.Stat(validatorFile); os.IsNotExist(err) {
		return err
	}

	fileContent, err := os.ReadFile(validatorFile)
	if err != nil {
		return err
	}

	err = json.Unmarshal(fileContent, vs)

	if err != nil {
		return err
	}

	return nil
}

func (vs *Validators) SaveFiles() {
	jsonData, err := json.Marshal(vs)
	if err != nil {
		log.Panic(err)
	}

	err = os.WriteFile(utils.GetValidatorsFile(), jsonData, 0666)
	if err != nil {
		log.Panic(err)
	}
}
