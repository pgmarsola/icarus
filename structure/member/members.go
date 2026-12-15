package member

import (
	"encoding/json"
	"fmt"
	"icarus/structure/utils"
	"io/ioutil"
	"log"
	"os"
)

type Members struct {
	Members map[string]*utils.GenericWallet
}

func CreateMembers() (*Members, error) {
	members := Members{}
	members.Members = make(map[string]*utils.GenericWallet)

	err := members.LoadFile()

	return &members, err
}

func (ms *Members) AddMember() string {
	member := utils.MakeGenericWallet()
	address := string(member.Address())
	ms.Members[address] = member

	return address
}

func (ms *Members) GetAllAdresses() []string {
	var addresses []string

	for address := range ms.Members {
		addresses = append(addresses, address)
	}

	return addresses
}

func (ms *Members) LoadFile() error {
	memberFile := utils.GetMembersFile()

	if _, err := os.Stat(memberFile); os.IsNotExist(err) {
		return err
	}

	fileContent, err := os.ReadFile(memberFile)
	if err != nil {
		return err
	}

	err = json.Unmarshal(fileContent, ms)

	if err != nil {
		return err
	}

	return nil
}

func (ms *Members) SaveFiles() {
	jsonData, err := json.Marshal(ms)
	if err != nil {
		log.Panic(err)
	}

	err = os.WriteFile(utils.GetMembersFile(), jsonData, 0666)
	if err != nil {
		log.Panic(err)
	}
}

func GetFirstMemberAddress() (string, error) {
	data, err := ioutil.ReadFile(utils.GetMembersFile())
	if err != nil {
		return "", err
	}
	var members struct {
		Members map[string]interface{} `json:"Members"`
	}
	if err := json.Unmarshal(data, &members); err != nil {
		return "", err
	}
	for address := range members.Members {
		return address, nil
	}
	return "", fmt.Errorf("nenhum membro encontrado")
}
