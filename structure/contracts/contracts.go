package contracts

import "errors"

// Interface para smart contracts
// method: nome do método (ex: "transfer", "mint", "balanceOf")
// params: parâmetros do método
// Retorna resultado e erro
// Exemplo de uso: contract.Execute("mint", map[string]interface{}{...})
type SmartContract interface {
	Execute(method string, params map[string]interface{}) (interface{}, error)
}

// Registro global de contratos
var Registry = map[string]SmartContract{}

// Função para registrar contratos
func Register(name string, contract SmartContract) {
	Registry[name] = contract
}

// Função para buscar contrato
func Get(name string) (SmartContract, error) {
	c, ok := Registry[name]
	if !ok {
		return nil, errors.New("contrato não encontrado")
	}
	return c, nil
}
