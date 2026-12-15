package contracts

import (
	"errors"
	"icarus/structure/member"
	"sync"
)

type ERC20 struct {
	Name        string
	Symbol      string
	Decimals    uint8
	TotalSupply uint64
	Balances    map[string]uint64
	mu          sync.Mutex
}

func NewERC20(name, symbol string, decimals uint8, initialSupply uint64, owner string) *ERC20 {
	c := &ERC20{
		Name:        name,
		Symbol:      symbol,
		Decimals:    decimals,
		TotalSupply: initialSupply,
		Balances:    make(map[string]uint64),
	}
	c.Balances[owner] = initialSupply
	return c
}

func (e *ERC20) Execute(method string, params map[string]interface{}) (interface{}, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch method {
	case "name":
		return e.Name, nil
	case "symbol":
		return e.Symbol, nil
	case "decimals":
		return e.Decimals, nil
	case "totalSupply":
		return e.TotalSupply, nil
	case "balanceOf":
		addr, ok := params["address"].(string)
		if !ok {
			return nil, errors.New("parametro address ausente")
		}
		return e.Balances[addr], nil
	case "transfer":
		from, ok1 := params["from"].(string)
		to, ok2 := params["to"].(string)
		amount, ok3 := params["amount"].(uint64)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("parametros invalidos para transfer")
		}
		if e.Balances[from] < amount {
			return nil, errors.New("saldo insuficiente")
		}
		e.Balances[from] -= amount
		e.Balances[to] += amount
		return true, nil
	case "mint":
		to, ok1 := params["to"].(string)
		amount, ok2 := params["amount"].(uint64)
		if !ok1 || !ok2 {
			return nil, errors.New("parametros invalidos para mint")
		}
		e.Balances[to] += amount
		e.TotalSupply += amount
		return true, nil
	default:
		return nil, errors.New("metodo nao suportado")
	}
}

func Init() {
	address, err := member.GetFirstMemberAddress()
	if err != nil {
		panic("Erro ao obter address do membro: " + err.Error())
	}

	Register("ICR", NewERC20("Fall", "ICR", 18, 1000000, address))
}
