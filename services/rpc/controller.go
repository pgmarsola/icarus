package rpc

import (
	"encoding/json"
	"fmt"
	"icarus/structure/contracts"
	"icarus/structure/wallet"
	"net/http"
)

func HandleRPC(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		objHealth := map[string]interface{}{
			"status":          "Criado com sucesso!",
			"qnt_membros":     1,
			"qnt_validadores": 3,
			"garantia_bloco":  "30s",
		}

		data, err := json.Marshal(objHealth)
		if err != nil {
			http.Error(w, `{"error": "Erro ao serializar health"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)

	case http.MethodPost:
		var req struct {
			Method string                 `json:"method"`
			Params map[string]interface{} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"JSON inválido"}`, http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "contract_call":
			contractName, _ := req.Params["contract"].(string)
			method, _ := req.Params["method"].(string)
			params, _ := req.Params["params"].(map[string]interface{})
			contract, err := contracts.Get(contractName)
			if err != nil {
				http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusBadRequest)
				return
			}
			result, err := contract.Execute(method, params)
			resp := map[string]interface{}{"result": result}
			if err != nil {
				resp["error"] = err.Error()
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
		case "create_wallet":
			wallets, _ := wallet.CreateWallets()
			address := wallets.AddWallet()
			wallets.SaveFiles()
			resp := map[string]interface{}{"address": address}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
		default:
			http.Error(w, `{"error":"Método não suportado"}`, http.StatusNotImplemented)
		}
	default:
		http.Error(w, `{"error":"Método não suportado"}`, http.StatusMethodNotAllowed)
	}
}
