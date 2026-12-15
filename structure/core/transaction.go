package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"log"
)

type Transaction struct {
	ID      []byte
	Inputs  []TxInput
	Outputs []TxOutput

	// Campos para smart contract
	ContractName   string                 // nome do contrato (ex: "ICR")
	ContractMethod string                 // método a ser chamado (ex: "mint", "transfer")
	ContractParams map[string]interface{} // parâmetros do método
	ContractResult interface{}            // resultado da execução

	// Campos para relatórios de ataque do laboratório (attacker lab):
	// carregam um relatório de execução de cenário já cifrado (ver
	// icarus/structure/attacker) — a chain nunca vê o conteúdo em claro.
	AttackerAddress string
	ReportNonce     []byte
	EncryptedReport []byte

	// Audit trail: a plaintext, signed record of *who ran what against which
	// target and how it was authorized* (see icarus/structure/audit). Unlike
	// the report, it is deliberately readable so it can be reviewed without
	// any key. AuditRecord is the exact JSON bytes that were signed, and
	// AuditSignature is the attacker identity's signature over them. core
	// only stores these bytes; it never interprets them.
	AuditRecord    []byte
	AuditSignature []byte
}

func (tx *Transaction) SetId() {
	tx.ID = tx.ComputeID()
}

// ComputeID hashes the transaction's content (with ID cleared, since ID is
// derived from the rest of the fields and can't include itself) the same
// way SetId does. It lets verifiers recompute a transaction's expected ID
// independently of whatever ID value is currently stored on it, which is
// what catches a transaction whose fields were mutated after it was
// signed/hashed without its ID being recomputed to match.
func (tx *Transaction) ComputeID() []byte {
	clone := *tx
	clone.ID = nil

	var encoded bytes.Buffer
	encode := gob.NewEncoder(&encoded)
	err := encode.Encode(&clone)
	Handle(err)

	hash := sha256.Sum256(encoded.Bytes())
	return hash[:]
}

// VerifyID reports whether the transaction's stored ID matches its
// content.
func (tx *Transaction) VerifyID() bool {
	return bytes.Equal(tx.ID, tx.ComputeID())
}

func CoinBaseTx(to, data string) *Transaction {
	if data == "" {
		data = fmt.Sprintf("Coins to %s", to)
	}

	txin := TxInput{[]byte{}, -1, data}
	txout := TxOutput{0, to}

	tx := Transaction{
		ID:      nil,
		Inputs:  []TxInput{txin},
		Outputs: []TxOutput{txout},
	}
	tx.SetId()

	return &tx
}

// Nova função para criar transação normal (transferência)
func NewTransaction(from string, to string, amount int, chain *Blockchain) *Transaction {
	var inputs []TxInput
	var outputs []TxOutput

	accumulated, validOutputs := chain.FindSpendableOutputs(from, amount)

	if accumulated < amount {
		log.Panic("Error: not enough funds")
	}

	for txid, outs := range validOutputs {
		txID, err := hex.DecodeString(txid)
		Handle(err)

		for _, out := range outs {
			input := TxInput{txID, out, from}
			inputs = append(inputs, input)
		}
	}

	outputs = append(outputs, TxOutput{amount, to})

	if accumulated > amount {
		outputs = append(outputs, TxOutput{accumulated - amount, from})
	}

	tx := Transaction{
		ID:      nil,
		Inputs:  inputs,
		Outputs: outputs,
	}
	tx.SetId()

	return &tx
}

// Função para criar transação de smart contract
func NewContractTransaction(contractName, method string, params map[string]interface{}) *Transaction {
	tx := Transaction{
		ID:             nil,
		Inputs:         nil,
		Outputs:        nil,
		ContractName:   contractName,
		ContractMethod: method,
		ContractParams: params,
	}
	tx.SetId()
	return &tx
}

// NewAttackReportTransaction wraps an already-encrypted attack lab report
// in a transaction so it can be mined, signed and committed to the chain
// like any other block content. The chain only ever stores/moves the
// ciphertext; core has no way to read the report itself.
func NewAttackReportTransaction(attackerAddress string, nonce, ciphertext []byte) *Transaction {
	tx := Transaction{
		ID:              nil,
		AttackerAddress: attackerAddress,
		ReportNonce:     nonce,
		EncryptedReport: ciphertext,
	}
	tx.SetId()
	return &tx
}

// NewAuditedAttackReportTransaction is NewAttackReportTransaction plus a
// signed audit record. Both travel in the same transaction, so one
// transaction ID (and one Merkle leaf) commits to the encrypted report and
// to the audit record that describes it.
func NewAuditedAttackReportTransaction(attackerAddress string, nonce, ciphertext, auditRecord, auditSignature []byte) *Transaction {
	tx := Transaction{
		ID:              nil,
		AttackerAddress: attackerAddress,
		ReportNonce:     nonce,
		EncryptedReport: ciphertext,
		AuditRecord:     auditRecord,
		AuditSignature:  auditSignature,
	}
	tx.SetId()
	return &tx
}

func (tx *Transaction) IsCoinBase() bool {
	return len(tx.Inputs) == 1 && len(tx.Inputs[0].ID) == 0 && tx.Inputs[0].Output == -1
}
