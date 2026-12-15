package audit

import (
	"fmt"
	"strings"
	"time"
)

// This file turns audit entries into the text the GUI shows. It lives here,
// not in the GUI package, so it can be tested without a window.

// Stats counts entries by verification result and outcome. Only verified
// entries count towards Blocked: an unverified record's outcome is a claim.
type Stats struct {
	Total   int
	Valid   int
	Invalid int
	Blocked int
}

// Summarize counts entries.
func Summarize(entries []Entry) Stats {
	s := Stats{Total: len(entries)}
	for _, e := range entries {
		if !e.Valid() {
			s.Invalid++
			continue
		}
		s.Valid++
		if e.Record.Outcome == OutcomeBlocked {
			s.Blocked++
		}
	}
	return s
}

// String is the one-line status shown above the list.
func (s Stats) String() string {
	if s.Total == 0 {
		return "Nenhum registro de auditoria finalizado na chain ainda."
	}
	return fmt.Sprintf("%d registro(s): %d verificado(s), %d inválido(s), %d execução(ões) bloqueada(s) pela política.",
		s.Total, s.Valid, s.Invalid, s.Blocked)
}

func outcomeLabel(outcome string) string {
	switch outcome {
	case OutcomeCompleted:
		return "concluída"
	case OutcomeBlocked:
		return "BLOQUEADA"
	default:
		return outcome
	}
}

// formatTime shows an RFC 3339 timestamp in the operator's local time zone,
// falling back to the raw text if it does not parse.
func formatTime(raw string) string {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return t.Local().Format("02/01/2006 15:04:05")
}

func targetLabel(r *Record) string {
	if r.TargetHost != "" {
		return r.TargetKind + " " + r.TargetHost
	}
	return r.TargetKind
}

// Summary is the one-line list row for an entry.
func (e Entry) Summary() string {
	if !e.Valid() {
		return fmt.Sprintf("[INVÁLIDO] bloco %d · %v", e.BlockHeight, e.Err)
	}
	r := e.Record
	return fmt.Sprintf("%s · %s · %s · %s · aut: %s",
		formatTime(r.Time), outcomeLabel(r.Outcome), r.Profile, targetLabel(r), r.Authorization)
}

// Detail is the full multi-line description of an entry. For a failed entry it
// says so first and labels everything else as untrusted.
func (e Entry) Detail() string {
	var b strings.Builder

	r := e.Record
	if e.Valid() {
		b.WriteString("VERIFICAÇÃO: OK. Assinatura válida, chave coerente com o endereço, relatório correspondente.\n\n")
	} else {
		fmt.Fprintf(&b, "VERIFICAÇÃO FALHOU: %v\n", e.Err)
		b.WriteString("Este registro foi adulterado, está corrompido ou não foi gerado por uma identidade válida.\n")
		if e.Claimed == nil {
			fmt.Fprintf(&b, "\nBloco: %d\nTransação: %s\n", e.BlockHeight, e.TxID)
			return b.String()
		}
		b.WriteString("Os dados abaixo são apenas o que o registro AFIRMA e NÃO são confiáveis.\n\n")
		r = e.Claimed
	}

	fmt.Fprintf(&b, "Execução: %s\n", r.RunID)
	fmt.Fprintf(&b, "Data/hora: %s\n", formatTime(r.Time))
	fmt.Fprintf(&b, "Operador: %s\n", r.Operator)
	fmt.Fprintf(&b, "Atacante: %s\n", r.AttackerAddress)
	fmt.Fprintf(&b, "Perfil: %s\n", r.Profile)
	fmt.Fprintf(&b, "Alvo: %s\n", targetLabel(r))
	fmt.Fprintf(&b, "Autorização: %s\n", r.Authorization)
	fmt.Fprintf(&b, "Resultado: %s\n", outcomeLabel(r.Outcome))
	fmt.Fprintf(&b, "Técnicas: %s\n", strings.Join(r.Techniques, ", "))
	fmt.Fprintf(&b, "Hash do relatório (SHA-256): %s\n", r.ReportSHA256)
	fmt.Fprintf(&b, "Versão do Icarus: %s\n", r.ToolVersion)
	fmt.Fprintf(&b, "Bloco: %d\n", e.BlockHeight)
	fmt.Fprintf(&b, "Transação: %s\n", e.TxID)

	return b.String()
}
