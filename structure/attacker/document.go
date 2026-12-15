package attacker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const reportsDirName = "lab_reports"

// reportsDir returns (creating if needed) the project-local directory
// where human-readable scenario reports are written, so the operator can
// open them directly instead of only having the encrypted on-chain copy.
func reportsDir() (string, error) {
	if err := os.MkdirAll(reportsDirName, 0755); err != nil {
		return "", err
	}
	return reportsDirName, nil
}

// WriteMarkdownReport renders report as a Markdown document on disk and
// returns its path.
func WriteMarkdownReport(report Report) (string, error) {
	dir, err := reportsDir()
	if err != nil {
		return "", err
	}

	filename := fmt.Sprintf("%s-%d.md", sanitizeFilename(report.Profile), report.GeneratedAt.UnixNano())
	path := filepath.Join(dir, filename)

	var b strings.Builder
	fmt.Fprintf(&b, "# Relatorio de Cenario de Ataque\n\n")
	fmt.Fprintf(&b, "- **Perfil:** %s\n", report.Profile)
	fmt.Fprintf(&b, "- **Atacante (wallet):** %s\n", report.AttackerAddress)
	fmt.Fprintf(&b, "- **Alvo analisado:** %s\n", report.Target)
	fmt.Fprintf(&b, "- **Gerado em:** %s\n\n", report.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "## Etapas\n\n")

	successCount := 0
	for _, s := range report.Steps {
		status := "FALHOU"
		if s.Success {
			status = "SUCESSO"
			successCount++
		}
		fmt.Fprintf(&b, "### [%s] %s (%s)\n\n", status, s.TechniqueName, s.TechniqueID)
		fmt.Fprintf(&b, "%s\n\n", s.Detail)
		fmt.Fprintf(&b, "_Duração: %s_\n\n", s.FinishedAt.Sub(s.StartedAt))
	}

	fmt.Fprintf(&b, "## Resumo\n\n%d de %d técnica(s) tiveram sucesso contra o alvo analisado.\n", successCount, len(report.Steps))
	fmt.Fprintf(&b, "\nEste relatório também foi cifrado e registrado na blockchain "+
		"associada ao endereço do atacante, com uma chave de duas partes: "+
		"metade derivada da chave privada dessa wallet, metade mantida apenas "+
		"pela chain que o registrou. Nenhuma das duas partes sozinha é "+
		"suficiente para decifrá-lo — quem roubasse apenas a wallet do "+
		"atacante, sem também acesso à chain, não conseguiria abrir o "+
		"conteúdo.\n")

	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		return "", err
	}

	return path, nil
}

func sanitizeFilename(name string) string {
	replacer := strings.NewReplacer(" ", "-", "/", "-", "\\", "-", ":", "-")
	return strings.ToLower(replacer.Replace(name))
}
