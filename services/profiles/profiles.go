// Package profiles serves a small read-only HTML page (GET /profiles)
// listing every attacker persona available in the attack lab — its MITRE
// ATT&CK tactics/techniques and a plain-language summary of what it does —
// so an operator can see what's available without opening the GUI.
package profiles

import (
	"html/template"
	"net/http"

	"icarus/structure/attacker"
)

var pageTemplate = template.Must(template.New("profiles").Parse(profilesHTML))

// HandleProfilesPage renders the static catalog of attacker personas.
func HandleProfilesPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pageTemplate.Execute(w, attacker.Catalog())
}

const profilesHTML = `<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<title>Icarus — Perfis de Atacantes</title>
<style>
  body { font-family: -apple-system, Segoe UI, Arial, sans-serif; background: #0b0d12; color: #e6e6e6; margin: 0; padding: 24px; }
  h1 { font-size: 18px; font-weight: 600; margin-bottom: 4px; }
  #status { color: #8a8f98; font-size: 13px; margin-bottom: 20px; }
  .card { background: #12151c; border: 1px solid #1e2127; border-radius: 8px; padding: 16px 18px; margin-bottom: 14px; }
  .card h2 { font-size: 15px; margin: 0 0 8px; }
  .tactics span { display: inline-block; background: #1e2127; color: #8a8f98; font-size: 11px; padding: 2px 9px; border-radius: 999px; margin: 0 6px 8px 0; }
  .summary { font-size: 13px; line-height: 1.55; margin: 4px 0 10px; }
  .techniques { font-size: 12px; color: #c7cad1; line-height: 1.8; }
  .technique-id { font-family: ui-monospace, Consolas, monospace; color: #8fd3ff; margin-right: 6px; }
  .technique { display: block; }
</style>
</head>
<body>
  <h1>Icarus — Laboratório de Ataques</h1>
  <div id="status">Perfis de atacante disponíveis (MITRE ATT&CK) e o que cada um faz.</div>
  {{range .}}
  <div class="card">
    <h2>{{.Name}}</h2>
    <div class="tactics">{{range .Tactics}}<span>{{.}}</span>{{end}}</div>
    <div class="summary">{{.Summary}}</div>
    <div class="techniques">{{range .Techniques}}<span class="technique"><span class="technique-id">{{.ID}}</span>{{.Name}}</span>{{end}}</div>
  </div>
  {{end}}
</body>
</html>`
