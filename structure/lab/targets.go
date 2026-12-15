package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"icarus/structure/guard"
	"icarus/structure/scenario"
)

// TargetKind distinguishes the two kinds of asset an operator can
// register in the configured-targets file.
type TargetKind string

const (
	// TargetKindFolder points at a local folder: the lab runs read-only
	// discovery / plaintext-credential-hunting / ransomware-impact-dry-run
	// techniques against it. No file is ever written, moved or encrypted.
	TargetKindFolder TargetKind = "folder"
	// TargetKindURL points at an HTTP(S) endpoint the operator runs
	// themselves: the lab runs a small built-in wordlist against it
	// (credential-access simulation) and a basic availability check.
	TargetKindURL TargetKind = "url"
)

// ConfiguredTarget is one entry the operator added to their own
// lab_targets.json — a document, folder or application they own and want
// to assess, as opposed to the auto-generated synthetic sandbox.
type ConfiguredTarget struct {
	Name string     `json:"name"`
	Kind TargetKind `json:"kind"`
	Path string     `json:"path"`

	// IAmAuthorized and AuthorizationToken are only required for "url"
	// targets that are NOT on loopback/private networks. The operator must
	// state they are authorized and prove control of the host by publishing
	// AuthorizationToken (see package guard).
	IAmAuthorized      bool   `json:"i_am_authorized,omitempty"`
	AuthorizationToken string `json:"authorization_token,omitempty"`
}

const targetsFileName = "lab_targets.json"
const targetsReadmeName = "lab_targets.README.md"

// configPath is the operator-editable target list currently in use. It
// defaults to targetsFileName at the project root, but the operator can
// point it at a different file of their own (see SetConfigPath) — for
// example one used by another project, or a variant list kept elsewhere.
var configPath = targetsFileName

// ConfigPath returns the path of the operator-editable target list
// currently in use.
func ConfigPath() string {
	return configPath
}

// SetConfigPath changes which lab_targets.json file LoadConfiguredTargets
// reads from. Passing an empty string resets it to the default
// (targetsFileName at the project root). It does not create or validate
// the file — that happens on the next LoadConfiguredTargets call.
func SetConfigPath(path string) {
	if path == "" {
		configPath = targetsFileName
		return
	}
	configPath = path
}

// LoadConfiguredTargets reads the operator's own list of assets to test
// from the currently configured path (see ConfigPath/SetConfigPath). On
// first use (file missing) it creates an empty list plus a README
// explaining the format, and returns an empty slice rather than an error.
// If the operator never selects or creates a lab_targets.json, this list
// stays empty and the lab falls back to the synthetic sandbox.
func LoadConfiguredTargets() ([]ConfiguredTarget, error) {
	path := ConfigPath()

	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, bootstrapConfig(path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var targets []ConfiguredTarget
	if err := json.Unmarshal(data, &targets); err != nil {
		return nil, fmt.Errorf("lab: %s is not valid JSON: %w", path, err)
	}

	return targets, nil
}

func bootstrapConfig(path string) error {
	data, err := json.MarshalIndent([]ConfiguredTarget{}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}

	readmePath := filepath.Join(filepath.Dir(path), targetsReadmeName)
	return os.WriteFile(readmePath, []byte(targetsReadme), 0644)
}

const targetsReadme = `# lab_targets.json

Liste aqui SOMENTE documentos, pastas ou aplicações que você mesmo possui
ou está formalmente autorizado a testar. Este arquivo fica no projeto de
propósito, para que a lista de alvos seja explícita, revisável e
versionável — o laboratório nunca aceita uma URL ou caminho digitado
livremente na hora da execução.

Formato (lista JSON de objetos):

[
  {"name": "Minha aplicação local", "kind": "url", "path": "http://localhost:8080/login"},
  {"name": "Pasta de documentos do projeto X", "kind": "folder", "path": "C:/Users/voce/Documents/projeto-x"}
]

- kind "folder": varredura somente-leitura (descoberta de arquivos, busca
  por credenciais em texto plano, identificação de arquivos que seriam
  alvo de um ataque de ransomware). Nenhum arquivo é criado, alterado,
  movido ou criptografado.
- kind "url": um pequeno conjunto de credenciais comuns é testado contra
  o endpoint informado (usuário fixo "admin"), além de uma checagem
  simples de disponibilidade. Aponte apenas para uma aplicação sua.

URLs em localhost, 127.0.0.1 e redes privadas (10.x, 172.16-31.x,
192.168.x, *.local, *.test) são aceitas direto. QUALQUER OUTRO host é
recusado, a menos que você:

  1. gere um token secreto (mín. 16 caracteres), ex.: openssl rand -hex 16
  2. publique-o no host, de um destes jeitos:
       a) arquivo  https://SEU-HOST/.well-known/icarus-authorization
          contendo o token em uma linha
       b) registro DNS TXT  _icarus-authorization.SEU-HOST  com o valor
          icarus-authorization=<token>
  3. declare no alvo:
     {"name": "Meu site", "kind": "url", "path": "https://SEU-HOST/login",
      "i_am_authorized": true, "authorization_token": "<token>"}

Apenas quem controla o host consegue fazer (2). Sem isso, o Icarus não
envia nenhuma requisição ao alvo.

Pastas que apontem para a raiz do sistema de arquivos (ex: "C:/" ou "/")
são rejeitadas por segurança.
`

// ToScenarioTarget validates the configured entry and turns it into a
// scenario.Target. Folder targets must exist, be a directory, and not be
// a filesystem root (a guard against accidentally scanning an entire
// drive). URL targets must parse as http(s).
func (ct ConfiguredTarget) ToScenarioTarget() (scenario.Target, error) {
	switch ct.Kind {
	case TargetKindFolder:
		return folderTarget(ct.Path)
	case TargetKindURL:
		return urlTarget(ct)
	default:
		return scenario.Target{}, fmt.Errorf("lab: unknown target kind %q for %q", ct.Kind, ct.Name)
	}
}

func folderTarget(path string) (scenario.Target, error) {
	info, err := os.Stat(path)
	if err != nil {
		return scenario.Target{}, fmt.Errorf("lab: configured folder %q: %w", path, err)
	}
	if !info.IsDir() {
		return scenario.Target{}, fmt.Errorf("lab: configured path %q is not a folder", path)
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return scenario.Target{}, err
	}
	if filepath.Dir(abs) == abs {
		return scenario.Target{}, fmt.Errorf("lab: refusing to scan a filesystem root (%q); configure a specific subfolder", abs)
	}

	return scenario.Target{SandboxDir: abs}, nil
}

func urlTarget(ct ConfiguredTarget) (scenario.Target, error) {
	rawURL := ct.Path
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return scenario.Target{}, fmt.Errorf("lab: configured url %q is not a valid http(s) URL", rawURL)
	}

	// Safety gate: local/private hosts pass; anything else needs an explicit
	// statement of authorization plus proof the operator controls the host.
	method, err := guard.Authorize(context.Background(), rawURL, ct.AuthorizationToken, ct.IAmAuthorized)
	if err != nil {
		return scenario.Target{}, fmt.Errorf("lab: %w", err)
	}

	target := scenario.Target{
		LoginURL:          rawURL,
		AuthorizationNote: string(method),
	}
	if method != guard.MethodLocal {
		target.ExternalAuthorized = true
		target.RequestDelay = guard.ExternalRequestDelay
	}
	return target, nil
}
