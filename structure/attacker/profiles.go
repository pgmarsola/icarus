// Package attacker models attacker personas for the Icarus attack lab.
//
// Every persona is a static description mapped to public MITRE ATT&CK
// tactics/techniques (https://attack.mitre.org/). Personas only ever act
// against sandboxes created by the lab package (structure/lab) — a local
// mock login server and a generated fixture folder, both confined to this
// machine — never against a URL or path supplied by the operator directly.
package attacker

// Technique is a reference to a public MITRE ATT&CK technique ID.
type Technique struct {
	ID   string // e.g. "T1110"
	Name string
}

// Profile describes one attacker persona: which MITRE tactics/techniques
// it is modeled on, and a human-readable summary of how that kind of
// actor typically operates. The Profile's Name is used verbatim as the
// display name of any attacker created from it.
type Profile struct {
	ID         string
	Name       string
	Tactics    []string
	Techniques []Technique
	Summary    string
}

// Catalog returns the fixed set of personas available in the lab.
func Catalog() []Profile {
	return []Profile{
		{
			ID:      "credential-access-operator",
			Name:    "Credential Access Operator",
			Tactics: []string{"Credential Access"},
			Techniques: []Technique{
				{ID: "T1110", Name: "Brute Force"},
				{ID: "T1552", Name: "Unsecured Credentials"},
			},
			Summary: "Foca em obter credenciais válidas. Tenta senhas comuns " +
				"contra formulários de login (brute force / password " +
				"spraying) e vasculha arquivos de configuração, backups e " +
				"notas em busca de segredos deixados em texto plano.",
		},
		{
			ID:      "web-application-attacker",
			Name:    "Web Application Attacker",
			Tactics: []string{"Reconnaissance", "Initial Access"},
			Techniques: []Technique{
				{ID: "T1595", Name: "Active Scanning"},
				{ID: "T1190", Name: "Exploit Public-Facing Application"},
			},
			Summary: "Mapeia a superfície exposta de uma aplicação (endpoints, " +
				"formulários, versões de serviço) antes de tentar explorar " +
				"uma falha na aplicação voltada para a internet para obter " +
				"acesso inicial.",
		},
		{
			ID:      "insider-data-exfiltration",
			Name:    "Insider Data Exfiltration",
			Tactics: []string{"Discovery", "Collection", "Exfiltration"},
			Techniques: []Technique{
				{ID: "T1083", Name: "File and Directory Discovery"},
				{ID: "T1005", Name: "Data from Local System"},
			},
			Summary: "Já possui algum nível de acesso e usa esse acesso para " +
				"mapear o sistema de arquivos local, identificar dados " +
				"sensíveis e reunir esse material para retirada — o " +
				"comportamento clássico de uma ameaça interna.",
		},
		{
			ID:      "ransomware-operator",
			Name:    "Ransomware Operator",
			Tactics: []string{"Discovery", "Impact"},
			Techniques: []Technique{
				{ID: "T1083", Name: "File and Directory Discovery"},
				{ID: "T1486", Name: "Data Encrypted for Impact"},
			},
			Summary: "Varre o ambiente em busca de arquivos valiosos para " +
				"cifrar. Nesta simulação o operador apenas IDENTIFICA e " +
				"relata quais arquivos seriam alvo — nenhum arquivo real é " +
				"criptografado ou modificado.",
		},
		{
			ID:      "privilege-escalation-actor",
			Name:    "Privilege Escalation Actor",
			Tactics: []string{"Privilege Escalation"},
			Techniques: []Technique{
				{ID: "T1078", Name: "Valid Accounts"},
				{ID: "T1068", Name: "Exploitation for Privilege Escalation"},
			},
			Summary: "Parte de um acesso de baixo privilégio e procura por " +
				"contas válidas reaproveitadas ou marcadores de " +
				"configuração incorreta que permitiriam escalar para um " +
				"nível de acesso mais alto dentro do ambiente.",
		},
	}
}

// Find returns the profile with the given ID, if any.
func Find(id string) (Profile, bool) {
	for _, p := range Catalog() {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}
