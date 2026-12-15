# Contribuindo com o Icarus

Obrigado pelo interesse! O Icarus é uma ferramenta de **simulação** de ataques para
que equipes testem os próprios sistemas. Por isso, além de qualidade de código, toda
contribuição precisa respeitar uma política de segurança. Leia-a antes de começar.

## Política de capacidade (o que o Icarus faz e não faz)

O projeto é aberto e continuará aberto. A proteção contra mau uso vem de **limitar o
que a ferramenta consegue fazer**, não de esconder o código. Por isso:

### O Icarus faz
- **Simula** técnicas MITRE ATT&CK contra **alvos locais ou comprovadamente do operador**.
- Registra o que foi tentado em relatórios cifrados e assinados, gravados na chain.
- Usa wordlists pequenas e fixas, poucas requisições e tráfego identificável
  (`User-Agent: Icarus-Simulator/...`).

### O Icarus nunca terá (PRs com isso serão recusadas)
- Exploits funcionais contra software real (CVEs, shellcode, ROP chains, etc.).
- Payloads maliciosos executáveis, loaders, droppers ou web shells.
- Ransomware real: nenhuma técnica pode criptografar, apagar ou alterar dados do alvo.
  A técnica T1486 apenas **lista** o que seria afetado.
- Evasão de detecção: ofuscação de tráfego, bypass de EDR/antivírus, disfarce de
  User-Agent, rotação de IP/proxy para esconder a origem.
- Persistência real, movimento lateral real, exfiltração real de dados.
- Wordlists grandes, dicionários de credenciais vazadas ou *credential stuffing* em escala.
- Paralelismo agressivo ou qualquer coisa que funcione como DoS.
- Alvos escolhidos de forma livre em tempo de execução, ou qualquer forma de contornar,
  enfraquecer ou tornar opcional o pacote `structure/guard`.

### Em caso de dúvida
Abra uma issue **antes** de escrever código, descrevendo a técnica e como ela continua
sendo uma simulação segura.

## Regras para mudanças que tocam as salvaguardas

Os caminhos abaixo são sensíveis e exigem revisão do mantenedor (veja `CODEOWNERS`):

- `structure/guard/`: política de alvos, limites e prova de propriedade.
- `structure/lab/` e `structure/scenario/`: criação de alvos e execução das técnicas.
- `.github/`: pipelines e dependências (cadeia de suprimentos).

Mudanças aí precisam de **testes** que mostrem que a salvaguarda continua valendo, por
exemplo: um alvo externo sem autorização continua sendo recusado antes de qualquer
requisição.

## Como adicionar uma nova técnica

1. Verifique que ela cabe na política acima e que existe um ID MITRE ATT&CK.
2. Implemente o runner em `structure/scenario/` seguindo as existentes. Toda requisição
   de rede passa por `target.get` / `target.postForm`, nunca por `http.Get` direto.
3. Toda leitura de arquivo passa por `readFilesUnder`, que confina a leitura à pasta alvo.
4. Registre a técnica no mapa `runners` e, se couber, em um perfil em `structure/attacker/`.
5. Escreva testes, incluindo o caso de recusa/limite.
6. Diga na PR, em uma frase, **por que é seguro**.

## Ambiente de desenvolvimento

Requisitos: Go (versão do `go.mod`) e, para a GUI, as dependências do [Fyne](https://docs.fyne.io/started/).

```
go vet ./structure/... ./services/...
go test -race ./structure/... ./services/...
gofmt -l structure services
go build .
```

Sem GUI (CI): o `main.go` é o único arquivo que depende do Fyne.

O CI roda ainda `govulncheck`, `gosec` e `gitleaks`. Antes de abrir a PR, rode ao menos
`go vet` e os testes. Se uma regra do `gosec` for um falso positivo ou intencional,
use `#nosec` **com justificativa** na mesma linha ou acima.

## Segredos e dados

- Nunca commite chaves, tokens, relatórios (`lab_reports/`), logs nem `lab_targets.json`.
- Credenciais usadas como fixture devem ser **claramente falsas** e ficar nos arquivos já
  liberados em `.gitleaks.toml`.

## Pull requests

- Uma mudança por PR, com descrição objetiva e o checklist do template preenchido.
- Os checks do CI precisam estar verdes.
- Commits claros, no imperativo (ex.: `Add rate limit to external targets`).
- Ao contribuir, você concorda em licenciar sua contribuição sob a
  [Apache License 2.0](LICENSE), a licença do projeto.

## Vulnerabilidades

**Não abra issue pública.** Siga o [SECURITY.md](SECURITY.md).

## Conduta

Este projeto segue o [Código de Conduta](CODE_OF_CONDUCT.md).
