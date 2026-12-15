## Icarus — blockchain local + laboratório de ataques (MITRE ATT&CK)

O Icarus é uma aplicação desktop (GUI em [Fyne](https://fyne.io/)) que combina duas partes:

1. Uma **blockchain local** (estilo Ethereum) com mineração, carteiras, validadores e um
   endpoint RPC para criar carteiras, transacionar e listar blocos.
2. Um **laboratório de ataques (Attack Lab)** que simula técnicas do MITRE ATT&CK contra
   ambientes controlados, e grava um relatório cifrado de cada execução na própria chain.

### Como iniciar

```
go run main.go
```

ou, usando o executável já compilado:

```
./icarus.exe
```

Clique em **"Iniciar Blockchain"** (ou **"Continuar Blockchain"**, se já existir uma base
local) para subir a chain, o minerador e o servidor RPC. A URL do RPC aparece na própria
janela como link (ex.: `http://127.0.0.1:1122/rpc`).

### Laboratório de Ataques

O painel **"Laboratório de Ataques (MITRE ATT&CK)"** permite:

1. **Selecionar um perfil de atacante** (Credential Access Operator, Web Application
   Attacker, Insider Data Exfiltration, Ransomware Operator, Privilege Escalation Actor —
   catálogo em `structure/attacker/profiles.go`) e criar um atacante com sua própria
   wallet na chain.
2. **Escolher o ambiente/alvo do exercício**:
   - **Sandbox sintético (gerado automaticamente)** — opção padrão. Cria uma pasta
     descartável com arquivos "sensíveis" fictícios (`structure/lab/sandbox.go`) e sobe um
     servidor de login simulado em loopback (`structure/lab/mockserver.go`). Nada fora
     dessa pasta/porta é tocado.
   - **Um alvo próprio, cadastrado em um arquivo `lab_targets.json`** — ver seção abaixo.
3. **Executar o cenário**: cada técnica do perfil roda contra o ambiente escolhido
   (`structure/scenario`), com feedback passo a passo no log da tela. Ao final, o
   relatório é serializado, cifrado com uma chave derivada da chave privada do próprio
   atacante (AES-256-GCM, `structure/attacker/report.go`) e registrado em um bloco da
   chain — só quem tem a wallet daquele atacante consegue decifrar o relatório depois.
   Uma cópia também é salva localmente (Markdown, `structure/attacker/document.go`, pasta
   `lab_reports/`).

O laboratório **nunca aceita** um caminho ou URL digitado livremente na hora da execução:
o único alvo "customizado" possível é o que já está listado no `lab_targets.json`
selecionado, revisável antes de rodar.

### Selecionando qual `lab_targets.json` usar

Esta é a mudança feita nesta sessão. Antes, o app só lia um `lab_targets.json` fixo na
raiz do projeto. Agora é possível trocar de arquivo pela própria interface:

- **"Selecionar lab_targets.json..."** abre um seletor de arquivos para escolher
  qualquer `.json` no formato esperado (ver `lab_targets.README.md`, gerado
  automaticamente na primeira execução ao lado do arquivo). Ao escolher um arquivo, a
  lista de alvos configurados é recarregada a partir dele.
- **"Usar padrão"** volta a usar `lab_targets.json` na raiz do projeto.
- **"Recarregar Alvos Configurados"** relê o arquivo atualmente selecionado (útil depois
  de editá-lo manualmente).
- A label acima dos botões sempre mostra qual arquivo está em uso no momento.

**Se nenhum arquivo for selecionado** (ou o selecionado não tiver alvos válidos), a opção
de ambiente permanece em **"Sandbox sintético (gerado automaticamente)"**, que é o valor
padrão do seletor de ambiente — ou seja, o laboratório funciona normalmente com um
ambiente sintético local sem exigir nenhuma configuração prévia.

Suporte técnico dessa troca de arquivo:

- `structure/lab/targets.go`: `lab.ConfigPath()` agora reflete o arquivo atualmente
  selecionado (variável interna, não mais uma constante fixa); `lab.SetConfigPath(path)`
  troca esse arquivo (`""` restaura o padrão); `lab.LoadConfiguredTargets()` sempre lê do
  caminho atual.
- `main.go`: o painel do laboratório ganhou os botões de seleção/reset de arquivo e passou
  a receber a janela (`fyne.Window`) para poder abrir o diálogo nativo de arquivos
  (`fyne.io/fyne/v2/dialog`).

Formato esperado do `lab_targets.json` (lista de objetos), reforçado por
`lab_targets.README.md`:

```json
[
  {"name": "Minha aplicação local", "kind": "url", "path": "http://localhost:8080/login"},
  {"name": "Pasta de documentos do projeto X", "kind": "folder", "path": "C:/Users/voce/Documents/projeto-x"}
]
```

- `kind: "folder"` → varredura somente-leitura (descoberta de arquivos, busca por
  credenciais em texto plano, identificação de arquivos-alvo de um ataque de ransomware
  simulado). Nenhum arquivo é criado, alterado, movido ou criptografado.
- `kind: "url"` → um pequeno conjunto de credenciais comuns é testado contra o endpoint
  (usuário fixo `admin`), além de uma checagem simples de disponibilidade.
- Pastas que apontem para a raiz do sistema de arquivos (ex.: `C:/` ou `/`) são
  rejeitadas.

> **Importante:** só cadastre em `lab_targets.json` documentos, pastas ou aplicações que
> você mesmo possui ou está formalmente autorizado a testar.

### Build do executável

```
go build -o icarus.exe .
```

O binário gerado inclui a GUI (Fyne) e não depende de um terminal aberto para funcionar;
os logs da mineração continuam sendo impressos no terminal usado para iniciar o processo,
mas a janela permanece responsiva.
