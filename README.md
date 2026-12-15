# ICARUS

#### Simulador de ataques sobre uma blockchain local, para estudo e para testar defesas.

O Icarus é um projeto em Go, baseado em Ethereum, que combina duas coisas:

- uma **blockchain local** (carteiras, transações, mineração, explorador de blocos em tempo real);
- um **laboratório de ataque**: personas de atacantes mapeadas ao [MITRE ATT&CK](https://attack.mitre.org/) executam técnicas **simuladas** contra um ambiente descartável (ou contra um alvo seu, cadastrado explicitamente) e geram um relatório cifrado, registrado na própria chain.

Nada é explorado de verdade: as técnicas são simulações seguras (veja a seção *Uso responsável*, mais abaixo).

## 💻 Pré-requisitos

- **Go 1.27.5** ou superior. O `go.mod` declara a versão exigida; se a sua for mais antiga, o próprio comando `go` baixa o toolchain correto na primeira execução.
- **Um compilador C (cgo)**, porque a interface gráfica usa o [Fyne](https://fyne.io/):

| Sistema | O que instalar |
|---|---|
| **Windows** | GCC, por exemplo via [MSYS2](https://www.msys2.org/) (`pacman -S mingw-w64-ucrt-x86_64-gcc`) ou [TDM-GCC](https://jmeubank.github.io/tdm-gcc/), com o `gcc` no `PATH` |
| **macOS** | Xcode Command Line Tools: `xcode-select --install` |
| **Linux (Debian/Ubuntu)** | `sudo apt-get install gcc libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev` |

> [!NOTE]
> A primeira compilação do Fyne demora vários minutos, porque o cgo compila as dependências gráficas. As seguintes usam cache e são rápidas.

## 🚀 Executando

1. Clone o repositório e **entre na pasta do projeto**:

```
  git clone https://github.com/pgmarsola/icarus.git
  cd icarus
```

2. Baixe as dependências (necessário só se a execução reclamar de pacotes faltando):

```
  go mod tidy
```

3. Inicie a aplicação:

```
  go run .
```

> [!IMPORTANT]
> Execute sempre **a partir da raiz do projeto**. O app lê `assets/.md/doc.md` e cria `lab_targets.json` e `lab_reports/` relativos à pasta atual; rodando de outro lugar, a documentação da janela não aparece e esses arquivos são criados no lugar errado.

Para gerar um executável em vez de usar `go run`, rode `go build -o icarus .` e execute-o também a partir da raiz do projeto.

### 1. Blockchain

Abre-se uma janela com o botão **"Iniciar Blockchain"** (ou **"Continuar Blockchain"**, se já existir uma base local). Clique nele para inicializar a chain e o minerador.

> [!IMPORTANT]
> Ao iniciar, o minerador roda em segundo plano e imprime no terminal um log a cada bloco minerado (um bloco a cada ~30 s). A janela continua responsiva; não é preciso abrir outro terminal.

Quando o servidor sobe (somente em `127.0.0.1:1122`, ou seja, acessível apenas da sua máquina), a janela mostra links clicáveis:

- `http://127.0.0.1:1122/explorer`: blocos em tempo real;
- `http://127.0.0.1:1122/profiles`: perfis de atacantes;
- `http://127.0.0.1:1122/rpc`: endpoint RPC (criar carteiras, transações, listar carteiras e blocos).

### 2. Laboratório de ataque

Com a blockchain em execução, use o painel **Laboratório de Ataques (MITRE ATT&CK)** da janela:

1. Escolha um **perfil de atacante** (veja o resumo e as técnicas MITRE que ele usa) e clique em **Criar Atacante**. Isso cria uma carteira própria para ele.
2. Escolha o alvo na lista e clique em **Gerar Ambiente**:
   - **Sandbox sintético (automático)**, o padrão: o Icarus gera uma pasta descartável com arquivos de exemplo e um servidor de login fraco de propósito, **somente em loopback** (`127.0.0.1`). Não precisa configurar nada.
   - **Um alvo seu**, cadastrado em `lab_targets.json` (veja abaixo).
3. Clique em **Executar Cenário**. Cada técnica aparece no log da janela, com sucesso ou falha.
4. Ao terminar, o relatório é salvo de duas formas:
   - em Markdown legível, na pasta `lab_reports/`;
   - **cifrado** e registrado como transação na chain. A chave combina a chave do atacante com uma parte guardada só pela chain: ter apenas uma das duas não basta para decifrar.

### 3. Testando um alvo seu

Os alvos ficam em `lab_targets.json`, criado vazio (`[]`) na primeira execução, junto com o `lab_targets.README.md` explicando o formato. O Icarus nunca aceita uma URL ou caminho digitado na hora; tudo precisa estar nesse arquivo, e você pode escolher outro arquivo com **Selecionar arquivo...**.

- **Pasta local** (`"kind": "folder"`): varredura somente leitura. Nada é criado, alterado ou criptografado, e links simbólicos que apontem para fora da pasta não são seguidos.
- **URL em rede local/privada** (`localhost`, `127.0.0.1`, `10.x`, `172.16-31.x`, `192.168.x`, `*.local`, `*.test`): aceita direto.
- **URL fora da rede local**: **recusada**, a menos que você declare `"i_am_authorized": true` e prove que controla o host, publicando um token secreto em `/.well-known/icarus-authorization` ou em um registro DNS TXT. Sem isso, nenhuma requisição é enviada. O passo a passo está no `lab_targets.README.md`.

Mesmo quando autorizado, o Icarus limita a 60 requisições por execução, espaça as requisições a hosts externos, não segue redirecionamentos e se identifica com o User-Agent `Icarus-Simulator`.

### 4. Auditoria

Toda execução, inclusive as **recusadas** pela política de segurança, grava na chain um registro **legível e assinado**: quem executou, perfil, tipo e host do alvo (nunca caminho, credenciais ou token), como foi autorizado, resultado e hash do relatório.

Abra a aba **Auditoria** da janela para vê-los. Cada registro é verificado de novo ao ser listado, e um registro adulterado aparece como **[INVÁLIDO]**, com os dados marcados como não confiáveis. Com a chain em execução, o registro aparece depois de alguns blocos de confirmação.

### Onde ficam os dados

| O quê | Onde |
|---|---|
| Blockchain, carteiras, atacantes, chaves, sandboxes | `~/.tmp/` (na pasta do seu usuário) |
| Relatórios em Markdown | `lab_reports/` (na pasta do projeto) |
| Lista de alvos | `lab_targets.json` (na pasta do projeto) |

Os relatórios podem conter nomes de alvos e achados, por isso `lab_reports/` e `lab_targets.json` estão no `.gitignore`. Para recomeçar do zero, feche o app e apague `~/.tmp/`.

### Testes

```
  go vet ./structure/... ./services/...
  go test ./structure/... ./services/...
```

A GUI (`main.go`) é a única parte que exige cgo; os demais pacotes são testáveis sem compilador C.

## 🛡️ Uso responsável

O Icarus simula ataques para que você teste **seus próprios** sistemas. Use apenas
em ativos seus ou com autorização formal por escrito. Alvos fora de rede local/privada
só funcionam se você provar controle do host (veja `lab_targets.README.md`). Detalhes e
como reportar vulnerabilidades em [SECURITY.md](SECURITY.md).

## 📄 Licença

Distribuído sob a licença [Apache 2.0](LICENSE) (veja também o [NOTICE](NOTICE)). Ela
permite uso, modificação e redistribuição, inclusive comercial, e inclui concessão
expressa de patentes. A licença não autoriza testar sistemas de terceiros: a
responsabilidade pelo uso legal é de quem executa a ferramenta (veja *Uso responsável*).

## 🤝 Contribuindo

Contribuições são bem-vindas, desde que mantenham o Icarus como uma **simulação segura**.
Leia o [CONTRIBUTING.md](CONTRIBUTING.md) (inclui a política do que o projeto faz e nunca fará)
e o [Código de Conduta](CODE_OF_CONDUCT.md). Para vulnerabilidades, siga o [SECURITY.md](SECURITY.md).

## 📩 Contato

Em caso de dúvidas ou sugestões envie um email para: `icaruschainproj@gmail.com`
