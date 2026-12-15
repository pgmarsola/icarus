# ICARUS

#### Projeto criado para aprofundar os estudos em blockchain.

Este é um projeto de blockchain local desenvolvimento em Go baseado em Ethereum, tem como objetivo auxiliar nos estudos relacionados a blockchain.

## 💻 Pré-requisitos

Antes de começar, certifique-se que possui todos os requisitos necessários para executar o projeto

- `< Go / v1.27.5 >`

> [!NOTE]
> O `go.mod` já declara a versão exigida do toolchain (`go 1.27.5`). Se você tiver uma versão mais antiga do Go instalada, o próprio comando `go` baixa automaticamente o toolchain correto na primeira execução (não é necessário reinstalar o Go manualmente).

## 🚀 Executando

O **icarus** é uma aplicação com interface gráfica (GUI), construída com [Fyne](https://fyne.io/). Para executá-la, siga estas etapas:

Se na execução falhar por não conseguir baixar as dependências automaticamente, execute o comando abaixo:

```
  go mod tidy
```

- Iniciar a aplicação

```
  go run main.go
```

Isso abrirá uma janela com o botão **"Iniciar Blockchain"** (ou **"Continuar Blockchain"**, caso já exista uma base de dados local). Clique no botão para efetivamente inicializar a blockchain e o minerador.

> [!IMPORTANT]
> Ao clicar em iniciar, o minerador começa a rodar em segundo plano e ficará imprimindo logs de cada bloco minerado no terminal usado para iniciar a aplicação. A janela gráfica, porém, permanece responsiva — não é necessário abrir um novo terminal para usar o RPC.

> [!NOTE]
> Assim que o servidor RPC sobe, a própria janela exibe a URL do endpoint (ex.: `http://127.0.0.1:1122/rpc`) como um link clicável. Através dele é possível criar carteiras, fazer transações entre carteiras, listar carteiras existentes na blockchain e listar os blocos existentes na blockchain.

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

Este projeto não aceita contribuições no momento.

## 📩 Contato

Em caso de dúvidas ou sugestões envie um email para: `icaruschainproj@gmail.com`
