# ICARUS
#### Projeto criado para aprofundar os estudos em blockchain.

Este é um projeto de blockchain local desenvolvimento em Go baseado em Ethereum, tem como objetivo auxiliar nos estudos relacionados a blockchain.

## 💻 Pré-requisitos

Antes de começar, certifique-se que possui todos os requisitos necessários para executar o projeto

- `< Go / v1.23.2 >`

## 🚀 Executando

Para executar o **icarus**, siga estas etapas:

Se na execução falhar por não conseguir baixar as dependencias automaticamente, execute o comando abaixo:

```
  go get < nome dependencia >
```

- Iniciar o blockchain

```
  go run main.go createblockchain
```

> [!IMPORTANT]
> Ao iniciar o blockchain, inicia-se junto o minerador, onde ficará printando no seu terminal todos os blocos minerados, isso torna seu terminal inutilizavel, para executar os demais comandos, deve-se abrir um novo terminal.

> [!NOTE]
> Ao iniciar o projeto, um servidor é iniciado junto com um endpoint RPC, onde nele será possível criar carteiras, fazer transações entre carteiras, listar carteiras existentes no blockchain e listar os blocos existentes no blockchain.

## 🤝 Contribuindo

Este projeto não aceita contribuições no momento.

## 📩 Contato

Em caso de dúvidas ou sugestões envie um email para: `pgmarsola@gmail.com`
