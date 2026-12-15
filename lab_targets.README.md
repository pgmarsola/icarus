# lab_targets.json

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
