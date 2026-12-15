# Política de Segurança

## Uso autorizado

O Icarus **simula** comportamento de atacantes (mapeado ao MITRE ATT&CK) para que
equipes testem e fortaleçam **os próprios** sistemas. Use-o somente contra ativos
que você possui ou para os quais tem **autorização formal e escrita**. Testar
sistemas de terceiros sem autorização é crime em praticamente todas as jurisdições
(no Brasil, por exemplo, Lei 12.737/2012 e art. 154-A do Código Penal).

## Salvaguardas embutidas

- Alvos locais/privados (loopback, RFC1918, `.local`, `.test`) são permitidos por padrão.
- Qualquer outro host é **recusado** a menos que o operador declare
  `"i_am_authorized": true` **e** prove controle do host publicando um token em
  `/.well-known/icarus-authorization` ou em um registro DNS TXT
  `_icarus-authorization.<host>` (ver `lab_targets.README.md`).
- Limite de 60 requisições por execução, intervalo entre requisições a hosts
  externos, sem seguir redirecionamentos, wordlist pequena e fixa.
- Todo tráfego usa o User-Agent `Icarus-Simulator/...`, para que defensores
  reconheçam e filtrem.
- As técnicas são simulações: nada é criptografado, alterado ou executado no alvo.
- **Trilha de auditoria:** cada execução grava na chain, junto ao relatório cifrado, um
  registro **legível e assinado** com a identidade do atacante: quem executou
  (usuário@máquina), qual perfil, tipo de alvo, host (sem caminho, query ou
  credenciais), método de autorização (`local`, `well-known`, `dns-txt`, `none`),
  técnicas, resultado (`completed` ou `blocked`), versão da ferramenta e o hash do
  relatório. Execuções **recusadas** pela política também são registradas. O registro
  nunca contém tokens, senhas nem caminhos de arquivos. Adulterar qualquer campo, ou
  trocar o relatório associado, invalida a assinatura. A aba **Auditoria** da GUI
  (e `audit.Entries`) lista os registros, reverifica cada um e marca os adulterados
  como inválidos.
  Como a chain é local, o registro é evidência para o operador e para quem audita a
  máquina; não é um serviço central.

Essas travas reduzem uso indevido acidental e dificultam o uso casual; não
substituem a responsabilidade do operador.

## Reportando uma vulnerabilidade

Se encontrar uma falha no Icarus (por exemplo, uma forma de burlar as salvaguardas
acima), **não abra uma issue pública**. Envie os detalhes por e-mail para
`icaruschainproj@gmail.com` com o assunto `[SECURITY] Icarus`. Respondemos em até 7 dias
e damos crédito a quem reportar, se desejado.

## O que o projeto não aceitará

Exploits funcionais contra software real, payloads maliciosos executáveis,
ransomware/criptografia real de dados, técnicas de evasão de detecção ou
persistência real. Contribuições devem manter o caráter de **simulação segura**.
