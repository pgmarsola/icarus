## O que muda e por quê

<!-- Descreva a mudança em poucas linhas. -->

## Checklist de segurança (obrigatório)

- [ ] **É simulação segura**: não adiciona exploit funcional, payload executável, ransomware real, evasão de detecção, persistência ou exfiltração reais (veja [CONTRIBUTING.md](../CONTRIBUTING.md)).
- [ ] **Não enfraquece o `guard`**: alvos externos continuam exigindo autorização e prova de propriedade; nada contorna limites, rate limit ou User-Agent.
- [ ] **Rede**: toda requisição passa por `target.get` / `target.postForm`.
- [ ] **Arquivos**: toda leitura de pasta alvo passa por `readFilesUnder`.
- [ ] **Sem segredos** reais, relatórios (`lab_reports/`), logs ou `lab_targets.json` no diff.
- [ ] Se toquei `structure/guard`, `structure/lab`, `structure/scenario` ou `.github/`, expliquei abaixo e incluí teste.

**Por que é seguro (uma frase):**

## Testes

- [ ] `go vet ./structure/... ./services/...`
- [ ] `go test -race ./structure/... ./services/...`
- [ ] Testes novos para o comportamento adicionado, incluindo o caso de recusa/limite
