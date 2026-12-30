# Procedimento do candidato à release

[English](RELEASING.md) | [Português (Brasil)](RELEASING-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

O repositório identifica `0.1.0` como candidato para validação dos gates. O build candidato fornece evidência para auditoria. A publicação requer autorização do mantenedor.

1. Registre branch, HEAD, status completo e checksum do patch. Se a árvore estiver dirty, identifique-a como candidato de árvore e não atribua as mudanças apenas ao HEAD.
2. Mantenha revision/changelist, changelog, OpenAPI, docs, labels OCI e manifesto de evidência coerentes.
3. Execute `testing/release/build-candidate-evidence.sh` para build/testes, sample, inspeção JAR/contexto/imagem, SBOM/checksums e inventário honesto de scanners.
4. Execute dependências reais PostgreSQL 17/Redis 7, fresh install/bootstrap/fluxos manuais, restore, falhas e soak de quatro horas.
5. Rode scans bloqueantes de dependência, código estático, secrets, IaC, container e supply chain na árvore/digest exatos.
6. Gere manifesto OCI `linux/amd64` e `linux/arm64`, SBOM/checksums e provenance. Assinatura do digest usa identidade controlada pelo mantenedor; automação local não publica.
7. Reavalie os 16 gates em `docs/release/RELEASE_GATES-ptBR.md`; indisponibilidade permanece `NÃO COMPROVADO`.
8. Feche o Gate 16 diretamente quando o candidate congelado tiver zero P0/P1 GA ativo e todos os acceptance criteria correspondentes estiverem comprovados. Somente o mantenedor autoriza versão final, tag, publicação, promoção ou release.

CI só é evidência quando executado no mesmo commit/árvore congelado. Runs históricos, mocks e tags locais mutáveis não satisfazem gates.

## Artefatos para o operador e verificação

Execute `testing/release/build-candidate-evidence.sh --multiarch --require-scans`. O diretório `operator-assets` contém o pacote-fonte, o JAR, os SBOMs CycloneDX, `release.json` e `checksums.sha256` esperados pelo [guia de instalação](INSTALL-ptBR.md). Confira as duas plataformas no índice OCI exportado e registre o digest verificado no registry quando a distribuição for autorizada.

Para uma distribuição autorizada, use um commit aprovado e limpo. Publique atestações de proveniência do repositório oficial para o manifesto de checksums, o pacote-fonte, o JAR e o digest exato do índice OCI. Vincule as atestações à referência da versão e ao commit de origem. Execute os comandos de verificação do guia de instalação em um download limpo antes de contabilizar a prova do operador.

Uma tag autorizada `v0.1.0-rc.N` executa o [workflow do candidato](../.github/workflows/release-candidate.yml) no repositório oficial. Ele compila a partir da tag, verifica o digest do índice no registry, publica as atestações e disponibiliza os artefatos do operador em uma pré-release em rascunho. Baixe os artefatos do rascunho e verifique tag, commit, checksums e atestações antes de tornar a pré-release visível. Marque o candidato publicado como pré-release e mantenha-o fora da seleção de release mais recente.


## Promoção do conteúdo aprovado

O workflow de preparação usa a branch `release/authkit-v0.1.0-final` para construir a versão interna 0.1.0. A tag de avaliação identifica o commit e a pré-release contém os seis artefatos. O registro usa a etiqueta `0.1.0-audit.2`. Execute as verificações da [instalação](INSTALL-ptBR.md) e preserve a identidade completa antes da auditoria.

Somente após GO independente e autorização do mantenedor, confirme o commit, a árvore, os checksums e o digest. Promova os mesmos bytes para a tag final, sem recompilar. Verifique o índice e os downloads anônimos antes de divulgar a versão. Em caso de divergência, interrompa a divulgação, preserve as provas e notifique o mantenedor. Para uma falha de segurança, use o [canal privado](../SECURITY.md). Uma reversão de esquema exige restore dos snapshots compatíveis.
