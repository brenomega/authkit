# AuthKit by Wavern

[English](README.md) | [Português (Brasil)](README-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

O AuthKit é um serviço de autenticação auto-hospedado para o primeiro lançamento de um SaaS em produção. Ele gerencia identidades, sessões, passkeys, TOTP e login social. Sua aplicação controla a interface, as organizações, as assinaturas e o acesso aos recursos de negócio.

[Comece com uma conta de teste](docs/GETTING_STARTED-ptBR.md) · [Leia os guias](docs/README-ptBR.md) · [Acesse o portal](https://brenomega.github.io/authkit/0.1.0/pt-br/)

## Escolha o fluxo do navegador

| Aplicação | Integração |
|---|---|
| Mesmo site | Use [sessões first-party](samples/first-party-same-site/README-ptBR.md) com token de acesso em memória e cookie HttpOnly de refresh protegido por CSRF. |
| Sites distintos | Use [Authorization Code com PKCE S256](samples/oauth-cross-site/README-ptBR.md) e confira a audiência e a classe do token no [servidor de recursos](samples/resource-server-spring/README-ptBR.md). |

O AuthKit aceita Google e provedores OIDC autorizados. Ele vincula identidades pelo emissor e pelo identificador do usuário. A coincidência de e-mail nunca autoriza a vinculação automática.

## Escopo de produção

A indicação de prontidão para produção da v0.1.0 vale para o primeiro lançamento de um SaaS novo no caminho de referência documentado, após aprovação dos [gates de release](docs/release/RELEASE_GATES-ptBR.md). Use versões de avaliação apenas em testes. A implantação suportada utiliza um host Linux, Caddy para TLS, um container AuthKit, PostgreSQL 17 e Redis 7 autenticado. Uma outbox durável envia e-mails por SMTP com TLS e deduplicação verificada ou por Resend.

Reserve janelas de manutenção. A versão exclui alta disponibilidade, migração ao vivo e capacidade além das cargas medidas. Consulte a [matriz de suporte](docs/reference/SUPPORT_MATRIX-ptBR.md), a [arquitetura](docs/architecture/SYSTEM_DESIGN-ptBR.md) e o [guia de operações](docs/OPERATIONS-ptBR.md).

## Verifique e contribua

[Instale e verifique os artefatos assinados](docs/INSTALL-ptBR.md) · [Contrato da API](docs/openapi.yaml) · [Modelo de segurança](docs/SECURITY_MODEL-ptBR.md) · [Versões](https://github.com/brenomega/authkit/releases)

Compile com Java 21 e Docker. Os testes usam containers reais de PostgreSQL e Redis.

```sh
./mvnw clean verify
```

[Contribua](CONTRIBUTING.md) · [Relate vulnerabilidades em privado](SECURITY.md) · [Suporte](SUPPORT.md) · [Licença Apache 2.0](LICENSE)
