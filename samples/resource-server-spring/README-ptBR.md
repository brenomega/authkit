# Servidor de recursos Spring

[English](README.md) | [Português (Brasil)](README-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

O exemplo independente valida tokens de acesso OAuth com o JWKS do emissor. Ele verifica a assinatura, o emissor e a audiência exatos, a validade e `token_use=oauth_access`. A aplicação exige `sample.read` para recursos protegidos. Tokens first-party e ID tokens são rejeitados. Revise o exemplo antes de adaptá-lo.

## Configure e execute

Siga a [instalação](../../docs/INSTALL-ptBR.md). Cadastre um cliente público com URI HTTPS exata de retorno e escopos `openid email profile sample.read`. Use o identificador retornado como audiência. Escolha os valores na configuração do operador, sem aceitar valores enviados em requisições.

```sh
export AUTHKIT_ISSUER=https://auth.example.test
export AUTHKIT_JWKS_URI="$AUTHKIT_ISSUER/.well-known/jwks.json"
export AUTHKIT_ACCEPTED_AUDIENCE=replace-with-registered-client-id
export AUTHKIT_ACCEPTED_TOKEN_USE=oauth_access
export SERVER_PORT=8081
cd samples/resource-server-spring
../../mvnw spring-boot:run
```

Conclua o [Authorization Code com PKCE](../oauth-cross-site/README-ptBR.md) e envie o token no cabeçalho Authorization para `GET /sample/me` e `GET /sample/protected`. Use TLS fora do loopback. Mantenha credenciais fora de logs e do histórico do shell. A aplicação controla as permissões sobre objetos. `tenant_id` identifica uma partição pessoal e `PLATFORM_ADMIN` administra apenas o AuthKit.

## Teste a fronteira

No diretório do exemplo, execute `../../mvnw test` para testar classe, emissor, audiência e escopo inválidos. Nimbus atualiza o JWKS ao encontrar uma chave desconhecida e a rejeita se continuar ausente. Para revogação imediata, siga o [guia do integrador](../../docs/INTEGRATOR-ptBR.md).
