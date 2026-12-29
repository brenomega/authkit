# Exemplo OAuth/OIDC entre sites

[English](README.md) | [Português (Brasil)](README-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Registre um cliente público com a URI HTTPS exata de retorno da página e os escopos `openid email profile sample.read offline_access`. Aprove `offline_access` na interface de autorização para receber um refresh token. Configure `window.AUTHKIT_ISSUER`, `window.AUTHKIT_CLIENT_ID` e `window.RESOURCE_URL` antes de carregar `app.js`.

O exemplo demonstra Authorization Code com PKCE S256, `state` e `nonce` imprevisíveis e com validade curta, limpeza imediata da URL, tokens de acesso, identidade e refresh apenas em memória, rotação de refresh, consulta ao recurso, revogação e tratamento de erros. Apenas os dados temporários do PKCE ficam em `sessionStorage` para sobreviver ao redirecionamento. O cliente os remove antes da troca de código.

A versão ESM fixada do JOSE 6.1.0 verifica o ID token antes do uso. A validação cobre assinatura RS256 pelo JWKS do emissor, emissor e audiência exatos, validade, campos obrigatórios, `kid` presente, `token_use=id_token` e nonce. Para um `kid` desconhecido, o resolvedor consulta novamente o JWKS e rejeita a chave se continuar ausente. Erros de emissor, audiência, expiração, nonce, algoritmo ou chave interrompem o callback. Em produção, revise, fixe e hospede a dependência localmente.

Use o [servidor de recursos](../resource-server-spring/README-ptBR.md). Ele valida assinatura, emissor, audiência, validade e `token_use=oauth_access` de forma independente. Nimbus atualiza o JWKS quando encontra um `kid` desconhecido e rejeita a chave se continuar ausente. O exemplo não fornece interface de produção, identidade visual, armazenamento de segredo de cliente ou biblioteca de componentes.
