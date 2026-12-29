# Sua primeira sessão no AuthKit

[English](GETTING_STARTED.md) | [Português (Brasil)](GETTING_STARTED-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Use um host Linux descartável e uma conta sintética. Você vai verificar uma distribuição assinada, subir os serviços com TLS, consultar o perfil protegido e demonstrar que o logout invalida a sessão. O operador fornece DNS, certificado TLS, serviço de e-mail e uma origem para o navegador.

## Inicie o serviço

1. Siga a [instalação](INSTALL-ptBR.md) até criar o administrador inicial. Mantenha o cadastro restrito e use uma caixa de teste para essa conta. Reserve um ambiente descartável para versões em avaliação.
2. Confirme que `/actuator/health` retorna `UP` pelo endereço HTTPS público. Confira se o documento de descoberta anuncia o mesmo emissor e apenas `S256` para PKCE.
3. Sirva o [exemplo de mesmo site](../samples/first-party-same-site/README-ptBR.md) na origem HTTPS configurada. Defina `window.AUTHKIT_URL` com o emissor antes de carregar o script. Abra o exemplo em um navegador atualizado.

## Confira a sessão

1. Entre com a conta inicial e selecione **Profile**. O navegador envia um token bearer para `GET /api/v1/users/me`. Mantenha os tokens fora dos logs e do armazenamento do navegador.
2. Selecione **Refresh**. O exemplo envia o cabeçalho CSRF com os cookies e substitui o token de acesso em memória. Confirme que **Profile** continua funcionando.
3. Cadastre uma passkey com a senha atual. Selecione **Login with passkey**, conclua a confirmação no navegador e confira o perfil novamente.
4. Selecione **Logout**. Confirme que **Profile** deixa de funcionar. Para verificar a revogação no servidor, consulte o [contrato de sessões](INTEGRATOR-ptBR.md) e confira a ausência da sessão revogada na lista de sessões ativas.

## Conecte um segundo site

Use o [exemplo OAuth](../samples/oauth-cross-site/README-ptBR.md) para outra origem. Cadastre a URI HTTPS exata de retorno com o administrador autenticado por passkey. Siga o [guia de integração](INTEGRATOR-ptBR.md) para consentimento e validação dos tokens. O [servidor de recursos Spring](../samples/resource-server-spring/README-ptBR.md) mostra como exigir um escopo do cliente.

## Encerre o teste

No diretório extraído, pare os serviços e preserve os volumes nomeados. Descarte os dados temporários do bootstrap pelo gerenciador de segredos. Siga o [guia de operações](OPERATIONS-ptBR.md) antes de receber tráfego real.

```sh
docker compose --env-file deploy/golden/.env -f deploy/golden/compose.yml down
```
