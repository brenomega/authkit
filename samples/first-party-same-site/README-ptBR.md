# Exemplo de navegador para o mesmo site

[English](README.md) | [Português (Brasil)](README-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Sirva este diretório na origem HTTPS exata definida em CORS e nas URLs do frontend. Defina `window.AUTHKIT_URL` antes de carregar `app.js` ou substitua o endereço de desenvolvimento. A página cobre cadastro, confirmação e reenvio, login por senha, rotação de refresh, perfil, logout, recuperação e redefinição de senha, cadastro e confirmação de TOTP, cadastro e login por passkey. Os tokens de acesso e de ações por e-mail ficam em memória. O refresh usa cookie HttpOnly e dupla confirmação CSRF. O exemplo remove o fragmento do link antes de o operador escolher a confirmação ou recuperação. O resultado genérico oculta códigos de reserva e segredos TOTP. Em produção, exiba esses valores uma única vez em uma tela dedicada.

Use um navegador atualizado com WebAuthn e serialização nativa `PublicKeyCredential.toJSON()`. O exemplo interrompe a operação em navegadores antigos para evitar perda de dados. Na redefinição, preencha o campo de senha com a nova senha. O exemplo não oferece interface de produção, textos de erro finais, analytics, abstrações de armazenamento ou identidade visual.

Quando o login por senha exigir um segundo fator, informe um código recente em **One-time code** e selecione **Verify login**. O desafio permanece em memória até a confirmação ou o início de outro login.

Para inspeção local, use um servidor HTTPS estático aprovado. HTTP simples é permitido apenas em loopback no desenvolvimento e não serve como prova de produção.
