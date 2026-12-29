export function landing(page, lookup, link, body) {
  const t=(en,pt)=>page.pt?pt:en;
  const go=(name,en,pt)=>link(lookup(page,name),t(en,pt));
  const [intro]=body.split('<h2 id="');
  const summary=intro.match(/<p>.*?<\/p>/s)[0];
  const content=body.slice(body.indexOf('</table></div>')+'</table></div>'.length);
  const sequence=['/oauth2/authorize + S256','code + state','/oauth2/token + verifier','access_token'];
  const flow=sequence.map((text,i)=>{
    const y=84+i*55;
    const left=i%2===1;
    return `<path d="M64 ${y}H368 M${left?64:368} ${y}l${left?8:-8} -5m${left?-8:8} 5l${left?8:-8} 5"/><text x="216" y="${y-11}">${text}</text>`;
  }).join('');
  return `<section class="hero"><div><small>v0.1.0 · Apache 2.0</small>
  <h1>${t('Authentication for your first SaaS launch','Autenticação para o primeiro lançamento do seu SaaS')}</h1>
  ${summary}
  <a class="cta" href="${lookup(page,'docs/GETTING_STARTED').url}">${t('Start a session','Iniciar uma sessão')}</a>
  ${go('docs/architecture/SYSTEM_DESIGN','View architecture','Ver arquitetura')}</div>
  <figure><svg viewBox="0 0 432 265" role="img" aria-label="${t('Authorization Code exchange with S256','Troca de código com S256')}">
  <g stroke="var(--navy)" stroke-width="1.4" fill="none"><path d="M64 38V260M368 38V260" stroke-dasharray="4 4"/>${flow}</g>
  <g fill="var(--ink)" text-anchor="middle" font-family="Geist" font-size="18" font-weight="600"><text x="64" y="25">${t('Client','Cliente')}</text><text x="368" y="25">AuthKit</text></g></svg>
  <figcaption>${t('The client sends a challenge during authorization and reveals the verifier when exchanging the code.','O cliente envia o desafio na autorização e revela o verificador na troca do código.')}</figcaption></figure></section>
  <section class="paths"><div><h2>${t('Same site','Mesmo site')}</h2><code>POST /api/v1/auth/login</code><p>${go('samples/first-party-same-site/README','First-party sessions','Sessões first-party')}</p></div>
  <div><h2>${t('Different sites','Sites distintos')}</h2><code>GET /oauth2/authorize</code><p>${go('samples/oauth-cross-site/README','Authorization with PKCE','Autorização com PKCE')}</p></div>
  <div><h2>${t('Operations','Operação')}</h2><code>Linux · PostgreSQL · Redis</code><p>${go('docs/INSTALL','Verify and install','Verificar e instalar')}</p></div></section>
  <article class="landing">${content.replace(/<div class="table".*?<\/table><\/div>/s,'')}</article>`;
}
