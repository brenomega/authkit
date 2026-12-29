import {cpSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {chromium} from 'playwright';
import {landing} from './landing.mjs';
import MarkdownIt from 'markdown-it';

process.chdir(fileURLToPath(new URL('..', import.meta.url)));
const output = 'portal/dist';
const version = '0.1.0';
const github = 'https://github.com/brenomega/authkit';
const root = process.env.AUTHKIT_BASE ?? '/authkit/';
if (!/^\/(?:[\w-]+\/)*$/.test(root)) throw Error('Invalid site base');
const base = root + version + '/';
const md = new MarkdownIt({html:false,linkify:false});
const escape = md.utils.escapeHtml;
const read = file => readFileSync(file,'utf8');
function write(file, data) {
  const dest = path.join(output,file);
  mkdirSync(path.dirname(dest),{recursive:true});
  writeFileSync(dest,data);
}
const groups = [
  ['Start','Introdução',['docs/README','docs/GETTING_STARTED','docs/INSTALL','docs/reference/SUPPORT_MATRIX']],
  ['Integrate','Integração',['docs/INTEGRATOR','samples/first-party-same-site/README','samples/oauth-cross-site/README','samples/resource-server-spring/README','docs/EMAIL_TEMPLATES']],
  ['Operate','Operação',['docs/CONFIGURATION','docs/reference/ENVIRONMENT_VARIABLES','docs/OPERATIONS',...readdirSync('docs/runbooks').filter(s=>s.endsWith('.md')&&!s.endsWith('-ptBR.md')).sort().map(s=>'docs/runbooks/'+s.slice(0,-3))]],
  ['Design','Arquitetura',['docs/architecture/SYSTEM_DESIGN','docs/USE_CASES','docs/TRACEABILITY','docs/SECURITY_MODEL','docs/THREAT_MODEL']],
  ['Release','Versão',['docs/release/RELEASE_GATES','docs/proof/README','docs/proof/performance-baselines','docs/RELEASING']]
];
const pages = new Map();
const entries = [];
const diagrams = [];
for(const pt of [false,true]) {
  const locale = pt?'pt-br':'en';
  for(const name of ['README',...groups.flatMap(g=>g[2])]) {
    const file = name+(pt?'-ptBR':'')+'.md';
    const slug = name==='README'?'':name.replace(/^docs\//,'').replace(/\/README$/,'').toLowerCase().replaceAll('_','-')+'/';
    const route = locale+'/'+slug;
    const raw = read(file);
    const title = raw.match(/^# (.*)$/m)?.[1];
    if(!title) throw Error(file);
    const page = {name,file,title,raw,pt,locale,route,url:base+route};
    pages.set(file,page);
    entries.push(page);
  }
}
const link = (page,label) => `<a href="${page.url}">${escape(label??page.title)}</a>`;
const lookup = (p,name) => pages.get(name+(p.pt?'-ptBR':'')+'.md');
const t = (page,en,pt) => page.pt?pt:en;
function resolve(page,target) {
  if(/^(https?:|mailto:|#)/.test(target)) return target;
  const [file,anchor] = target.split('#');
  const local = path.posix.normalize(path.posix.join(path.posix.dirname(page.file),file));
  const dest = pages.get(local)??pages.get(local+'/README'+(page.pt?'-ptBR':'')+'.md');
  if(dest) return dest.url+(anchor?'#'+anchor:'');
  if(local==='docs/openapi.yaml') return base+'openapi.yaml';
  if(!existsSync(local)) throw Error(page.file+' → '+target);
  return github+'/'+(local.includes('.')?'blob':'tree')+'/v'+version+'/'+local+(anchor?'#'+anchor:'');
}
function render(page) {
  const toc = [];
  const ids = new Map();
  const source=page.raw.replace(/^# .*\n/,'').replace(/^\[English\].*\n/m,'').replace(/^(English is authoritative|O inglês é autoritativo|O inglês prevalece|Em caso de divergência)[^.]*[.]\n?/m,'');
  const tokens=md.parse(source,{});
  let heading=page.title;
  for(const [i,token] of tokens.entries()){
    if(token.type==='heading_open'){
      heading=tokens[i+1].content;
      const slug=heading.toLowerCase().replace(/[^\p{L}\p{N} -]/gu,'').replaceAll(' ','-');
      const count=ids.get(slug)??0;
      ids.set(slug,count+1);
      const id=count?slug+'-'+count:slug;
      token.attrSet('id',id);
      if(token.tag==='h2'||token.tag==='h3')toc.push(`<a href="#${id}">${escape(heading)}</a>`);
    }
    if(token.type==='fence' && token.info==='mermaid'){
      diagrams.push({heading,source:token.content});
      token.type='html_block';
      token.content=`<figure class="diagram" tabindex="0" aria-label="${escape(heading)}"><img alt="${escape(heading)}" src="${base}diagram-${diagrams.length}.svg"></figure>`;
    }
    if(token.type==='table_open')token.type='html_block',token.content='<div class="table" tabindex="0"><table>';
    if(token.type==='table_close')token.type='html_block',token.content='</table></div>';
    for(const item of token.children??[]){
      if(item.type==='link_open') item.attrSet('href',resolve(page,item.attrGet('href')));
    }
  }
  return {body:md.renderer.render(tokens,md.options,{}),toc:toc.join('')};
}
function nav(page){
  return groups.map(([en,pt,names])=>`<section><h2>${t(page,en,pt)}</h2>${names.map(name=>{
    const dest=lookup(page,name);
    return `<a ${dest===page?'aria-current="page"':''} href="${dest.url}">${escape(dest.title)}</a>`;
  }).join('')}</section>`).join('');
}
function shell(page,body){
  const home=lookup(page,'README');
  const languages=['','-ptBR'].map((suffix,i)=>{
    const dest=pages.get(page.name+suffix+'.md');
    return `<a hreflang="${i?'pt-BR':'en'}" lang="${i?'pt-BR':'en'}" href="${dest.url}" ${dest===page?'aria-current="page"':''}>${i?'Português (Brasil)':'English'}</a>`;
  }).join(' | ');
  return `<!doctype html><html lang="${page.pt?'pt-BR':'en'}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escape(page.title)}${page.name==="README"?"":" · AuthKit"}</title><meta name="description" content="${escape(page.raw.split('\n').find(s=>s.length>90&&!s.startsWith('|'))??page.title)}">
<meta property="og:title" content="${escape(page.title)} · AuthKit"><meta property="og:image" content="https://brenomega.github.io${base}cover.png">
<link rel="stylesheet" href="${base}style.css"><script defer src="${base}site.js"></script></head>
<body data-base="${base}" data-locale="${page.locale}"><a class="skip" href="#main">${t(page,'Skip to content','Pular para o conteúdo')}</a>
<header><div class="bar"><a class="brand" href="${home.url}">AuthKit <span>by Wavern</span></a>
<nav aria-label="${t(page,'Main','Principal')}">${link(lookup(page,'docs/README'),t(page,'Docs','Guias'))} ${link(lookup(page,'docs/SECURITY_MODEL'),t(page,'Security','Segurança'))} <a href="${github}">GitHub</a></nav>
<button id="search">${t(page,'Search','Buscar')}</button><button id="theme" aria-label="${t(page,'Switch theme','Alternar tema')}">◐</button>
<div class="langs">${languages}</div></div></header>
<main id="main">${body}</main>
<footer><a href="${github}/blob/v${version}/LICENSE">Apache 2.0</a> · <a href="${github}/blob/v${version}/SECURITY.md">${t(page,'Report a vulnerability','Relatar vulnerabilidade')}</a> · ${link(lookup(page,'docs/release/RELEASE_GATES'),t(page,'Verification','Verificação'))}
<p>${t(page,'English takes precedence when translations differ.','Em caso de divergência, prevalece o texto em inglês.')}</p></footer>
<dialog aria-label="${t(page,'Search documentation','Buscar na documentação')}"><form method="dialog"><button>${t(page,'Close','Fechar')}</button></form><label for="query">${t(page,'Search documentation','Buscar na documentação')}</label><input id="query" type="search" autofocus><div id="results" aria-live="polite"></div></dialog></body></html>`;
}
for(const page of entries){
  const {body,toc}=render(page);
  const layout=page.name==='README'?landing(page,lookup,link,body):`<div class="guide"><nav aria-label="${t(page,'Guides','Guias')}"><details open><summary>${t(page,'Guides','Guias')}</summary>${nav(page)}</details></nav><article><h1>${escape(page.title)}</h1>${body}</article><aside>${toc?'<h2>'+t(page,'On this page','Nesta página')+'</h2>'+toc:''}</aside></div>`;
  write(version+'/'+page.route+'index.html',shell(page,layout));
}
for(const locale of ['en','pt-br']){
  const index=entries.filter(page=>page.locale===locale).map(page=>({title:page.title,url:page.url,body:page.raw.replace(/[`#*|]/g,' ').replace(/\s+/g,' ')}));
  write(version+'/'+locale+'/search.json',JSON.stringify(index));
}
for(const name of ['geist','geist-mono','newsreader']){
  const folder='portal/node_modules/@fontsource-variable/'+name;
  cpSync(folder+'/files/'+name+'-latin-wght-normal.woff2',output+'/'+version+'/'+name+'.woff2');
  cpSync(folder+'/LICENSE',output+'/'+version+'/'+name+'-LICENSE.txt');
}
for(const asset of ['style.css','site.js'])cpSync('portal/'+asset,output+'/'+version+'/'+asset);
cpSync('docs/openapi.yaml',output+'/'+version+'/openapi.yaml');
write('index.html',`<!doctype html><html lang="en"><meta charset="utf-8"><title>AuthKit</title><meta http-equiv="refresh" content="0;url=${base}en/"><a href="${base}en/">English</a> · <a href="${base}pt-br/">Português (Brasil)</a></html>`);
write('404.html',`<!doctype html><html lang="en"><meta charset="utf-8"><title>404 · AuthKit</title><link rel="stylesheet" href="${base}style.css"><main><h1>404</h1><a href="${base}en/">AuthKit documentation</a> · <a lang="pt-BR" href="${base}pt-br/">Documentação do AuthKit</a></main></html>`);
write('.nojekyll','');
const browser=await chromium.launch({executablePath:process.env.AUTHKIT_CHROMIUM_BINARY});
try {
  const page=await browser.newPage({viewport:{width:1280,height:800}});
  await page.setContent('<!doctype html><html><body></body></html>');
  await page.addScriptTag({path:'portal/node_modules/mermaid/dist/mermaid.min.js'});
  await page.evaluate(()=>window.mermaid.initialize({
    startOnLoad:false,securityLevel:'strict',theme:'base',fontFamily:'Arial',
    themeVariables:{primaryColor:'#edf2fe',primaryTextColor:'#0e1116',primaryBorderColor:'#24395c',
      lineColor:'#24395c',secondaryColor:'#fbfbf9',tertiaryColor:'#f7f7f5',fontSize:'16px'},
    flowchart:{htmlLabels:false,useMaxWidth:false},sequence:{useMaxWidth:false}
  }));
  for(const [i,diagram] of diagrams.entries()){
    const svg=await page.evaluate(async ({id,source})=>(await window.mermaid.render(id,source)).svg,
      {id:'diagram'+i,source:diagram.source});
    write(version+'/diagram-'+(i+1)+'.svg',svg);
  }
  await page.setViewportSize({width:1200,height:630});
  const font=readFileSync(output+'/'+version+'/newsreader.woff2').toString('base64');
  await page.setContent(`<style>@font-face{font-family:Newsreader;src:url(data:font/woff2;base64,${font})}body{background:#f7f7f5;color:#0e1116;margin:76px;font:28px Arial}h1{font:500 112px Newsreader;margin:72px 0 30px;letter-spacing:-4px}p{font:32px monospace;color:#1d4ed8}hr{border:1px solid #e3e3dd}</style><strong>AuthKit by Wavern</strong><hr><h1>Self-hosted authentication</h1><p>Authorization Code · PKCE S256</p>`);
  await page.evaluate(()=>document.fonts.ready);
  await page.screenshot({path:output+'/'+version+'/cover.png'});
  console.log(entries.length+' pages, '+diagrams.length+' diagrams');
} finally {await browser.close();}
