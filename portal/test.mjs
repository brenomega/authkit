import {chromium} from 'playwright';
import {createServer} from 'node:http';
import {readFileSync,statSync,existsSync,mkdirSync} from 'node:fs';
import {extname,resolve,join} from 'node:path';
import assert from 'node:assert/strict';
const root=resolve('dist');
const base='/authkit/';
const types={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.woff2':'font/woff2','.yaml':'application/yaml','.png':'image/png'};
const server=createServer((req,res)=>{
  const name=new URL(req.url,'http://localhost').pathname;
  let file=resolve(root,name.slice(base.length));
  if(name.startsWith(base)&&file.startsWith(root)&&existsSync(file)&&statSync(file).isDirectory())file=join(file,'index.html');
  if(!name.startsWith(base)||!file.startsWith(root+'/')||!existsSync(file)){
    file=join(root,'404.html');
    res.statusCode=404;
  }
  res.setHeader('Content-Type',types[extname(file)]??'application/octet-stream');
  res.end(readFileSync(file));
});
await new Promise(done=>server.listen(0,'127.0.0.1',done));
const url='http://127.0.0.1:'+server.address().port+base;
const browser=await chromium.launch({executablePath:process.env.AUTHKIT_CHROMIUM_BINARY});
const screenshots=process.env.AUTHKIT_SCREENSHOTS;
if(screenshots)mkdirSync(screenshots,{recursive:true});
const visited=new Set(),linked=new Set();
try{
  const page=await browser.newPage({permissions:['clipboard-read','clipboard-write'],reducedMotion:'reduce'});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('requestfailed',r=>errors.push(r.url()));
  const pages=[];
  for(const locale of ['en','pt-br']){
    const entries=await (await page.request.get(url+'0.1.0/'+locale+'/search.json')).json();
    pages.push(...entries);
  }
  for(const {url:route} of pages){
    const address=new URL(route,url).href;
    assert.equal((await page.goto(address)).status(),200);
    visited.add(address);
    const links=await page.locator('a[href]').evaluateAll(nodes=>nodes.map(a=>a.href));
    for(const href of links){
      if(href.startsWith(url))linked.add(href.split('#')[0]);
      if(href.startsWith(address+'#'))assert(await page.evaluate(id=>!!document.getElementById(id),decodeURIComponent(href.split('#')[1])),href);
    }
    assert.equal(await page.locator('h1').count(),1);
    assert(await page.evaluate(()=>Array.from(document.images).every(i=>i.complete && i.naturalWidth>0)),route);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),route);
  }
  for(const address of linked)if(!visited.has(address))assert.equal((await page.request.get(address)).status(),200,address);
  for(const locale of ['en','pt-br']){
    for(const width of [360,768,1440]){
      await page.setViewportSize({width,height:920});
      for(const scheme of ['light','dark']){
        await page.emulateMedia({colorScheme:scheme});
        for(const section of ['','install/','architecture/system-design/']){
          const address=url+'0.1.0/'+locale+'/'+section;
          await page.goto(address);
          await page.evaluate(()=>document.fonts.ready);
          assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),address+' '+width);
          await page.addScriptTag({path:'node_modules/axe-core/axe.min.js'});
          const issues=await page.evaluate(async()=>(await window.axe.run(document,{runOnly:['wcag2a','wcag2aa','wcag21aa','wcag22aa']})).violations.map(v=>[v.id,v.nodes[0].target]));
          assert.deepEqual(issues,[],address+' '+width+' '+scheme+' '+JSON.stringify(issues));
          if(screenshots)await page.screenshot({path:join(screenshots,locale+'-'+(section.split('/')[0]||'home')+'-'+width+'-'+scheme+'.png')});
        }
      }
    }
    await page.goto(url+'0.1.0/'+locale+'/');
    await page.keyboard.press('Tab');
    assert(await page.locator('.skip').evaluate(node=>node===document.activeElement));
    await page.locator('#search').focus();
    await page.keyboard.press('Enter');
    await page.locator('#query').fill('PKCE');
    await page.locator('#results a').first().waitFor();
    await page.keyboard.press('Escape');
    await page.locator('.cta').click();
    assert(page.url().endsWith('/getting-started/'));
    await page.locator('a[hreflang]:not([aria-current])').click();
    assert(page.url().includes(locale==='en'?'/pt-br/':'/en/'));
    await page.locator('.copy').first().click();
    assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),await page.locator('pre code').first().textContent());
    await page.locator('#theme').click();
    assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).colorScheme),'light');
    await page.evaluate(()=>document.documentElement.style.fontSize='200%');
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  assert.equal((await page.goto(url+'absent/')).status(),404);
  assert.deepEqual(errors,[]);
  console.log(visited.size+' pages, '+linked.size+' linked resources, 36 accessibility checks, keyboard, search, clipboard, translation, zoom, 404');
} finally {
  await browser.close();
  server.close();
}
