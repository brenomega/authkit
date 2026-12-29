const {base,locale}=document.body.dataset;
const pt=locale==='pt-br';
const dialog=document.querySelector('dialog');
const query=document.querySelector('#query');
const results=document.querySelector('#results');
const normalize=text=>text.toLowerCase().normalize('NFD').replace(/\p{M}/gu,'');
let index;
document.querySelector('#search').onclick=async()=>{
  dialog.showModal();
  query.focus();
  if(index)return;
  try {
    const response=await fetch(base+locale+'/search.json');
    if(!response.ok)throw Error();
    index=await response.json();
    query.dispatchEvent(new Event('input'));
  } catch {
    results.textContent=pt?'Busca indisponível. Consulte os guias.':'Search unavailable. Browse the guides.';
  }
};
query.onkeydown=event=>{
  if(event.key==='Escape'){event.preventDefault();dialog.close();}
};
query.oninput=()=>{
  const words=normalize(query.value).trim().split(/\s+/).filter(Boolean);
  results.replaceChildren();
  if(!words.length||!index)return;
  const matches=index.filter(item=>words.every(word=>normalize(item.title+' '+item.body).includes(word)));
  for(const item of matches.slice(0,12)){
    const link=document.createElement('a');
    link.href=item.url;
    link.textContent=item.title;
    results.append(link);
  }
  if(!matches.length)results.textContent=pt?'Nenhum resultado.':'No results.';
};
const theme=document.querySelector('#theme');
theme.onclick=()=>{
  const current=getComputedStyle(document.documentElement).colorScheme;
  document.documentElement.dataset.theme=current==='dark'?'light':'dark';
};
for(const code of document.querySelectorAll('pre > code')){
  code.parentElement.tabIndex=0;
  const button=document.createElement('button');
  button.className='copy';
  button.textContent=pt?'Copiar':'Copy';
  button.onclick=async()=>{
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent=pt?'Copiado':'Copied';
    }catch{
      button.textContent=pt?'Selecione o texto':'Select text';
    }
  };
  code.parentElement.before(button);
}
const sidebar=document.querySelector('.guide details');
if(sidebar && matchMedia('(max-width: 900px)').matches)sidebar.open=false;
