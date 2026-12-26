/* Radar de Grupos · versión real. Lee los datos que genera radar/procesar.py.
   Configuración en config.js (dónde guardar los ajustes, si los datos van encriptados, usuario). */
(function(){
'use strict';
const CFG=Object.assign({datos:'datos/',cifrado:false,guardado:'local',github:null,usuario:null,claveHash:null,sal:null,iter:250000},window.RADAR_CFG||{});

const IC={
 home:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/></svg>',
 list:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3.5" cy="6" r="1"/><circle cx="3.5" cy="12" r="1"/><circle cx="3.5" cy="18" r="1"/></svg>',
 chart:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/></svg>',
 ball:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7l4 3-1.5 4.5h-5L8 10z"/></svg>',
 dice:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="9" cy="9" r="1.2" fill="currentColor"/><circle cx="15" cy="15" r="1.2" fill="currentColor"/><circle cx="15" cy="9" r="1.2" fill="currentColor"/><circle cx="9" cy="15" r="1.2" fill="currentColor"/></svg>',
 q:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17h.01"/></svg>'
};
// Trading queda para más adelante (decisión 29/11): por ahora solo apuestas.
const SECS=[
 {id:'deportes',name:'Apuestas deportivas',short:'Deportes',ico:'ball',tpl:'Partido · mercado · cuota · resultado'},
 {id:'casino',name:'Casino',short:'Casino',ico:'dice',tpl:'Juego · apuesta · monto · resultado'},
 {id:'sindef',name:'Sin definir',short:'Sin definir',ico:'q',tpl:'Elegí de qué es cada grupo'}
];
const SECMAP={deportes:'deportes',casino:'casino',sin_definir:'sindef',sindef:'sindef'};
const DEF_CUOTA=1.40, DEF_PAGO_BIN=0.85, DEF_PAGO_CAS=0.96;
const DIA=864e5;

/* ---------- datos ---------- */
let META=null;           // {generado, grupos:[...]}
let G=[], GI={};         // grupos
let P=[], PI={}, PG={};  // señales (compactas), por id, por grupo
let END=Date.now(), START=END-90*DIA;
const DET={};            // gid -> {key: señal completa} (se carga al abrir el grupo)

/* ---------- encriptado (AES-GCM + PBKDF2, nativo del navegador) ---------- */
let KEY=null;
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64e=u=>{let s='';const a=new Uint8Array(u);for(let i=0;i<a.length;i+=0x8000)s+=String.fromCharCode.apply(null,a.subarray(i,i+0x8000));return btoa(s)};
async function deriveKey(pass){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:b64d(CFG.sal),iterations:CFG.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function decryptObj(o){const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(o.iv)},KEY,b64d(o.ct));return JSON.parse(new TextDecoder().decode(pt))}
async function encryptObj(obj){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},KEY,new TextEncoder().encode(JSON.stringify(obj)));return {v:1,iv:b64e(iv),ct:b64e(ct)}}
async function sha256(s){return b64e(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))}
async function getJSON(path){
  const r=await fetch(CFG.datos+path+(CFG.cifrado?'.enc':'')+'?v='+(META?encodeURIComponent(META.generado):Date.now()),{cache:'no-cache'});
  if(!r.ok)throw new Error('No se pudo leer '+path+' ('+r.status+')');
  const j=await r.json();return CFG.cifrado?decryptObj(j):j;
}

/* ---------- guardado de ajustes y sugerencias ---------- */
// 'local': en este navegador. 'github': archivo dentro del repositorio (con llave de GitHub).
const Store={
  data:{log:[],notas:{}},sha:null,timer:null,estado:'',
  token(){return (META&&META._gh&&META._gh.token)||null},
  ghUrl(){const g=CFG.github;return `https://api.github.com/repos/${g.repo}/contents/${g.ruta}`},
  async load(){
    try{const l=JSON.parse(localStorage.getItem('radar-ajustes')||'null');if(l)this.data=l}catch(e){}
    if(CFG.guardado!=='github'||!CFG.github)return;
    try{
      let obj=null;const tk=this.token();
      if(tk){const r=await fetch(this.ghUrl()+'?ref='+(CFG.github.rama||'main'),{headers:{Authorization:'Bearer '+tk,Accept:'application/vnd.github+json'},cache:'no-store'});
        if(r.status===404){this.sha=null;return}
        const j=await r.json();this.sha=j.sha;obj=JSON.parse(new TextDecoder().decode(b64d(j.content.replace(/\n/g,''))))}
      else{const r=await fetch(CFG.github.ruta.split('/').pop()+'?t='+Date.now(),{cache:'no-store'});if(!r.ok)return;obj=await r.json()}
      if(CFG.cifrado&&obj&&obj.ct)obj=await decryptObj(obj);
      if(obj&&obj.log)this.data=obj;
    }catch(e){this.estado='No se pudieron leer los ajustes guardados: '+e.message}
  },
  save(){
    try{localStorage.setItem('radar-ajustes',JSON.stringify(this.data))}catch(e){}
    if(CFG.guardado!=='github'||!this.token())return;
    clearTimeout(this.timer);this.setEstado('Guardando…');this.timer=setTimeout(()=>this.push(0),1200);
  },
  async push(intento){
    const tk=this.token();
    try{
      const body=CFG.cifrado?await encryptObj(this.data):this.data;
      const content=b64e(new TextEncoder().encode(JSON.stringify(body)));
      const r=await fetch(this.ghUrl(),{method:'PUT',headers:{Authorization:'Bearer '+tk,Accept:'application/vnd.github+json'},
        body:JSON.stringify({message:'Ajustes de Radar de Grupos',content,sha:this.sha||undefined,branch:CFG.github.rama||'main'})});
      if(r.status===409||r.status===422){if(intento<2){const g=await fetch(this.ghUrl()+'?ref='+(CFG.github.rama||'main'),{headers:{Authorization:'Bearer '+tk},cache:'no-store'});if(g.ok)this.sha=(await g.json()).sha;return this.push(intento+1)}}
      if(!r.ok)throw new Error('GitHub respondió '+r.status);
      this.sha=(await r.json()).content.sha;this.setEstado('Guardado');
    }catch(e){this.setEstado('No se pudo guardar online. Quedó guardado en este celular y se reintenta en el próximo cambio.')}
  },
  setEstado(t){this.estado=t;const el=document.getElementById('saveState');if(el)el.textContent=t}
};
const LOGr=()=>Store.data.log;
const NOTAS=()=>Store.data.notas;

let S=null;
function state(){if(S)return S;
  const s={val:{},del:{},offBots:{},gcfg:{},clasif:{}};
  LOGr().forEach(c=>{
    if(c.k==='val'){(s.val[c.id]=s.val[c.id]||{})[c.field]=c.to}
    else if(c.k==='del')s.del[c.id]=c.on;
    else if(c.k==='bot')s.offBots[c.g+'|'+c.bot]=c.off;
    else if(c.k==='gcfg'){(s.gcfg[c.g]=s.gcfg[c.g]||{})[c.field]=c.to}
    else if(c.k==='clasif')s.clasif[c.g]={sec:c.sec,texto:c.texto};
  });return S=s}
function addChange(c){c.t=Date.now();LOGr().push(c);S=null;Store.save();render()}
function undo(i){LOGr().splice(i,1);S=null;Store.save();render()}
const secOf=g=>{const c=state().clasif[g.id];return c&&c.sec&&SECMAP[c.sec]?SECMAP[c.sec]:g.sec};
const gcfg=(gid,useAdj)=>{const s=state();const c=useAdj&&s.gcfg[gid]||{};const g=GI[gid];return {cuota:c.cuota??DEF_CUOTA,pago:c.pago??(g&&g.tipo==='cas'?DEF_PAGO_CAS:DEF_PAGO_BIN)}};

/* ---------- cálculo (1 unidad por señal) ---------- */
function eff(p,useAdj){const s=state();return useAdj&&s.val[p.id]?Object.assign({},p,s.val[p.id]):p}
function result(p,useAdj){
  if(p.res==='?')return null;if(p.res==='N')return 0;const c=gcfg(p.g,useAdj);
  if(p.t==='bin'||p.t==='cas')return p.res==='G'?c.pago:-1;
  return p.res==='G'?(p.cuota||c.cuota)-1:-1;
}
function included(p,useAdj){if(!useAdj)return true;const s=state();return !s.del[p.id]&&!(p.bot&&s.offBots[p.g+'|'+p.bot])}
const SER=new Map();
function series(list,useAdj){
  const k=list;let c=SER.get(k);if(c&&c.s===S&&c.u===useAdj)return c.pts;
  let acc=0;const pts=[];
  for(const p0 of list){if(!included(p0,useAdj))continue;const p=eff(p0,useAdj);const r=result(p,useAdj);if(r==null)continue;acc+=r;pts.push({ts:p.ts,v:acc,r,id:p.id,res:p.res})}
  SER.set(k,{s:state(),u:useAdj,pts});return pts;
}
function stats(list,useAdj,from,to){
  let n=0,g=0,pr=0,nu=0,gan=0,pend=0;
  for(const p0 of list){if(from!=null&&(p0.ts<from||p0.ts>to))continue;if(!included(p0,useAdj))continue;const p=eff(p0,useAdj);n++;
    const r=result(p,useAdj);if(r==null){pend++;continue}if(p.res==='G')g++;else if(p.res==='P')pr++;else nu++;gan+=r}
  const dec=g+pr;return {n,g,p:pr,nu,pend,dec,pct:dec?g/dec:null,gan,roi:dec?gan/dec:null};
}
const groupChanged=gid=>LOGr().some(c=>c.g===gid);

/* ---------- formato ---------- */
const nf=new Intl.NumberFormat('es-AR');
const fmtN=n=>n==null?'—':nf.format(n);
const fmtK=n=>n==null?'—':n>=1e6?(n/1e6).toFixed(2).replace('.',',')+' M':n>=1e3?Math.round(n/1e3)+' mil':String(n);
const fmtPct=x=>x==null?'—':Math.round(x*100)+'%';
const sign=x=>x>0?'+':x<0?'−':'';
const fmtU=x=>x==null?'—':sign(x)+Math.abs(x).toFixed(2).replace('.',',')+' u';
const fmtMoney=x=>(x<0?'−':'')+'$'+nf.format(Math.abs(Math.round(x)));
const fmtSM=x=>x==null?'—':sign(x)+'$'+nf.format(Math.round(Math.abs(x)));
const fmtRoi=x=>x==null?'—':sign(x)+Math.abs(x*100).toFixed(1).replace('.',',')+'%';
const fmtDec=(x,d)=>x==null?'—':Number(x).toLocaleString('es-AR',{minimumFractionDigits:d,maximumFractionDigits:d});
const cls=x=>x==null?'':x>0?'pos':x<0?'neg':'';
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const initials=n=>{const w=String(n).replace(/[^\p{L}\p{N} ]/gu,'').trim().split(/\s+/);return ((w[0]||'?')[0]+((w[1]||'')[0]||'')).toUpperCase()};
const MES=['ene','feb','mar','abr','may','jun','jul','ago','sep','oct','nov','dic'];
const fdate=f=>{const [d,t]=f.split(' ');const [y,m,dd]=d.split('-');return dd+'/'+m+'/'+y.slice(2)+' · '+(t||'').slice(0,5)};
const dlabel=(ts,span)=>{const d=new Date(ts);return d.getUTCDate()+' '+MES[d.getUTCMonth()]+(span>300*DIA?' '+String(d.getUTCFullYear()).slice(2):'')};
const resPill=r=>r==='G'?'<span class="pill p-win">Ganó</span>':r==='P'?'<span class="pill p-loss">Perdió</span>':r==='N'?'<span class="pill p-pend">Nula</span>':'<span class="pill p-pend">Sin resultado</span>';

/* ---------- interfaz ---------- */
const ui={pagas:false,sec:'deportes',q:'',mode:'ver',resSec:'deportes',useAdj:true,unit:'u',capital:15000,porSenal:300,view:{},sel:{},listN:60,orden:'roi'};
try{Object.assign(ui,JSON.parse(localStorage.getItem('radar-ui-v3')||'{}'));ui.view={};ui.sel={};ui.listN=60}catch(e){}
function saveUi(){try{localStorage.setItem('radar-ui-v3',JSON.stringify({pagas:ui.pagas,sec:ui.sec,resSec:ui.resSec,unit:ui.unit,capital:ui.capital,porSenal:ui.porSenal,orden:ui.orden}))}catch(e){}}
const money=()=>ui.unit==='$';
const val=u=>money()?u*ui.porSenal:u;
const fmtGan=u=>money()?fmtSM(u*ui.porSenal):fmtU(u);
const route=()=>(location.hash||'#inicio').slice(1);
function go(h){if(location.hash==='#'+h)render();else location.hash=h;window.scrollTo(0,0)}
const NAV=[['inicio','Inicio','home'],['grupos','Grupos','list'],['resultados','Resultados','chart']];
const navHtml=(cur,c)=>NAV.map(([h,l,i])=>`<button type="button" class="${c}" data-go="${h}" ${cur===h?'aria-current="page"':''}>${IC[i]}<span>${l}</span></button>`).join('');
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();

/* ---------- gráfico de línea de tiempo ---------- */
const CH={};
function chartBlock(key,list){
  const pts=series(list,ui.useAdj);
  const full=pts.length?[pts[0].ts-DIA*.5,Math.max(pts[pts.length-1].ts,END)+DIA*.3]:[START,END];
  CH[key]={list,pts,full};
  if(!ui.view[key])ui.view[key]=full.slice();
  if(!pts.length)return `<div class="chartcard"><div class="detail-empty">Todavía no hay apuestas con resultado para dibujar el gráfico.</div></div>`;
  return `<div class="chartcard" data-chart="${key}">
    <div class="row between" style="align-items:flex-end">
      <div class="headline" id="hl-${key}"></div>
      <div class="seg" role="group" aria-label="Período">${[['7','7D'],['30','1M'],['90','3M'],['365','1A'],['todo','Todo']].map(([k,l])=>`<button type="button" data-preset="${k}" data-key="${key}">${l}</button>`).join('')}</div>
    </div>
    <div class="chart" id="ch-${key}" role="img" aria-label="Línea de tiempo de ganancia acumulada"></div>
    <div class="nav-chart" id="nv-${key}" aria-label="Elegir período"></div>
    <div class="hint">Tocá un punto para ver esa apuesta. Arrastrá para moverte en el tiempo, pellizcá o usá la barra de abajo para acercar.</div>
    <div class="periodo" id="pk-${key}"></div>
  </div>`;
}
function niceTicks(a,b,n){const span=b-a||1;const step0=span/n;const mag=Math.pow(10,Math.floor(Math.log10(step0)));const st=[1,2,2.5,5,10].map(x=>x*mag).find(x=>x>=step0)||mag*10;const out=[];for(let v=Math.ceil(a/st)*st;v<=b+1e-9;v+=st)out.push(+v.toFixed(6));return out}
function lowerBound(pts,ts){let lo=0,hi=pts.length;while(lo<hi){const m=(lo+hi)>>1;if(pts[m].ts<ts)lo=m+1;else hi=m}return lo}
function drawChart(key){
  const c=CH[key];const el=document.getElementById('ch-'+key);if(!el)return;
  const W=el.clientWidth,H=el.clientHeight;const padR=60,padB=22,padT=10;const iw=W-padR,ih=H-padB-padT;
  const [v0,v1]=ui.view[key];
  const i0=lowerBound(c.pts,v0),i1=lowerBound(c.pts,v1+1);
  const vis=c.pts.slice(i0,i1);
  const startV=i0>0?c.pts[i0-1].v:0;
  let lo=Math.min(val(startV),0),hi=Math.max(val(startV),0);for(const p of vis){const v=val(p.v);if(v<lo)lo=v;if(v>hi)hi=v}
  if(hi-lo<(money()?600:2)){hi+=money()?300:1;lo-=money()?300:1}
  const padY=(hi-lo)*.08;lo-=padY;hi+=padY;
  const X=t=>(t-v0)/(v1-v0)*iw, Yv=v=>padT+(hi-v)/(hi-lo)*ih;
  let d;let prev=startV;
  if(vis.length>iw*1.5){ // muchas apuestas: una columna por píxel (mín, máx y último)
    const cols=new Map();for(const p of vis){const x=Math.round(X(p.ts));let o=cols.get(x);if(!o){o={mn:p.v,mx:p.v,first:p.v};cols.set(x,o)}o.mn=Math.min(o.mn,p.v);o.mx=Math.max(o.mx,p.v);o.last=p.v}
    const seg=[[0,Yv(val(startV))]];for(const [x,o] of cols){seg.push([x,Yv(val(prev))]);seg.push([x,Yv(val(o.mx))]);seg.push([x,Yv(val(o.mn))]);seg.push([x,Yv(val(o.last))]);prev=o.last}
    seg.push([iw,Yv(val(prev))]);d='M'+seg.map(q=>q[0].toFixed(1)+' '+q[1].toFixed(1)).join(' L');
  }else{
    const line=[[X(v0),Yv(val(startV))]];
    for(const p of vis){line.push([X(p.ts),Yv(val(prev))]);line.push([X(p.ts),Yv(val(p.v))]);prev=p.v}
    line.push([iw,Yv(val(prev))]);d='M'+line.map(q=>q[0].toFixed(1)+' '+q[1].toFixed(1)).join(' L');
  }
  const y0=Yv(0);const up=prev>=startV;const col=up?css('--win'):css('--loss');
  const yt=niceTicks(lo,hi,4);
  const span=v1-v0;const maxL=Math.max(2,Math.floor(iw/70));const stepD=[1,2,3,7,14,30,61,91,182,365].find(x=>span/DIA/x<=maxL)||730;
  const xt=[];let t0=new Date(v0);t0=Date.UTC(t0.getUTCFullYear(),t0.getUTCMonth(),t0.getUTCDate()+1);
  if(stepD>=30){t0=Date.UTC(new Date(v0).getUTCFullYear(),new Date(v0).getUTCMonth()+1,1)}
  for(let t=t0;t<v1;){if(X(t)>18&&X(t)<iw-18)xt.push(t);if(stepD>=30){const dd=new Date(t);t=Date.UTC(dd.getUTCFullYear(),dd.getUTCMonth()+Math.round(stepD/30),1)}else t+=DIA*stepD}
  const sel=ui.sel[key];
  const showDots=vis.length<=160;
  let svg=`<svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">
   <defs><linearGradient id="gf-${key}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${col}" stop-opacity=".22"/><stop offset="1" stop-color="${col}" stop-opacity="0"/></linearGradient><clipPath id="cp-${key}"><rect x="0" y="0" width="${iw}" height="${H-padB}"/></clipPath></defs>
   ${yt.map(v=>`<line x1="0" x2="${iw}" y1="${Yv(v)}" y2="${Yv(v)}" stroke="${css('--line')}" stroke-width="1"/><text class="axis" x="${iw+6}" y="${Yv(v)+3.5}">${money()?fmtMoney(v):fmtDec(v,Math.abs(v)<10?1:0)}</text>`).join('')}
   ${xt.map(t=>`<text class="axis" x="${X(t)}" y="${H-6}" text-anchor="middle">${stepD>=30?MES[new Date(t).getUTCMonth()]+' '+String(new Date(t).getUTCFullYear()).slice(2):dlabel(t)}</text>`).join('')}
   <g clip-path="url(#cp-${key})">
    <line x1="0" x2="${iw}" y1="${y0}" y2="${y0}" stroke="${css('--muted')}" stroke-dasharray="3 4" stroke-width="1"/>
    <path d="${d} L${iw} ${H-padB} L0 ${H-padB} Z" fill="url(#gf-${key})"/>
    <path d="${d}" fill="none" stroke="${col}" stroke-width="2" stroke-linejoin="round"/>
    ${showDots?vis.map(p=>`<circle cx="${X(p.ts)}" cy="${Yv(val(p.v))}" r="${p.id===sel?6:3}" fill="${p.res==='G'?css('--win'):p.res==='P'?css('--loss'):css('--muted')}" stroke="${css('--surface')}" stroke-width="${p.id===sel?2.5:1}"/>`).join(''):''}
   </g>`;
  const sp=sel&&vis.find(p=>p.id===sel);
  if(sp){const x=X(sp.ts),y=Yv(val(sp.v));const lbl=fmtGan(sp.r);const tw=lbl.length*7+14;const tx=Math.min(Math.max(x-tw/2,0),iw-tw);
    svg+=`<line x1="${x}" x2="${x}" y1="${padT}" y2="${H-padB}" stroke="${css('--muted')}" stroke-width="1" stroke-dasharray="2 3"/>
    ${showDots?'':`<circle cx="${x}" cy="${y}" r="6" fill="${sp.res==='G'?css('--win'):css('--loss')}" stroke="${css('--surface')}" stroke-width="2.5"/>`}
    <rect x="${tx}" y="${padT}" width="${tw}" height="20" rx="5" fill="${sp.res==='G'?css('--win'):css('--loss')}"/><text x="${tx+tw/2}" y="${padT+14}" text-anchor="middle" font-family="${css('--f-num')}" font-size="11.5" font-weight="600" fill="${css('--surface')}">${lbl}</text>`}
  const yl=Yv(val(prev));svg+=`<rect x="${iw+1}" y="${yl-9}" width="${padR-2}" height="18" rx="4" fill="${col}"/><text x="${iw+padR/2}" y="${yl+4}" text-anchor="middle" font-family="${css('--f-num')}" font-size="10.5" font-weight="600" fill="${css('--surface')}">${money()?fmtMoney(val(prev)):fmtDec(prev,Math.abs(prev)<100?1:0)}</text>`;
  el.innerHTML=svg+'</svg>';
  el._X={iw,v0,v1,vis,X};
  drawNav(key);updatePeriod(key);
}
function drawNav(key){
  const c=CH[key];const el=document.getElementById('nv-'+key);if(!el)return;
  const W=el.clientWidth,H=el.clientHeight;const iw=W-60;const [f0,f1]=c.full;const [v0,v1]=ui.view[key];
  let lo=0,hi=0;for(const p of c.pts){if(p.v<lo)lo=p.v;if(p.v>hi)hi=p.v}if(hi===lo)hi=lo+1;
  const X=t=>(t-f0)/(f1-f0)*iw,Y=v=>4+(hi-v)/(hi-lo)*(H-8);
  const step=Math.max(1,Math.floor(c.pts.length/(iw*2)));const q=[[X(f0),Y(0)]];
  for(let i=0;i<c.pts.length;i+=step)q.push([X(c.pts[i].ts),Y(c.pts[i].v)]);
  if(c.pts.length)q.push([iw,Y(c.pts[c.pts.length-1].v)]);
  const d='M'+q.map(z=>z[0].toFixed(1)+' '+z[1].toFixed(1)).join(' L');
  const a=Math.max(0,X(v0)),b=Math.min(iw,X(v1));
  el.innerHTML=`<svg viewBox="0 0 ${W} ${H}"><rect x="0" y="0" width="${iw}" height="${H}" rx="6" fill="${css('--surface-2')}"/>
   <path d="${d}" fill="none" stroke="${css('--muted')}" stroke-width="1.2"/>
   <rect x="0" y="0" width="${a}" height="${H}" fill="${css('--bg')}" opacity=".7"/><rect x="${b}" y="0" width="${iw-b}" height="${H}" fill="${css('--bg')}" opacity=".7"/>
   <rect x="${a}" y="1" width="${Math.max(b-a,2)}" height="${H-2}" rx="5" fill="none" stroke="${css('--accent')}" stroke-width="2"/>
   <rect x="${a-5}" y="${H/2-12}" width="10" height="24" rx="3" fill="${css('--accent')}"/><rect x="${b-5}" y="${H/2-12}" width="10" height="24" rx="3" fill="${css('--accent')}"/>
   <text class="axis" x="${iw+6}" y="${H/2+4}">${Math.round((v1-v0)/DIA)} días</text></svg>`;
  el._N={iw,f0,f1,a,b};
}
function updatePeriod(key){
  const c=CH[key];const [v0,v1]=ui.view[key];const st=stats(c.list,ui.useAdj,v0,v1);const all=stats(c.list,ui.useAdj);
  const hl=document.getElementById('hl-'+key),pk=document.getElementById('pk-'+key);
  if(hl){
    if(money()){const fin=ui.capital+all.gan*ui.porSenal;hl.innerHTML=`<span class="label">Empezaste con ${fmtMoney(ui.capital)} · hoy</span><span class="big ${cls(all.gan)}">${fmtMoney(fin)}</span><span class="sub ${cls(all.gan)}">${fmtSM(all.gan*ui.porSenal)} (${fmtRoi(all.gan*ui.porSenal/ui.capital)} sobre el capital)</span>`}
    else hl.innerHTML=`<span class="label">Ganancia total</span><span class="big ${cls(all.gan)}">${fmtU(all.gan)}</span><span class="sub ${cls(all.roi)}">ROI ${fmtRoi(all.roi)} · ${fmtN(all.dec)} apuestas con resultado</span>`;
  }
  if(pk)pk.innerHTML=`<div class="kpi" style="grid-column:1/-1;padding:6px 10px;background:var(--surface-2);border:0"><span class="label">En el período que estás mirando · ${dlabel(v0,v1-v0)} al ${dlabel(Math.min(v1,END),v1-v0)}</span></div>
   <div class="kpi"><span class="label">Señales</span><span class="v">${fmtN(st.n)}</span></div>
   <div class="kpi"><span class="label">Acierto</span><span class="v">${fmtPct(st.pct)}</span></div>
   <div class="kpi"><span class="label">Ganancia</span><span class="v ${cls(st.gan)}">${st.dec?fmtGan(st.gan):'—'}</span></div>
   <div class="kpi"><span class="label">ROI</span><span class="v ${cls(st.roi)}">${fmtRoi(st.roi)}</span></div>`;
  document.querySelectorAll(`[data-preset][data-key="${key}"]`).forEach(b=>b.setAttribute('aria-pressed','false'));
}
function setView(key,a,b){const [f0,f1]=CH[key].full;const minSpan=DIA*1.5;
  if(b-a<minSpan){const m=(a+b)/2;a=m-minSpan/2;b=m+minSpan/2}
  const span=b-a;if(span>f1-f0){a=f0;b=f1}else{if(a<f0){a=f0;b=f0+span}if(b>f1){b=f1;a=f1-span}}
  ui.view[key]=[a,b];drawChart(key)}
function selectAt(key,clientX){
  const el=document.getElementById('ch-'+key);const m=el._X;if(!m||!m.vis.length)return;
  const x=clientX-el.getBoundingClientRect().left;const t=m.v0+x/m.iw*(m.v1-m.v0);
  let i=lowerBound(m.vis,t);let best=null,bd=1e9;
  for(const j of [i-1,i,i+1]){const p=m.vis[j];if(!p)continue;const dd=Math.abs(m.X(p.ts)-x);if(dd<bd){bd=dd;best=p}}
  if(best&&bd<40){ui.sel[key]=best.id;drawChart(key);showDetail(key,best.id)}
}
async function showDetail(key,id){const box=document.getElementById('det-'+key);if(!box)return;const p=PI[id];
  if(!DET[p.g]){box.innerHTML='<div class="detail-empty">Cargando la apuesta…</div>';await loadGroup(p.g)}
  if(document.getElementById('det-'+key))box.innerHTML=pickCard(p,ui.mode==='ajustar',true)}
function wireChart(key){
  const el=document.getElementById('ch-'+key),nv=document.getElementById('nv-'+key);if(!el)return;
  const ptr=new Map();let start=null,moved=false,pinch=null;
  el.addEventListener('pointerdown',e=>{el.setPointerCapture(e.pointerId);ptr.set(e.pointerId,e.clientX);moved=false;
    if(ptr.size===1)start={x:e.clientX,view:ui.view[key].slice()};
    if(ptr.size===2){const xs=[...ptr.values()];pinch={d:Math.abs(xs[0]-xs[1])||1,view:ui.view[key].slice(),mid:(xs[0]+xs[1])/2}}});
  el.addEventListener('pointermove',e=>{if(!ptr.has(e.pointerId))return;ptr.set(e.pointerId,e.clientX);const m=el._X;
    if(ptr.size===2&&pinch){const xs=[...ptr.values()];const d=Math.abs(xs[0]-xs[1])||1;const [a,b]=pinch.view;const span=(b-a)*pinch.d/d;
      const frac=(pinch.mid-el.getBoundingClientRect().left)/m.iw;const center=a+(b-a)*frac;moved=true;setView(key,center-span*frac,center+span*(1-frac));return}
    if(start){const dx=e.clientX-start.x;if(Math.abs(dx)>6)moved=true;if(moved){const [a,b]=start.view;const dt=-dx/m.iw*(b-a);setView(key,a+dt,b+dt)}}});
  const end=e=>{const wasPinch=ptr.size>1;ptr.delete(e.pointerId);if(ptr.size<2)pinch=null;
    if(ptr.size===0){if(!moved&&!wasPinch&&e.type==='pointerup')selectAt(key,e.clientX);start=null}};
  el.addEventListener('pointerup',end);el.addEventListener('pointercancel',end);
  el.addEventListener('wheel',e=>{e.preventDefault();const m=el._X;const [a,b]=ui.view[key];const frac=(e.clientX-el.getBoundingClientRect().left)/m.iw;
    const k=e.deltaY>0?1.2:1/1.2;const span=(b-a)*k;const c=a+(b-a)*frac;setView(key,c-span*frac,c+span*(1-frac))},{passive:false});
  let drag=null;
  nv.addEventListener('pointerdown',e=>{nv.setPointerCapture(e.pointerId);const n=nv._N;const x=e.clientX-nv.getBoundingClientRect().left;
    const mode=Math.abs(x-n.a)<16?'a':Math.abs(x-n.b)<16?'b':(x>n.a&&x<n.b)?'move':'jump';
    drag={mode,x0:x,view:ui.view[key].slice()};
    if(mode==='jump'){const t=n.f0+x/n.iw*(n.f1-n.f0);const [a,b]=ui.view[key];setView(key,t-(b-a)/2,t+(b-a)/2);drag.mode='move';drag.view=ui.view[key].slice()}});
  nv.addEventListener('pointermove',e=>{if(!drag)return;const n=nv._N;const x=e.clientX-nv.getBoundingClientRect().left;const dt=(x-drag.x0)/n.iw*(n.f1-n.f0);const [a,b]=drag.view;
    if(drag.mode==='move')setView(key,a+dt,b+dt);else if(drag.mode==='a')setView(key,Math.min(a+dt,b-DIA*1.5),b);else setView(key,a,Math.max(b+dt,a+DIA*1.5))});
  const nend=()=>{drag=null};nv.addEventListener('pointerup',nend);nv.addEventListener('pointercancel',nend);
}
function mountCharts(){Object.keys(CH).forEach(k=>{if(document.getElementById('ch-'+k)){drawChart(k);wireChart(k)}})}
let rz;window.addEventListener('resize',()=>{clearTimeout(rz);rz=setTimeout(()=>Object.keys(CH).forEach(k=>drawChart(k)),120)});
try{matchMedia('(prefers-color-scheme: dark)').addEventListener('change',()=>Object.keys(CH).forEach(k=>drawChart(k)))}catch(e){}

function spark(list,w=84,h=26){
  const pts=series(list,true);if(pts.length<2)return '';
  const step=Math.max(1,Math.floor(pts.length/w));const vs=[0];for(let i=0;i<pts.length;i+=step)vs.push(pts[i].v);vs.push(pts[pts.length-1].v);
  let lo=0,hi=0;for(const v of vs){if(v<lo)lo=v;if(v>hi)hi=v}const n=vs.length;
  const d=vs.map((v,i)=>(i/(n-1)*w).toFixed(1)+' '+(2+(hi-v)/((hi-lo)||1)*(h-4)).toFixed(1)).join(' L');
  const col=vs[n-1]>=0?'var(--win)':'var(--loss)';
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><path d="M${d}" fill="none" stroke="${col}" stroke-width="1.6" stroke-linejoin="round"/></svg>`;
}

/* ---------- vistas ---------- */
function render(){
  const r=route();const login=r==='login'||!META;
  document.getElementById('loginView').hidden=!login;document.getElementById('app').hidden=login;
  document.querySelectorAll('[data-unit]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.unit===ui.unit)));
  if(login)return;
  const top=r.startsWith('g-')?'grupos':r;
  document.getElementById('sideNav').innerHTML=navHtml(top,'nav');
  document.getElementById('tabBar').innerHTML=navHtml(top,'tab');
  for(const k in CH)delete CH[k];
  const m=document.getElementById('main');
  const gid=r.startsWith('g-')?r.slice(2):null;
  if(r==='grupos')m.innerHTML=vGrupos();
  else if(r==='resultados')m.innerHTML=vResultados();
  else if(gid&&GI[gid]){if(!DET[gid]&&PG[gid].length){m.innerHTML='<div class="card pad muted">Cargando el grupo…</div>';loadGroup(gid).then(()=>{if(route()==='g-'+gid)render()});return}m.innerHTML=vGrupo(GI[gid])}
  else m.innerHTML=vInicio();
  mountCharts();
  Object.keys(CH).forEach(k=>{if(ui.sel[k]&&PI[ui.sel[k]])showDetail(k,ui.sel[k])});
}
function moneyCfg(){return money()?`<div class="cfg card pad" style="padding:10px 12px"><label for="cap">Capital inicial <input id="cap" type="number" inputmode="numeric" value="${ui.capital}" data-cfg="capital"></label><label for="pxs">Por señal <input id="pxs" type="number" inputmode="numeric" value="${ui.porSenal}" data-cfg="porSenal"></label><span class="muted">Cambialos y se recalcula todo.</span></div>`:''}
const PGF={};
const gList=g=>{const l=PG[g.id]||[];if(ui.pagas)return l;let c=PGF[g.id];if(!c){c=l.filter(p=>!p.paga);PGF[g.id]=c}return c};
const lastTs=g=>{const l=gList(g);return l.length?l[l.length-1].ts:null};
const hace=ts=>{if(ts==null)return '';const d=(Date.now()-3*36e5-ts)/DIA;if(d<1/24)return 'hace minutos';if(d<1)return 'hace '+Math.max(1,Math.round(d*24))+' h';if(d<2)return 'ayer';if(d<60)return 'hace '+Math.round(d)+' días';if(d<730)return 'hace '+Math.round(d/30)+' meses';return 'hace '+Math.round(d/365)+' años'};
const fechaCorta=ts=>{const x=new Date(ts);return String(x.getUTCDate()).padStart(2,'0')+'/'+String(x.getUTCMonth()+1).padStart(2,'0')+'/'+String(x.getUTCFullYear()).slice(2)};
const nPagas=g=>(PG[g.id]||[]).filter(p=>p.paga).length;
function pagasSeg(n){if(!n)return '';return `<div class="row between" style="gap:8px"><div class="seg" role="group" aria-label="Qué apuestas contar"><button type="button" data-pagas="0" aria-pressed="${!ui.pagas}">Solo gratis</button><button type="button" data-pagas="1" aria-pressed="${ui.pagas}">Gratis + pagas</button></div><span class="muted" style="font-size:.78rem">${ui.pagas?'Contando también '+fmtN(n)+' apuestas pagas.':fmtN(n)+' apuestas pagas ocultas.'}</span></div>`}
const secGroups=id=>G.filter(g=>secOf(g)===id);
const SECP={};
function secSignals(id){const k=id+'|'+LOGr().length+'|'+ui.pagas;if(SECP[id]&&SECP[id].k===k)return SECP[id].l;const l=[];secGroups(id).forEach(g=>{for(const p of gList(g))l.push(p)});l.sort((a,b)=>a.ts-b.ts);SECP[id]={k,l};return l}
function vInicio(){
  const todos=[...secSignals('deportes'),...secSignals('casino')].sort((a,b)=>a.ts-b.ts);
  const secCards=SECS.map(s=>{const gs=secGroups(s.id);const l=s.id==='sindef'?[]:secSignals(s.id);const st=stats(l,true);
    return `<button type="button" class="sec" data-sec="${s.id}"><span class="row between" style="flex-wrap:nowrap"><span class="ico">${IC[s.ico]}</span>${spark(l,64,22)}</span><span class="label">${s.short}</span><span class="big">${gs.length}</span><span class="muted" style="font-size:.8rem">grupos${st.dec?` · <b class="num ${cls(st.gan)}">${fmtGan(st.gan)}</b>`:''}</span></button>`}).join('');
  const ranked=G.map(g=>({g,st:stats(gList(g),true)})).filter(x=>x.st.dec>=30).sort((a,b)=>b.st.roi-a.st.roi).slice(0,5);
  const leidos=G.filter(g=>gList(g).length).length;
  return `
  <div class="stack" style="gap:4px"><h1>Hola</h1><span class="muted">${G.length} grupos de apuestas · ${leidos} con señales leídas · ${fmtN(P.length)} señales · datos al ${fdate(META.generado)}</span></div>
  ${moneyCfg()}
  ${pagasSeg(P.filter(p=>p.paga).length)}
  ${chartBlock('todo',todos)}
  <div id="det-todo"></div>
  <section class="secgrid" aria-label="Secciones">${secCards}</section>
  <section class="card">
    <div class="pad row between"><h2>Mejores grupos</h2><button class="btn" type="button" data-go="resultados">Ver todos</button></div>
    <div class="glist">${ranked.length?ranked.map(x=>groupRow(x.g)).join(''):'<div class="pad muted">Todavía no hay grupos con 30 apuestas o más con resultado.</div>'}</div>
    <div class="pad muted" style="font-size:.8rem">Solo entran grupos con 30 apuestas o más con resultado, para que la comparación sea justa.</div>
  </section>
  <p class="muted" style="margin:0;font-size:.8rem">Los grupos de trading y cripto se suman más adelante.</p>`;
}
function groupRow(g){
  const l=gList(g);const st=stats(l,true);const s=state();const cl=s.clasif[g.id];
  const right=st.dec?`${spark(l)}<span class="num ${cls(st.roi)}" style="font-weight:600;font-size:.85rem">${fmtRoi(st.roi)}</span>`:cl?`<span class="pill p-adj">${esc(SECS.find(x=>x.id===SECMAP[cl.sec])?.short||'Otra cosa')}</span>`:l.length?'<span class="pill p-pend">Sin resultados</span>':'<span class="pill p-pend">Sin señales</span>';
  return `<button type="button" class="grow" data-go="g-${g.id}"><span class="av">${esc(initials(g.nombre))}</span><span style="min-width:0"><div class="gname">${esc(g.nombre)}</div>${lastTs(g)!=null?`<div class="muted" style="font-size:.75rem">Última apuesta: ${fechaCorta(lastTs(g))} · ${hace(lastTs(g))}</div>`:''}<div class="gmeta"><span>${esc(cl&&cl.texto?cl.texto:(g.deporte||g.subtipo||''))}</span>${g.miembros?`<span>${fmtK(g.miembros)} miembros</span>`:''}${l.length?`<span>${fmtN(l.length)} señales</span>`:''}${groupChanged(g.id)?'<span class="pill p-adj">ajustado</span>':''}</div></span><span class="gright">${right}</span></button>`;
}
function vGrupos(){
  const sec=SECS.find(s=>s.id===ui.sec)||SECS[0];const q=ui.q.trim().toLowerCase();
  let list=secGroups(sec.id).filter(g=>!q||g.nombre.toLowerCase().includes(q)||(g.subtipo||'').toLowerCase().includes(q)||(g.usuario||'').toLowerCase().includes(q));
  const sc=g=>{const st=stats(gList(g),true);return ui.orden==='roi'?(st.dec>=10?st.roi:-1e9+st.dec):ui.orden==='senales'?gList(g).length:-(g.nombre.localeCompare('')||0)};
  if(ui.orden==='nombre')list.sort((a,b)=>a.nombre.localeCompare(b.nombre));else if(ui.orden==='recientes')list.sort((a,b)=>(lastTs(b)??-1)-(lastTs(a)??-1));else list.sort((a,b)=>sc(b)-sc(a));
  return `
  <div class="stack" style="gap:4px"><h1>Grupos</h1><span class="muted">Cada grupo está en su sección. Tocá uno para ver su gráfico.</span></div>
  <div class="seg" role="group" aria-label="Sección">${SECS.map(s=>`<button type="button" data-sec-tab="${s.id}" aria-pressed="${s.id===sec.id}">${s.short} <span class="num muted">${secGroups(s.id).length}</span></button>`).join('')}</div>
  <input class="search" id="q" type="search" placeholder="Buscar grupo o tema" value="${esc(ui.q)}" aria-label="Buscar grupo">
  <div class="row between"><div class="muted" style="font-size:.8rem">Datos por señal: <b>${sec.tpl}</b></div>
   <div class="seg" role="group" aria-label="Ordenar">${[['recientes','Recientes'],['roi','Mejor ROI'],['senales','Más señales'],['nombre','A-Z']].map(([k,l])=>`<button type="button" data-orden="${k}" aria-pressed="${ui.orden===k}">${l}</button>`).join('')}</div></div>
  <section class="card"><div class="glist">${list.length?list.map(groupRow).join(''):'<div class="pad muted">Ningún grupo coincide con la búsqueda.</div>'}</div></section>`;
}
function notices(g,all){
  const out=[];const c=gcfg(g.id,true);
  const sinCuota=all.filter(p=>p.t==='dep'&&p.cuota==null).length;
  if(sinCuota){out.push(`<div class="notice"><span style="flex:1;min-width:200px">Este grupo <b>no dice la cuota</b> en ${sinCuota===all.length?'sus mensajes':fmtN(sinCuota)+' de sus '+fmtN(all.length)+' señales'}. Para calcular usamos la misma cuota en todas las ganadas. Si sabés la de alguna, cargala en esa apuesta.</span><label class="row" for="gc-${g.id}" style="gap:6px;font-weight:600">Cuota <input id="gc-${g.id}" type="number" step="0.01" inputmode="decimal" value="${c.cuota}" data-gcfg="cuota"></label></div>`)}
  if(all.some(p=>p.t==='bin'))out.push(`<div class="notice"><span style="flex:1;min-width:200px">Este grupo <b>no dice cuánto paga</b> cada operación ganada. Usamos ${Math.round(c.pago*100)}%, un promedio de lo que suelen pagar estas plataformas (entre 80% y 92%).</span><label class="row" for="gp-${g.id}" style="gap:6px;font-weight:600">Pago % <input id="gp-${g.id}" type="number" step="1" inputmode="numeric" value="${Math.round(c.pago*100)}" data-gcfg="pago"></label></div>`);
  if(all.some(p=>p.t==='cas'))out.push(`<div class="notice"><span style="flex:1;min-width:200px">Este grupo <b>no dice el monto ni el pago</b>. Usamos 1 unidad por jugada y un pago de ${Math.round(c.pago*100)}% (lo habitual en grande/chico).</span><label class="row" for="gp-${g.id}" style="gap:6px;font-weight:600">Pago % <input id="gp-${g.id}" type="number" step="1" inputmode="numeric" value="${Math.round(c.pago*100)}" data-gcfg="pago"></label></div>`);
  const gan=all.filter(p=>p.res==='G').length,per=all.filter(p=>p.res==='P').length;
  if(gan+per>=20&&per/(gan+per)<0.05)out.push(`<div class="notice"><span>En los mensajes de este grupo <b>casi no aparecen apuestas perdidas</b> (${fmtN(per)} de ${fmtN(gan+per)}). Puede que el grupo publique solo las ganadas, así que el acierto se ve más alto de lo que es en realidad.</span></div>`);
  const pend=all.filter(p=>p.res==='?').length;
  if(pend)out.push(`<div class="notice"><span><b>${fmtN(pend)} de ${fmtN(all.length)} señales no tienen resultado</b> en los mensajes del grupo, así que no suman ni restan en el gráfico.</span></div>`);
  return out.join('');
}
function head(g){const sec=SECS.find(x=>x.id===secOf(g))||SECS[0];
  return `<button type="button" class="btn" data-go="grupos" style="align-self:flex-start">← ${sec.name}</button>
  <div class="row" style="gap:14px;align-items:flex-start;flex-wrap:nowrap"><span class="av" style="width:52px;height:52px;font-size:1.1rem;flex:none">${esc(initials(g.nombre))}</span>
    <div class="stack" style="gap:4px;min-width:0"><h1 style="overflow-wrap:anywhere">${esc(g.nombre)}</h1>${lastTs(g)!=null?`<span class="muted" style="font-size:.85rem">Última apuesta: ${fdate(gList(g)[gList(g).length-1].f)} (${hace(lastTs(g))})</span>`:''}
    <div class="gmeta"><span class="pill p-acc">${esc(g.tipo_chat||'')}</span>${g.usuario?`<span>@${esc(g.usuario)}</span>`:''}<span>${esc(g.subtipo||'')}</span>${g.miembros?`<span>${fmtN(g.miembros)} miembros</span>`:''}<span>${fmtN(g.total)} mensajes guardados</span></div></div></div>
  ${g.deporte||g.estilo?`<div class="gmeta">${g.deporte?`<span class="pill p-acc">${esc(g.deporte)}</span>`:''}${g.estilo?`<span class="pill p-pend">${esc(g.estilo)}</span>`:''}${g.mercados?`<span>${esc(g.mercados)}</span>`:''}</div>`:''}
  ${g.descripcion?`<p class="muted" style="margin:0">${esc(g.descripcion)}</p>`:''}
  ${g.nota?`<div class="mode-note"><b>Cómo lo leemos.</b> ${esc(g.nota)}${g.acceso_nota?' '+esc(g.acceso_nota):''}</div>`:''}`}
function clasifBlock(g){const cl=state().clasif[g.id]||{};
  return `<section class="card pad stack clasif"><h2>¿De qué es este grupo?</h2><span class="muted" style="font-size:.85rem">Elegí la sección y escribí de qué trata. Con eso lo pasamos a su lugar y lo revisamos.</span>
      <div class="seg" role="group" aria-label="Sección del grupo">${[['deportes','Deportes'],['casino','Casino'],['trading','Trading'],['otro','Otra cosa']].map(([k,l])=>`<button type="button" data-clsec="${k}" aria-pressed="${cl.sec===k}">${l}</button>`).join('')}</div>
      <label for="cltxt" class="stack" style="gap:6px;font-weight:600;font-size:.85rem">De qué trata<textarea id="cltxt" placeholder="Ej.: tips de fútbol con cuota, apuestas de córners">${esc(cl.texto||'')}</textarea></label>
      <button type="button" class="btn primary" data-clsave="${g.id}" style="align-self:flex-start">Guardar</button>${cl.sec?`<span class="pill p-adj" style="align-self:flex-start">Guardado: ${esc({deportes:'Deportes',casino:'Casino',trading:'Trading',otro:'Otra cosa'}[cl.sec])}</span>`:''}</section>`}
function vGrupo(g){
  const s=state();const all=gList(g);const adj=ui.mode==='ajustar';
  const myChanges=LOGr().map((c,i)=>({c,i})).filter(({c})=>c.g===g.id);
  const showClasif=g.sec==='sindef';
  if(!all.length&&nPagas(g))return head(g)+pagasSeg(nPagas(g))+`<div class="card pad muted">Todas las apuestas de este grupo son pagas. Tocá “Gratis + pagas” para verlas.</div>`+notesBlock(g);
  if(!all.length)return head(g)+(showClasif?clasifBlock(g):'')+`<div class="card pad muted">${g.modo==='sin_senales'?'En este grupo no encontramos apuestas para medir.':'Todavía no encontramos señales en este grupo.'} Si ves que sí publica apuestas, contanos abajo cómo son y lo agregamos.</div>`+changesBlock(g,myChanges)+notesBlock(g);
  const bots=g.bots||[];
  const botChips=bots.length>1?`<div class="stack" style="gap:6px"><span class="label">Bots y estrategias (${bots.length}) ${adj?'· tocá uno para sacarlo o volver a ponerlo':''}</span><div class="chips">${bots.map(b=>{const off=s.offBots[g.id+'|'+b];return `<button type="button" class="chip ${off?'off':''}" aria-pressed="${!off}" data-bot="${esc(b)}">${esc(b)}</button>`}).join('')}</div></div>`:'';
  const key='g-'+g.id;const rev=all.slice().reverse();
  return head(g)+`
  ${showClasif?clasifBlock(g):''}
  ${moneyCfg()}
  ${pagasSeg(nPagas(g))}
  ${chartBlock(key,all)}
  <div id="det-${key}"><div class="detail-empty">Tocá un punto del gráfico para ver el detalle de esa apuesta.</div></div>
  ${notices(g,all)}
  <div class="row between">
    <div class="seg" role="group" aria-label="Modo"><button type="button" data-mode="ver" aria-pressed="${!adj}">Ver</button><button type="button" data-mode="ajustar" aria-pressed="${adj}">Ajustar</button></div>
  </div>
  ${adj?`<div class="mode-note"><b>Modo ajustar.</b> Podés cargar o corregir la cuota, borrar una apuesta y elegir qué bots cuentan. Se guarda aparte: lo que llegó de Telegram no se toca y todo se puede deshacer.</div>`:''}
  ${botChips}
  ${bots.length>1?botTable(g):''}
  <details class="card pad" ${ui.openList?'open':''} id="listdet"><summary>Ver lista de apuestas (${fmtN(all.length)})</summary><div class="picks" style="margin-top:10px">${rev.slice(0,ui.listN).map(p=>pickCard(p,adj)).join('')}</div>${rev.length>ui.listN?`<button type="button" class="btn" data-more="1" style="margin-top:10px">Ver ${Math.min(100,rev.length-ui.listN)} más</button>`:''}</details>
  ${changesBlock(g,myChanges)}
  ${notesBlock(g)}`;
}
function botTable(g){const s=state();
  const br=g.bots.map(b=>({b,l:gList(g).filter(p=>p.bot===b),off:ui.useAdj&&s.offBots[g.id+'|'+b]})).map(x=>Object.assign(x,{st:stats(x.l,ui.useAdj&&!x.off?true:false)}));
  br.sort((a,b)=>b.st.dec-a.st.dec);
  return `<section class="card"><div class="pad stack" style="gap:2px"><h2>Por bot</h2><span class="muted" style="font-size:.82rem">Están todos los bots. Los que sacaste en “Ajustar” aparecen marcados y no suman en el gráfico.</span></div>
    <div class="tablewrap"><table><thead><tr><th>Bot</th><th>Evolución</th><th>Señales</th><th>Acierto</th><th>Ganancia</th><th>ROI</th></tr></thead><tbody>${br.map(x=>`<tr><td>${esc(x.b)} ${x.off?'<span class="pill p-adj">sacado</span>':''}</td><td>${spark(x.l,70,22)}</td><td>${fmtN(x.st.n)}</td><td>${fmtPct(x.st.pct)}</td><td class="${cls(x.st.gan)}">${x.st.dec?fmtGan(x.st.gan):'—'}</td><td class="${cls(x.st.roi)}">${fmtRoi(x.st.roi)}</td></tr>`).join('')}</tbody></table></div></section>`}
function notesBlock(g){const l=NOTAS()[g.id]||[];
  return `<section class="card pad stack clasif" aria-label="Sugerencias"><h2>¿Qué mejorarías en este grupo?</h2><span class="muted" style="font-size:.85rem">Escribí lo que ves mal o lo que te gustaría que cambie: un resultado mal contado, una cuota que falta, un bot que no corresponde. Nos llega a nosotros y lo corregimos en este grupo.</span>
  <label for="nota-${g.id}" class="stack" style="gap:6px;font-weight:600;font-size:.85rem">Tu comentario<textarea id="nota-${g.id}" placeholder="Ej.: el 14/11 marcó perdida una que ganó 2-1"></textarea></label>
  <button type="button" class="btn primary" data-nota="${g.id}" style="align-self:flex-start">Enviar comentario</button>
  ${l.length?`<ul class="changes">${l.slice().reverse().map(n=>`<li><span><span class="muted num" style="font-size:.78rem">${esc(n.f)}</span><br>${esc(n.txt)}${n.respuesta?`<br><span class="muted" style="font-size:.82rem">Respuesta: ${esc(n.respuesta)}</span>`:''}</span><span class="pill ${n.estado==='Corregido'?'p-win':'p-pend'}">${esc(n.estado)}</span></li>`).join('')}</ul>`:''}</section>`}
function changesBlock(g,ch){return ch.length?`<section class="card pad stack"><div class="row between"><h2>Tus cambios en este grupo</h2><button type="button" class="btn danger" data-undoall="${g.id}">Volver todo al original</button></div><ul class="changes">${ch.map(({c,i})=>`<li><span>${changeText(c)}</span><button type="button" class="btn" data-undo="${i}">Deshacer</button></li>`).join('')}</ul></section>`:''}
function changeText(c){
  const nm=id=>{const p=PI[id];const d=p&&DET[p.g]&&DET[p.g][id];return esc(d&&(d.partido||d.mercado)||(p?fdate(p.f):id))};
  if(c.k==='val')return `Cuota de <b>${nm(c.id)}</b>: ${c.from==null?'vacía':fmtDec(c.from,2)} → <b class="num">${c.to==null?'vacía':fmtDec(c.to,2)}</b>`;
  if(c.k==='del')return `${c.on?'Borraste':'Restauraste'} <b>${nm(c.id)}</b>`;
  if(c.k==='bot')return `${c.off?'Sacaste':'Volviste a poner'} el bot <b>${esc(c.bot)}</b>`;
  if(c.k==='gcfg')return c.field==='cuota'?`Cuota supuesta del grupo: <b class="num">${fmtDec(c.to,2)}</b>`:`Pago supuesto del grupo: <b class="num">${Math.round(c.to*100)}%</b>`;
  if(c.k==='clasif')return `Lo clasificaste como <b>${esc({deportes:'Deportes',casino:'Casino',trading:'Trading',otro:'Otra cosa'}[c.sec]||c.sec)}</b>${c.texto?': '+esc(c.texto):''}`;
  return '';
}
function field(p,key,label,dec,editable){
  const s=state();const orig=p[key]??null;const v=s.val[p.id]&&key in s.val[p.id]?s.val[p.id][key]:orig;const changed=v!==orig;
  let shown=v==null?`<span class="muted">${key==='cuota'?'vacía (se usa '+fmtDec(gcfg(p.g,true).cuota,2)+')':'no lo dice'}</span>`:fmtDec(v,dec);
  if(editable)shown=`<input type="number" inputmode="decimal" step="any" id="in-${p.id}-${key}" data-edit="${p.id}" data-field="${key}" value="${v==null?'':v}" placeholder="vacía" aria-label="${label}">`;
  return `<div class="f ${changed?'adj':''}"><div class="k">${label}</div><div class="val">${shown}</div>${changed?`<div class="orig num">${orig==null?'vacía':fmtDec(orig,dec)}</div>`:''}</div>`;
}
function pickCard(p0,adj,big){
  const s=state();const del=!!s.del[p0.id];const botOff=p0.bot&&s.offBots[p0.g+'|'+p0.bot];
  const d=(DET[p0.g]&&DET[p0.g][p0.id])||{};
  const p=eff(p0,true);const r=result(p,true);
  const RES=`<div class="f"><div class="k">Resultado</div><div class="val">${p.res==='G'?'Ganó':p.res==='P'?'Perdió':p.res==='N'?'Nula':'—'}</div></div>`;
  const txt=(a,b)=>`<div class="f wide"><div class="k">${a}</div><div class="val" style="font-family:var(--f-body)">${b?esc(b):'<span class="muted">no lo dice</span>'}</div></div>`;
  let fields='';
  if(p.t==='cas')fields=txt('Juego',[d.juego,d.apuesta].filter(Boolean).join(' · '))+`<div class="f"><div class="k">Monto</div><div class="val">${d.monto!=null?fmtDec(d.monto,2):'<span class="muted">no lo dice</span>'}</div></div>${RES}`;
  else fields=txt('Mercado',d.mercado)+field(p0,'cuota','Cuota',2,adj)+RES;
  const g=GI[p.g];const ttl=d.partido||d.mercado||d.juego||'Señal del '+fdate(p.f);
  const tags=[big?`<span>${esc(g.nombre)}</span>`:'',p.bot?`<span class="pill p-acc">${esc(p.bot)}</span>`:'',p.paga?'<span class="pill p-adj">paga</span>':'',d.stake?`<span class="muted num" style="font-size:.75rem">stake ${esc(d.stake)}</span>`:'',botOff?'<span class="pill p-adj">bot sacado</span>':'',del?'<span class="pill p-adj">borrada</span>':''].join(' ');
  return `<article class="pick ${p.res}${del||botOff?' del':''}">
    <div class="row between" style="flex-wrap:nowrap;align-items:flex-start"><div class="stack" style="gap:3px;min-width:0"><span class="ptitle">${esc(ttl)}</span><span class="gmeta"><span>${fdate(p.f)}</span>${tags}</span></div>
    <div class="gright">${resPill(p.res)}<span class="num ${cls(r)}" style="font-size:.85rem;font-weight:600">${r==null?'':fmtGan(r)}</span></div></div>
    <div class="fields">${fields}</div>
    ${d.txt?`<details ${big?'open':''}><summary>Ver mensaje original</summary><div class="raw">${esc(d.txt)}</div>${d.res_txt?`<div class="muted" style="font-size:.8rem;margin-top:6px">Resultado tomado de: ${esc(d.res_txt)}</div>`:''}</details>`:''}
    ${adj?`<div class="pactions">${big&&route()!=='g-'+p.g?`<button type="button" class="btn" data-go="g-${p.g}">Ir al grupo</button>`:''}${del?`<button type="button" class="btn" data-del="${p0.id}" data-on="0">Restaurar</button>`:`<button type="button" class="btn danger" data-del="${p0.id}" data-on="1">Borrar apuesta</button>`}</div>`:big&&route()!=='g-'+p.g?`<div class="pactions"><button type="button" class="btn" data-go="g-${p.g}">Ir al grupo</button></div>`:''}
  </article>`;
}
function vResultados(){
  const sec=SECS.find(s=>s.id===ui.resSec&&s.id!=='sindef')||SECS[0];
  const rows=secGroups(sec.id).map(g=>({g,l:gList(g)})).map(x=>Object.assign(x,{st:stats(x.l,ui.useAdj)})).filter(x=>x.st.n);
  rows.sort((a,b)=>((b.st.dec>=10?b.st.roi:-9)-(a.st.dec>=10?a.st.roi:-9))||(b.st.dec-a.st.dec));
  return `
  <div class="stack" style="gap:4px"><h1>Resultados</h1><span class="muted">Todas las apuestas de la sección juntas. Se recalcula solo cuando ajustás algo.</span></div>
  <div class="row between">
    <div class="seg" role="group" aria-label="Sección">${SECS.filter(s=>s.id!=='sindef').map(s=>`<button type="button" data-res-sec="${s.id}" aria-pressed="${s.id===sec.id}">${s.short}</button>`).join('')}</div>
    <div class="seg" role="group" aria-label="Datos"><button type="button" data-adj="1" aria-pressed="${ui.useAdj}">Con mis cambios</button><button type="button" data-adj="0" aria-pressed="${!ui.useAdj}">Originales</button></div>
  </div>
  ${moneyCfg()}
  ${pagasSeg(secGroups(sec.id).reduce((a,g)=>a+nPagas(g),0))}
  ${chartBlock('sec-'+sec.id,secSignals(sec.id))}
  <div id="det-sec-${sec.id}"></div>
  <section class="card"><div class="pad stack" style="gap:2px"><h2>Ranking de grupos</h2><span class="muted" style="font-size:.82rem">Arriba los de mejor ROI con 10 apuestas o más con resultado. Están todos los grupos con señales.</span></div><div class="tablewrap"><table><thead><tr><th>Grupo</th><th>Evolución</th><th>Señales</th><th>Con resultado</th><th>Acierto</th><th>Ganancia</th><th>ROI</th></tr></thead><tbody>
  ${rows.map(x=>`<tr><td><a href="#g-${x.g.id}">${esc(x.g.nombre)}</a> ${ui.useAdj&&groupChanged(x.g.id)?'<span class="pill p-adj">ajustado</span>':''}</td><td>${spark(x.l,70,22)}</td><td>${fmtN(x.st.n)}</td><td>${fmtN(x.st.dec)}</td><td>${fmtPct(x.st.pct)}</td><td class="${cls(x.st.gan)}">${x.st.dec?fmtGan(x.st.gan):'—'}</td><td class="${cls(x.st.roi)}">${fmtRoi(x.st.roi)}</td></tr>`).join('')}
  </tbody></table></div></section>`;
}

/* ---------- carga ---------- */
async function loadGroup(gid){
  if(DET[gid])return DET[gid];
  try{const l=await getJSON('g/'+gid+'.json');const m={};l.forEach(s=>{m[skey(s)]=s});DET[gid]=m}catch(e){DET[gid]={}}
  return DET[gid];
}
const skey=s=>s.id+(s.sub!=null?'.'+s.sub:'');
async function loadAll(){
  META=await getJSON('radar.json');
  // solo grupos que publican avisos a los que se puede entrar (pedido del 29/11): los demás no se muestran
  G=META.grupos.filter(g=>g.senales>0).map(g=>Object.assign({},g,{id:String(g.id),sec:SECMAP[g.seccion]||'sindef'}));
  GI={};G.forEach(g=>GI[g.id]=g);
  P=[];PI={};PG={};
  G.forEach(g=>{PG[g.id]=[]});
  for(const [gid,rows] of Object.entries(META.s||{})){const g=GI[gid];if(!g)continue;
    for(const r of rows){ // [clave, fecha, res, cuota, bot#]
      const p={id:gid+':'+r[0],k:r[0],g:gid,f:r[1],ts:Date.parse(r[1].replace(' ','T')+'Z'),res:r[2],cuota:r[3]??null,bot:r[4]!=null&&r[4]>=0?g.bots[r[4]]:null,t:g.tipo==='cas'?'cas':g.tipo==='bin'?'bin':'dep',paga:r[5]===1};
      P.push(p);PI[p.id]=p;PG[gid].push(p)}}
  Object.values(PG).forEach(l=>l.sort((a,b)=>a.ts-b.ts));
  END=Date.parse(META.generado.replace(' ','T')+'Z');START=P.length?Math.min(...Object.values(PG).filter(l=>l.length).map(l=>l[0].ts)):END-90*DIA;
  // DET usa la clave del grupo + mensaje
  const _lg=loadGroup;
  loadGroup=async gid=>{if(DET[gid])return DET[gid];await _lg(gid);const m={};for(const [k,v] of Object.entries(DET[gid]))m[gid+':'+k]=v;DET[gid]=m;return m};
  await Store.load();S=null;
  document.getElementById('footData').innerHTML=`<span>Datos al ${fdate(META.generado)}</span><span>${G.length} grupos · ${fmtN(P.length)} señales</span>`;
}

/* ---------- eventos ---------- */
document.addEventListener('click',e=>{
  const t=e.target.closest('button,a');if(!t)return;const d=t.dataset;
  if(d.go){e.preventDefault();ui.listN=60;ui.openList=false;go(d.go);return}
  if(d.unit){ui.unit=d.unit;saveUi();render();return}
  if(d.preset){const k=d.key;const [f0,f1]=CH[k].full;if(d.preset==='todo')setView(k,f0,f1);else setView(k,f1-DIA*(+d.preset),f1);t.setAttribute('aria-pressed','true');return}
  if(d.sec){ui.sec=d.sec;saveUi();go('grupos');return}
  if(d.secTab){ui.sec=d.secTab;saveUi();render();return}
  if(d.pagas){ui.pagas=d.pagas==='1';for(const k in PGF)delete PGF[k];for(const k in ui.view)delete ui.view[k];saveUi();render();return}
  if(d.orden){ui.orden=d.orden;saveUi();render();return}
  if(d.resSec){ui.resSec=d.resSec;saveUi();render();return}
  if(d.adj){ui.useAdj=d.adj==='1';render();return}
  if(d.mode){ui.mode=d.mode;render();return}
  if(d.more){ui.listN+=100;ui.openList=true;const y=scrollY;render();scrollTo(0,y);return}
  if(d.bot!==undefined){if(ui.mode!=='ajustar'){ui.mode='ajustar';render();return}const g=route().slice(2);addChange({k:'bot',g,bot:d.bot,off:!state().offBots[g+'|'+d.bot]});return}
  if(d.del){addChange({k:'del',id:d.del,g:PI[d.del].g,on:d.on==='1'});return}
  if(d.undo){undo(+d.undo);return}
  if(d.undoall){Store.data.log=LOGr().filter(c=>c.g!==d.undoall);S=null;Store.save();render();return}
  if(d.clsec){document.querySelectorAll('[data-clsec]').forEach(b=>b.setAttribute('aria-pressed',String(b===t)));return}
  if(d.nota){const ta=document.getElementById('nota-'+d.nota);const txt=ta.value.trim();if(!txt){ta.focus();return}const n=new Date();const f=String(n.getDate()).padStart(2,'0')+'/'+String(n.getMonth()+1).padStart(2,'0')+'/'+n.getFullYear()+' '+String(n.getHours()).padStart(2,'0')+':'+String(n.getMinutes()).padStart(2,'0');(NOTAS()[d.nota]=NOTAS()[d.nota]||[]).push({f,txt,estado:'Pendiente'});Store.save();render();return}
  if(d.clsave){const b=document.querySelector('[data-clsec][aria-pressed="true"]');addChange({k:'clasif',g:d.clsave,sec:b?b.dataset.clsec:'otro',texto:document.getElementById('cltxt').value.trim()});return}
});
document.addEventListener('toggle',e=>{if(e.target.id==='listdet')ui.openList=e.target.open},true);
document.addEventListener('change',e=>{
  const i=e.target;const d=i.dataset||{};
  if(d.cfg){const v=parseFloat(i.value);if(v>0){ui[d.cfg]=v;saveUi();render()}return}
  if(d.gcfg){const g=route().slice(2);let v=parseFloat(String(i.value).replace(',','.'));if(!(v>0))return;if(d.gcfg==='pago')v=v/100;addChange({k:'gcfg',g,field:d.gcfg,to:v});return}
  if(d.edit){const p=PI[d.edit];const f=d.field;const v=i.value===''?null:parseFloat(i.value.replace(',','.'));
    const cur=(state().val[p.id]||{})[f];const before=cur!==undefined?cur:p[f];if(v===before||(v!==null&&isNaN(v)))return;
    addChange({k:'val',id:p.id,g:p.g,field:f,from:before??null,to:v})}
});
document.addEventListener('input',e=>{if(e.target.id==='q'){ui.q=e.target.value;const pos=e.target.selectionStart;render();const q=document.getElementById('q');if(q){q.focus();q.setSelectionRange(pos,pos)}}});
document.getElementById('logout').addEventListener('click',()=>{try{sessionStorage.removeItem('radar-ses')}catch(e){}location.hash='';location.reload()});

async function entrar(user,pass){
  if(CFG.cifrado){KEY=await deriveKey((user||'').trim().toLowerCase()+':'+pass)}
  else if(CFG.claveHash){const h=await sha256((user||'').trim().toLowerCase()+':'+pass);if(h!==CFG.claveHash)throw new Error('clave')}
  await loadAll();
}
document.getElementById('loginForm').addEventListener('submit',async e=>{e.preventDefault();
  const u=document.getElementById('user').value,p=document.getElementById('pass').value;const btn=e.target.querySelector('button');
  document.getElementById('lerr').hidden=true;btn.disabled=true;btn.textContent='Entrando…';
  try{await entrar(u,p);try{sessionStorage.setItem('radar-ses',JSON.stringify({u,p}))}catch(_){}if(route()==='login'||!location.hash)location.hash='inicio';render()}
  catch(err){META=null;document.getElementById('lerr').hidden=false;document.getElementById('lerr').textContent=err.message==='clave'||err.name==='OperationError'?'Usuario o contraseña incorrectos. Probá de nuevo.':'No se pudieron cargar los datos: '+err.message}
  finally{btn.disabled=false;btn.textContent='Entrar'}
});
window.addEventListener('hashchange',render);
(async()=>{
  let ses=null;try{ses=JSON.parse(sessionStorage.getItem('radar-ses')||'null')}catch(e){}
  if(!CFG.cifrado&&!CFG.claveHash)ses=ses||{u:'',p:''};
  if(ses){try{await entrar(ses.u,ses.p)}catch(e){META=null}}
  render();
})();
})();
