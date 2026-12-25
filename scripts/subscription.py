# dkbox-client-dns-settings-v1
from client_dns_settings import policy_for as client_dns_policy_for, render as client_dns_render
#!/usr/bin/env python3
"""Standalone owner pilot subscription. No x-ui upstream or database dependency."""
import base64
import hmac
import json
import os
import html
import hashlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urlsplit, parse_qs, quote
from client_policy import profile
from dns_policy import key_for as dns_key_for, apply as apply_dns

ROOT=Path('/opt/dkbox2')
GEO=Path('/var/lib/dkbox2/geo/current')
from node_config import load_node
NODE=load_node()
TITLE=f"DKBOX 2.0 \u2022 {NODE['owner']}"
COPY_SCRIPT='''(()=>{const a=document.getElementById("rawline-import"),copy=document.getElementById("copy-page");if(a&&copy){const url=copy.dataset.copyValue;if(url&&url.startsWith("https://")){a.href="rawline://addsub/"+btoa(url);a.hidden=false;}}})();
for (const copyButton of document.querySelectorAll('[data-copy-value]')) {
copyButton.addEventListener('click', async () => {
  const status = document.getElementById(copyButton.dataset.copyStatus);
  copyButton.disabled = true;
  status.textContent = '';
  const previous = copyButton.nextElementSibling;
  if (previous && previous.classList.contains('fallback-url')) previous.remove();
  let copied = false;
  try {
    await navigator.clipboard.writeText(copyButton.dataset.copyValue);
    copied = true;
  } catch (_) {
    const field = document.createElement('textarea');
    field.value = copyButton.dataset.copyValue;
    field.style.position = 'fixed';
    field.style.left = '-9999px';
    document.body.appendChild(field);
    field.focus(); field.select();
    try { copied = document.execCommand('copy'); } catch (_) {}
    field.remove();
  }
  if (!copied) {
    const field = document.createElement('textarea');
    field.value = copyButton.dataset.copyValue;
    field.readOnly = true;
    field.setAttribute('aria-label','Адрес подписки');
    field.className = 'fallback-url';
    copyButton.after(field);
    field.focus(); field.select();
  }
  status.textContent = copied ? 'Ссылка скопирована' : 'Ссылка выделена ниже — нажмите «Копировать».';
  copyButton.disabled = false;
});}
const $=s=>document.querySelector(s);
const paths={
layers:'M12 3 2 8l10 5 10-5z M2 12l10 5 10-5 M2 16l10 5 10-5',
arrow:'M6 18 18 6 M6 6h12v12',right:'M9 5l7 7-7 7',
info:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0 M12 11v5 M12 7.5v.1',
copy:'M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2z M4 16q-1 0-1-2V5q0-2 2-2h9q2 0 2 2',
download:'M12 3v12 M7 10l5 5 5-5 M4 16v3q0 2 2 2h12q2 0 2-2v-3',
}
const icon=(name,cls='')=>'<svg class="icon '+cls+'" viewBox="0 0 24 24" aria-hidden="true"><path d="'+paths[name]+'"/></svg>';
document.querySelectorAll('[data-i]').forEach(e=>e.outerHTML=icon(e.dataset.i,e.className));
function paint(){
 const c=$('#sky'),w=c.clientWidth,h=c.clientHeight;if(!w||!h)return;
 const ctx=c.getContext('2d'),d=2;if(!ctx)return;
 c.width=w*d;c.height=h*d;ctx.scale(d,d);
 const small=w<620,r=small?Math.min(w*.15,70):Math.min(w*.127,125),x=w-r*(small?1.12:1.55),y=small?55:h*.49;
 let seed=79;const random=()=>((seed=seed*16807%2147483647)/2147483647);
 function haze(x,y,rad,color){let g=ctx.createRadialGradient(x,y,0,x,y,rad);g.addColorStop(0,color);g.addColorStop(1,'#00000000');ctx.fillStyle=g;ctx.fillRect(0,0,w,h)}
 ctx.fillStyle='#0c0d19';ctx.fillRect(0,0,w,h);haze(x,y,r*3.1,'#5241bc');haze(x-r*.95,y-r*.95,r*1.7,'#22578f');
 for(let i=0;i<650;i++){
 let sx=w*random(),sy=h*random();ctx.fillStyle='rgba(220,225,255,'+random()*.8*(sx/w)+')';ctx.fillRect(sx,sy,random()*1.7,1)}
 ctx.save();ctx.translate(x,y);ctx.rotate(-.43);
 function orbit(rx,ry,a,b,color,width){ctx.beginPath();ctx.ellipse(0,0,r*rx,r*ry,0,a,b);ctx.strokeStyle=color;ctx.lineWidth=width;ctx.stroke()}
 for(let i=0;i<9;i++)orbit(1.7+i*.155,.36+i*.048,Math.PI,Math.PI*2,'rgba(188,190,255,'+(.35-i*.03)+')',.85)
 ctx.save();ctx.beginPath();ctx.arc(0,0,r,0,Math.PI*2);ctx.clip();
 let glow=ctx.createRadialGradient(.5*r,.77*r,0,.49*r,.75*r,1.9*r);
 ;[[0,'#090a22'],[.49,'#15133e'],[.7,'#443388'],[.89,'#9273ff'],[.96,'#96c9ff'],[1,'#d5feff']].forEach(([t,s])=>glow.addColorStop(t,s))
 ctx.fillStyle=glow;ctx.fillRect(-r,-r,2*r,2*r)
 for(let i=0;i<65;i++){ctx.beginPath();ctx.ellipse(0,r*(i/26-1.6),r*1.4,r*.65,0,0,Math.PI);ctx.strokeStyle='rgba(182,185,255,'+(.05+random()*.17)+')';ctx.lineWidth=.65;ctx.stroke()}
 for(let i=0;i<8000;i++){const a=random()*2*r-r,b=random()*2*r-r;ctx.fillStyle='rgba(230,225,255,'+random()*.19+')';ctx.fillRect(a,b,.8,.8)}
 ctx.restore()
 ctx.shadowColor='#9b8cff';ctx.shadowBlur=12;
 for(let i=0;i<9;i++)orbit(1.7+i*.155,.36+i*.048,0,Math.PI,'rgba(190,177,255,'+(.61-i*.064)+')',.85)
 orbit(1.94,.45,0,Math.PI,'#c7c3ff',1.45);orbit(1.83,.396,.7,2.7,'#eeeeff',.85)
 for(let [a,b,size] of [[-1.34,.32,3.8],[.71,.42,2.8],[-1.28,-.72,1.7],[.52,-1.23,1.8],[-1.94,-.35,1.3]]){
 ctx.beginPath();ctx.arc(r*a,r*b,size,0,Math.PI*2);ctx.fillStyle='#e3faff';ctx.fill()}
 ctx.restore()
 let fade=ctx.createLinearGradient(0,0,w,0);fade.addColorStop(0,'#0e0e1bee');fade.addColorStop(.4,'#0d0e1b92');fade.addColorStop(.74,'#0d0e1b00')
 ctx.fillStyle=fade;ctx.fillRect(0,0,w,h)
 if(small){let g=ctx.createLinearGradient(0,65,0,h);g.addColorStop(0,'#10102000');g.addColorStop(.17,'#101020a8');g.addColorStop(1,'#101020ef');ctx.fillStyle=g;ctx.fillRect(0,0,w,h)}
}
if(window.ResizeObserver)new ResizeObserver(paint).observe($('#sky'));
else paint();'''
COPY_SCRIPT_HASH=base64.b64encode(hashlib.sha256(COPY_SCRIPT.encode()).digest()).decode()


def browser_request(ua, accept, explicit_format=False, view=None, *, navigation=False):
    # The bare URL is the shareable page. Known subscription clients keep their
    # existing response; other clients can request a machine format explicitly.
    browser_ua=any(marker in ua.lower() for marker in ('mozilla/','applewebkit','chrome/','safari/','yabrowser/'))
    if view=='page' or navigation: return True
    # An embedded browser may append its host app's name (Incy/Rawline/Happ)
    # to a browser UA. Its HTML navigation still needs the human page.
    machine_clients=('incy','happ','rawline','v2ray','nextgateway','ngpanel/','podkop','mihomo','nekobox','nekoray','v2raytun','karing','streisand','shadowrocket','clash','sing-box','hiddify',
                     'curl','wget','python-requests','go-http-client')
    known=any(client in ua.lower() for client in machine_clients)
    if browser_ua and 'text/html' in accept.lower() and not (explicit_format and known): return True
    return not explicit_format and not known


def import_page(title, path, count):
    # Keep one address across the browser, clipboard and application imports.
    # Never derive a subscription origin from the request Host.
    base_url='https://'+NODE.get('subscription_address',NODE['address'])+path
    safe=html.escape(base_url,quote=True)
    name=html.escape(title.split(' • ',1)[-1])
    styles='''
*{box-sizing:border-box}
:root{--ink:#f5f6ff;--muted:#a0a5b7;--line:#23252f;--violet:#baacff;--aqua:#63e7de;--good:#58dfb3;--warning:#ffbe80;--bad:#ff929b;font:15px/1.45 "Segoe UI",system-ui,sans-serif;color:var(--ink);background:black;font-variant-numeric:tabular-nums}
body,h1,h2,h3,p,dl,dd{margin:0}body{padding:0 14px 22px}
button,input{color:inherit;font:inherit}button{border:0;cursor:pointer;background:none;padding:0;touch-action:manipulation;transition:filter .15s,background-color .15s;min-height:44px}
button:disabled{opacity:.42;cursor:default}
button:not(:disabled):hover{filter:brightness(1.14)}
button:not(:disabled):active{transform:translateY(1px)}
button:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid #b6a7ff;outline-offset:3px}
svg{display:block;flex-shrink:0}.icon{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}
.row,.split,.brand,.iconbox,.btn,.tap,.tag,.switch,.action,.logo,.meta{display:flex;align-items:center}
.row{gap:9px}.split{justify-content:space-between;gap:8px}.wrap{max-width:980px;margin:auto}
header{height:74px;padding:0 3px}.brand{gap:9px;font-weight:800;letter-spacing:1.1px;font-size:19px}
.logo{width:34px;height:34px;justify-content:center}
.tag{color:#b4b6c4;font-size:12px;gap:6px;border:1px solid #292932;border-radius:20px;padding:4px 11px;background:#0e0e14}
.tag b{color:var(--violet);font-weight:600}.hero{position:relative;isolation:isolate;overflow:hidden;padding:32px;border-radius:23px;background:#0c0d19;border:1px solid #2d2b46}
#sky{position:absolute;inset:0;z-index:-1;width:100%;height:100%}
.hero h1{font-size:38px;letter-spacing:-1.3px;font-weight:670;line-height:1.16;margin:9px 0}
.active{color:var(--good);display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600}
.dot{width:7px;height:7px;border-radius:50%;background:var(--good);box-shadow:0 0 11px #36ffbf99}
.meta{gap:8px;color:#c3c4db;font-size:14px}.meta .icon{width:16px;height:16px}
.actions{display:grid;grid-template-columns:1fr 1fr 1.24fr;gap:10px;margin-top:27px;max-width:645px}
.btn{border-radius:13px;background:#21222e;font-weight:600;justify-content:center;gap:9px;min-height:50px;padding:9px 15px;border:1px solid #323340;font-size:15px}
.btn.primary{background:#b4a1ff;color:#141123;border-color:#c3b4ff}
.btn.mint{background:#7be6d6;color:#0c2221;border-color:#8ef0e1}
.btn.copy{background:#191a2bea;backdrop-filter:blur(15px);border-color:#ffffff21}
.btn b{font-size:16px;display:grid;place-items:center;width:22px;height:22px;color:#c8bcff;background:#1a1539;border-radius:7px}
.btn.mint b{background:#103433;color:#8ef6e6}
.btn .arrow{margin-left:auto;width:16px;opacity:.73}
.hero .more{font-size:13px;gap:7px;color:#c7c6e0;display:inline-flex;align-items:center;margin-bottom:-13px;margin-top:3px}
.more .icon,.link .icon{width:16px;height:16px}
.grid{display:grid;grid-template-columns:1.08fr 1fr;gap:16px;margin-top:16px}
.card{background:#0e0f14;border:1px solid var(--line);border-radius:21px;padding:22px;min-width:0}
h2{font-size:19px;letter-spacing:-.4px;font-weight:650}h3{font-size:16px;font-weight:620}
.dim,small{color:var(--muted);font-size:13px}small{display:block}.link{color:var(--violet);display:flex;align-items:center;gap:4px;font-size:13px;font-weight:600}
@media(max-width:740px){
body{padding:0 12px 18px}header{height:61px;padding:0 4px}.brand{font-size:17px}.logo{width:30px;height:30px}.tag{font-size:11.5px}
.hero{padding:21px 17px 13px;border-radius:20px}.hero h1{font-size:31px;letter-spacing:-.9px;margin:5px 0 6px}.meta{font-size:12.5px;gap:5px}.meta button{gap:4px;text-shadow:0 1px 5px #000,0 1px 3px #000}.meta button svg{width:14px}.meta{color:#eeedfc}
.actions{margin-top:19px;grid-template-columns:1fr 1fr;gap:9px}
.btn{font-size:14px;min-height:47px;padding:9px 13px}.btn.copy{grid-column:1/-1}
.hero .more{width:100%;justify-content:center;margin:3px 0 -8px;min-height:40px}
}
@media(max-width:360px){body{padding-inline:8px}.card,.hero{padding-inline:13px}.switch button{padding:0 7px}.meta{font-size:12px}.btn{padding-inline:9px}.action{gap:9px}.tag{padding:4px 8px}}
.actions .btn{white-space:nowrap;gap:7px}.actions{max-width:706px}
@media(max-width:930px){.actions .btn:not(.copy){font-size:14px;padding-inline:9px}}
@media(max-width:740px){.actions .btn:not(.copy){font-size:13px}.actions .arrow{display:none}.meta{width:max-content}}
@media(max-width:370px){.actions .btn:not(.copy) b{display:none}.meta{font-size:11.5px;gap:3px}.meta .icon{width:13px}}
.install{margin-top:16px;padding:13px 22px 4px}
.install .split{height:36px}.install .link{min-width:51px;justify-content:end}
.apks,.stores{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.apks{margin-top:12px}
.install a{font-size:14px;text-decoration:none;display:flex;align-items:center;justify-content:center;min-height:44px;font-weight:600;touch-action:manipulation}
.install a:focus-visible{outline:2px solid #baacff;outline-offset:2px}
.install a:hover{filter:brightness(1.2)}
.apk{flex-direction:column;border-radius:13px;border:1px solid;gap:3px;padding:10px 0}
.apk.lilac{background:#211c34;color:#c5b6ff;border-color:#393050}
.apk.green{background:#122725;color:#81e8d9;border-color:#21413d}
.apk.blue{background:#142236;color:#94c4ff;border-color:#243957}
.apk span{display:flex;align-items:center;gap:6px}
.apk .icon{width:16px;height:16px;stroke-width:2}
.apk small{color:#c3c6d5;font-weight:400;font-size:12px}
.stores{grid-template-columns:1fr 1fr;position:relative}
.stores a{font-size:13px;color:#c5c6e2}
.stores a:hover{text-decoration:underline}
.stores:after{content:"";position:absolute;top:15px;left:50%;height:14px;border-left:1px solid #343646}
@media(min-width:741px){.install{display:grid;align-items:center;grid-template-columns:1fr 1.65fr;gap:0 20px;padding:16px 21px}.install .apks{grid-row:1/4;grid-column:2;margin:0}.install .stores{display:flex;gap:16px}.install .stores:after{content:none}.install .stores a{min-height:38px}.apk{padding:16px 0}.apk small{font-size:13px}}
@media(max-width:740px){.install{margin-top:12px;padding:11px 16px 2px}.apks{gap:7px}.install .dim{font-size:13px}}
@media(max-width:360px){.install{padding-inline:11px}.install h2{font-size:16px}.apks{gap:5px}.apk span{gap:3px}.apk .icon{width:14px}.apk small{font-size:11.5px}.stores a{font-size:12px}}
.slots,.slots-note{margin-top:16px;border-top:1px solid #303030;padding-top:14px}
.slots dl{display:grid;grid-template-columns:repeat(3,1fr);margin:10px 0;gap:6px}
.slots dl div{background:#121215;border-radius:12px;padding:10px;text-align:center}
.slots dt,.slots p,.slots-note{font-size:13px;color:#bbb}
.slots dd{margin:2px 0 0;font-weight:700;font-size:22px;font-variant-numeric:tabular-nums}
.slots dl div:last-child dd{color:#78efbc}
.slots details{margin:10px 0;border:0;padding:0}
.slots p{margin:6px 0 0}
body{margin:0;background:#000;color-scheme:dark;padding-bottom:24px}header{background:#000;padding-inline:3px}section{background:#000;min-width:0}
.hero h1{max-width:70%;overflow-wrap:anywhere}
a.btn{text-decoration:none}a.btn:hover{filter:brightness(1.09)}
.meta{flex-wrap:wrap;max-width:100%}.meta span{white-space:nowrap}
a:focus-visible{outline:2px solid var(--violet);outline-offset:3px}
summary{cursor:pointer;color:var(--violet);font-weight:550;padding:12px 0}
details p{font-size:14px;color:#c5c6db;line-height:1.55;margin-bottom:10px}
details button{color:var(--aqua);font-weight:600}
details+details{border-top:1px solid var(--line)}
.hero summary{color:#ddd9fc;font-size:14px}
.help{margin-top:14px;padding-block:6px}
.status{color:var(--good);display:block;text-align:center}
.status:not(:empty){padding:9px 0}
.fallback-url{width:100%;min-height:84px;word-break:break-all;grid-column:1/-1}
footer{text-align:center;color:var(--muted);font-size:13px;padding:20px 4px 0}
.slots,.slots-note{padding:18px;border:1px solid var(--line);border-radius:20px;background:#0e0f14}
.slots dl div{background:#191a26;min-width:0}.slots dt{overflow-wrap:anywhere}
.slots dd{color:var(--violet)}.slots summary{padding-bottom:2px}
@media(max-width:740px){.hero summary{text-align:center}.hero h1{max-width:66%}.hero details{padding-top:2px}}
.actions{grid-template-columns:repeat(3,minmax(0,1fr))}.actions .btn.copy{grid-column:1/-1}.btn.rawline{background:#83c1ff;border-color:#99cdff;color:#081d37}.btn.rawline b{background:#102e51;color:#b1d8ff}.btn.rawline[hidden]{display:none}@media(max-width:740px){.actions{grid-template-columns:repeat(2,minmax(0,1fr))}.btn.rawline{grid-column:1/-1}.btn.rawline .arrow{display:none}}
@media(max-width:370px){.install h2{font-size:16px}.slots{padding:12px}.slots dt{font-size:12px}}
'''
    return f'''<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#000000">
<meta name="referrer" content="no-referrer"><title>{html.escape(title)}</title>
<style>{styles}</style></head>
<body><main class="wrap">
<header class="split"><div class="brand"><div class="logo"><svg viewBox="0 0 36 36" width="100%" aria-hidden="true"><defs><linearGradient id="lg" x2="1" y2="1"><stop stop-color="#87f3e7"/><stop offset=".6" stop-color="#a691ff"/><stop offset="1" stop-color="#f8a9ff"/></linearGradient></defs><g stroke="url(#lg)" fill="none" stroke-width="2.4" transform="rotate(-32 18 18)"><circle cx="18" cy="18" r="11.5"/><ellipse cx="18" cy="18" rx="18" ry="5.2"/></g><circle cx="28" cy="5" r="2.6" fill="#87f3e7"/></svg></div>DKBOX</div>
<div class="tag">Моя подписка</div></header>
<div id="dash">
<section class="hero"><canvas id="sky" aria-hidden="true"></canvas>
<div class="active"><span class="dot"></span>Подписка активна</div>
<h1>{name}</h1>
<div class="meta"><i data-i="layers"></i><span>Профилей · <strong>{int(count)}</strong></span><span>· Обновляется раз в час*</span></div>
<div class="actions">
<a class="btn primary" href="incy://import/{safe}"><b aria-hidden="true">I</b>Добавить в Incy<i class="arrow" data-i="arrow"></i></a>
<a class="btn mint" href="happ://add/{safe}"><b aria-hidden="true">H</b>Добавить в Happ<i class="arrow" data-i="arrow"></i></a>
<a class="btn rawline" id="rawline-import" hidden><b aria-hidden="true">R</b>Добавить в Rawline<i class="arrow" data-i="arrow"></i></a>
<button class="btn copy" id="copy-page" data-copy-value="{safe}" data-copy-status="page-copy-status" type="button"><i data-i="copy"></i>Скопировать ссылку</button>
</div>
<small class="status" id="page-copy-status" role="status" aria-live="polite"></small>
<details><summary>Как добавить в другое приложение или роутер?</summary>
<p>Нажмите «Скопировать ссылку». В приложении откройте «Подписки», нажмите «+» и вставьте ссылку.</p>
</details></section>
<section class="card install" aria-labelledby="install-title">
<div class="split"><h2 class="row title" id="install-title"><i data-i="download"></i>Установить приложение</h2></div>
<p class="dim">Android · Загрузка APK с GitHub</p>
<div class="apks"><a class="apk lilac" href="https://github.com/INCY-DEV/incy-platforms/releases/download/latest/Incy.apk" rel="noopener noreferrer" referrerpolicy="no-referrer" aria-label="Скачать Incy APK, 65 МБ, GitHub"><span><i data-i="download"></i>Incy</span><small>APK · 65 МБ</small></a>
<a class="apk green" href="https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk" rel="noopener noreferrer" referrerpolicy="no-referrer" aria-label="Скачать Happ APK, 70 МБ, GitHub"><span><i data-i="download"></i>Happ</span><small>APK · 70 МБ</small></a>
<a class="apk blue" href="https://github.com/ttrroyy/RawlineMobile/releases/download/rawline-1.2.6/RawlineMobile-1.2.6-universal.apk" rel="noopener noreferrer" referrerpolicy="no-referrer" aria-label="Скачать Rawline APK, 473 МБ, GitHub"><span><i data-i="download"></i>Rawline</span><small>APK · 473 МБ</small></a></div>
<div class="stores"><a href="https://play.google.com/store/apps/details?id=llc.itdev.incy" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Incy · Google Play</a><a href="https://apps.apple.com/us/app/happ-proxy-utility/id6504287215" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Happ · App Store</a></div>
</section>
<!--dkbox-device-overview-->
<section class="card help">
<details><summary>Как установить приложение</summary>
<p>На Android выберите APK своего приложения и после загрузки нажмите «Открыть» в уведомлении браузера. Подтвердите установку и вернитесь к кнопкам импорта выше.</p>
<p>На iPhone установите Happ из App Store. На Android после установки Rawline нажмите «Добавить в Rawline».</p></details>
<details><summary>Как обновляется подписка</summary>
<p>* Раз в час, если в приложении включено автообновление с этим интервалом. Для немедленного обновления нажмите ↻ рядом с подпиской.</p></details>
</section></div>
<footer>Ссылка даёт доступ к вашим подключениям.<br>Не пересылайте её другим людям.</footer></main><script>{COPY_SCRIPT}</script></body></html>'''.encode()

def profile_title(c):
    return ('☁️ ' if c.get('warp_enabled') is True else '') + _profile_title(c)


def _profile_title(c):
    if c.get("warp_test"):
        return c["warp_test"]["label"]
    flags={'ru':'🇷🇺','fi':'🇫🇮','nl':'🇳🇱','de':'🇩🇪'}
    # dkbox-managed-connections-profile_title
    if c.get('managed_route'):
        from connection_policy import managed_title
        return managed_title(c)
    cascade=c.get('cascade','')
    if cascade:
        labels={
            'ru-fi-ipv4':'🇷🇺 → 🇫🇮 КАСКАД • IPv4',
            'ru-fi-ip4':'🇷🇺 → 🇫🇮 КАСКАД • IPv4',
            'ru-fi-ipv6':'🇷🇺 → 🇫🇮 КАСКАД • IPv6',
            'ru-fi-ip6':'🇷🇺 → 🇫🇮 КАСКАД • IPv6',
            'ru-fi-auto':'🇷🇺 → 🇫🇮 КАСКАД • AUTO 6→4',
            'ru-nl-ip4':'🇷🇺 → 🇳🇱 КАСКАД • IPv4',
            'ru-de-ip4':'🇷🇺 → 🇩🇪 КАСКАД • IPv4',
            'ru-de-ip6':'🇷🇺 → 🇩🇪 КАСКАД • IPv6',
            'ru-de-auto':'🇷🇺 → 🇩🇪 КАСКАД • AUTO 6→4',
        }
        label=labels[cascade]
    else:
        from node_identity import flag,country
        node=c.get('node_id') or (NODE['node'] if c['address']==NODE['address'] else c['address'].split('.')[0])
        label=flag(c.get('country_code') or country(node))+' ПРЯМОЙ • '+node.upper()
    if c.get('experimental'):label='🧪 ТЕСТ • '+label
    if c.get('matrix_variant'):return label+' • '+c['entry_transport_label']+' → '+c['relay_transport_label']+' 443'
    if c.get('relay_transport')=='xhttp-reality':return label+' • XHTTP TLS → XHTTP REALITY 443'
    if c.get('relay_transport')=='xhttp-mlkem':return label+' • XHTTP TLS → XHTTP TLS ML-KEM 443'
    if c.get('relay_transport')=='xhttp':return label+' • XHTTP TLS → XHTTP TLS 443'
    if c.get('transport')=='xhttp-reality':return label+' • VLESS XHTTP REALITY 443'
    if c.get('transport')=='grpc':return label+' • VLESS gRPC TLS 443'
    if c.get('transport')=='ws':return label+' • VLESS WS TLS 443'
    return label+(' • VLESS XHTTP TLS'+(' ML-KEM' if c.get('encryption','none')!='none' else '')+' 443' if c.get('transport')=='xhttp' else ' • VLESS RAW Reality Vision 443')


def vless(c):
    q={'encryption':'none','security':'reality','sni':c['sni'],'fp':'chrome',
       'pbk':c.get('public_key',''),'sid':c.get('short_id',''),'type':'tcp','flow':c.get('flow','')}
    if c.get('transport')=='xhttp':
        q={'encryption':'none','security':'tls','sni':c['sni'],'fp':'chrome','alpn':'h2','type':'xhttp','path':c['path'],'mode':'auto'}
    if c.get('transport')=='xhttp-reality':
        q.update(type='xhttp',path=c['path'],mode='auto');q.pop('flow',None)
    if c.get('transport')=='ws':
        q={'encryption':'none','security':'tls','sni':c['sni'],'fp':'chrome','alpn':'http/1.1','type':'ws','path':c['path'],'host':c['sni']}
    if c.get('transport')=='grpc':
        q={'encryption':'none','security':'tls','sni':c['sni'],'fp':'chrome','alpn':'h2','type':'grpc','serviceName':c['service_name'],'mode':'gun'}
    if c.get('encryption','none')!='none':
        if c.get('transport')!='xhttp' or not c['encryption'].startswith('mlkem768x25519plus.'):
            raise ValueError('Encryption experiment requires XHTTP and ML-KEM parameters')
        q['encryption']=c['encryption']
    return f"vless://{c['uuid']}@{c['address']}:443?{urlencode(q)}#{quote(profile_title(c))}"

def full_config(c):
    if not c.get('dial_ipv4') and c['address'] != NODE['address']:
        raise ValueError('Remote profile requires explicit dial_ipv4')
    dial_ip=c.get('dial_ipv4',NODE['ipv4'])
    policy=profile(NODE.get('subscription_address',NODE['address']),own_zones=NODE['own_zones'])
    rules=[{'type':'field','inboundTag':['client-dns'],'ip':['77.88.8.8'],'outboundTag':'direct'},
           {'type':'field','inboundTag':['client-dns'],'outboundTag':'proxy'},
           {'type':'field','port':'53','outboundTag':'dns-out'}]
    for group,tag in [('Block','block'),('Proxy','proxy'),('Direct','direct')]:
        for suffix,key in [('Sites','domain'),('Ip','ip')]:
            if policy[group+suffix]: rules.append({'type':'field',key:policy[group+suffix],'outboundTag':tag})
    result = {
      'remarks':profile_title(c),
      'log':{'loglevel':'warning'},
      'inbounds':[{'tag':'socks-in','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True},
                   'sniffing':{'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':True}}],
      'outbounds':[
        {'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':dial_ip,'port':443,'users':[{'id':c['uuid'],'encryption':'none','flow':c.get('flow','')}]}]},
         'streamSettings':{'network':'raw','security':'reality','realitySettings':{'serverName':c['sni'],'fingerprint':'chrome','publicKey':c.get('public_key',''),'shortId':c.get('short_id','')}}},
        {'tag':'direct','protocol':'freedom','streamSettings':{'sockopt':{'domainStrategy':'UseIPv4v6','happyEyeballs':{'prioritizeIPv6':False}}}},
        {'tag':'block','protocol':'blackhole'}, {'tag':'dns-out','protocol':'dns'}],
      'dns':{'hosts':{NODE['address']:NODE['ipv4'],NODE['site']:NODE['ipv4'],c['address']:dial_ip,c['sni']:dial_ip},
             'servers':[{'address':'https://77.88.8.8/dns-query','domains':policy['DirectSites'],'skipFallback':True,'timeoutMs':3000},
                        {'address':'https://1.1.1.1/dns-query','timeoutMs':3000}, {'address':'https://8.8.8.8/dns-query','timeoutMs':3000}],
             'enableParallelQuery':False,'disableFallback':False,'tag':'client-dns'},
      'routing':{'domainStrategy':'IPIfNonMatch','rules':rules}}

    if c.get('transport')=='xhttp':
        proxy=result['outbounds'][0]
        proxy['settings']['vnext'][0]['users'][0].pop('flow',None)
        proxy['streamSettings']={'network':'xhttp','security':'tls','tlsSettings':{'serverName':c['sni'],'fingerprint':'chrome','alpn':['h2']},'xhttpSettings':{'path':c['path'],'mode':'auto'}}
    if c.get('transport')=='xhttp-reality':
        proxy=result['outbounds'][0]
        proxy['settings']['vnext'][0]['users'][0].pop('flow',None)
        proxy['streamSettings']['network']='xhttp'
        proxy['streamSettings']['xhttpSettings']={'path':c['path'],'mode':'auto'}
    if c.get('transport')=='ws':
        proxy=result['outbounds'][0]
        proxy['settings']['vnext'][0]['users'][0].pop('flow',None)
        proxy['streamSettings']={'network':'ws','security':'tls','tlsSettings':{'serverName':c['sni'],'fingerprint':'chrome','alpn':['http/1.1']},'wsSettings':{'path':c['path'],'host':c['sni']}}
    if c.get('transport')=='grpc':
        proxy=result['outbounds'][0]
        proxy['settings']['vnext'][0]['users'][0].pop('flow',None)
        proxy['streamSettings']={'network':'grpc','security':'tls','tlsSettings':{'serverName':c['sni'],'fingerprint':'chrome','alpn':['h2']},'grpcSettings':{'serviceName':c['service_name'],'multiMode':False}}
    if c.get('encryption','none')!='none':
        if c.get('transport')!='xhttp' or not c['encryption'].startswith('mlkem768x25519plus.'):
            raise ValueError('Encryption experiment requires XHTTP and ML-KEM parameters')
        result['outbounds'][0]['settings']['vnext'][0]['users'][0]['encryption']=c['encryption']
    return result

def headers(packages, full=False, incy=True, supported=True, title=None, geo_host=None):
    from app_bypass import validate
    packages=validate(packages)
    h={'Profile-Title':'base64:'+base64.b64encode((title or TITLE).encode()).decode(),
       'Profile-Update-Interval':'1','Cache-Control':'no-store',
       'Per-App-Proxy-Enable':'1' if packages else '0','Per-App-Proxy-Mode':'bypass','Per-App-Proxy-List':','.join(packages)}
    if not supported:
        return {k:v for k,v in h.items() if not k.startswith('Per-App-')}
    if not full or incy:
        updated=int(max(Path(__file__).stat().st_mtime,(ROOT/'scripts/client_policy.py').stat().st_mtime,GEO.stat().st_mtime))
        p=profile(geo_host or NODE.get('subscription_address',NODE['address']),updated=updated,own_zones=NODE['own_zones']);p['Name']='DKBOX 2.0 • RU Direct • '+NODE['node'].upper()
        h['Routing']=('incy' if incy else 'happ')+'://routing/onadd/'+base64.b64encode(json.dumps(p,ensure_ascii=False,separators=(',',':')).encode()).decode()
        h['Routing-Geo-Update-Interval']='24'
        if not incy:
            h['Routing-Enable']='1';h['Per-App-Proxy-List-Set']=','.join(packages)
    return h


PROFILE_FILES=['pilot-client.json']+['direct-ru-xhttp-client.json','direct-ru-mlkem-client.json','direct-ru-xhttp-reality-client.json','direct-ru-ws-client.json','direct-ru-grpc-client.json','direct-fi-client.json','direct-fi-xhttp-client.json','direct-fi-ws-client.json','direct-fi-grpc-client.json','direct-fi-mlkem-client.json','direct-fi-xhttp-reality-client.json','direct-nl-client.json','direct-nl-xhttp-client.json','direct-nl-mlkem-client.json','direct-nl-xhttp-reality-client.json','direct-nl-ws-client.json','direct-nl-grpc-client.json','direct-de-client.json','direct-de-xhttp-client.json','direct-de-mlkem-client.json','direct-de-xhttp-reality-client.json','direct-de-ws-client.json','direct-de-grpc-client.json','cascade-fi-v4-client.json','cascade-fi-v6-client.json','cascade-fi-auto-client.json','cascade-nl-v4-client.json','cascade-de-v4-client.json','cascade-de-v6-client.json','cascade-de-auto-client.json','cascade-mixed-fi-tls-v4-client.json','cascade-mixed-fi-mlkem-v4-client.json','cascade-mixed-de-tls-v4-client.json','cascade-mixed-de-mlkem-v4-client.json','cascade-mixed-nl-tls-v4-client.json','cascade-mixed-nl-mlkem-v4-client.json','cascade-mixed-nl-reality-v4-client.json','cascade-mixed-fi-reality-v4-client.json','cascade-mixed-de-reality-v4-client.json']


def management_catalog(creds):
    from cluster_users import catalog_directory
    central=catalog_directory(creds);catalog={}
    for source in dict.fromkeys((creds,central)):
        discovered={p.name for pattern in ('cascade-*-client.json','direct-*-client.json') for p in source.glob(pattern)}
        names=PROFILE_FILES+sorted(name for name in discovered if name not in PROFILE_FILES)
        catalog.update({Path(name).stem:json.loads((source/name).read_text()) for name in names if (source/name).exists()})
    return catalog


def load_catalog(creds):
    catalog=management_catalog(creds)
    # Staged WARP routes are visible to the management plane for probing,
    # but must not be sent to a client or a replica before final acceptance.
    visible=((key,item) for key,item in catalog.items() if 'warp_pending' not in item)
    return dict(sorted(visible,key=lambda item:profile_order(item[1])))


def profile_order(c):
    if c.get("warp_test"):
        test=c['warp_test']
        modes={'ru-youtube':0,'de-youtube':1,'both':2,'interhop-warp':3,'interhop-direct':4,'interhop-youtube':5}
        # Ordinary profiles use 0/1 as the first component, including managed
        # cascades. Tests must follow all of them, including future nodes.
        return (2,test.get('entry','ru'),test.get('exit','de'),modes.get(test.get('mode'),99),test.get('label',''))
    # dkbox-managed-connections-profile_order
    if c.get('managed_route'):
        m=c['managed_route'];return (m['kind']=='cascade',9,9,0,m['entry'],m['id'])
    cascade=c.get('cascade','')
    node=cascade.split('-')[1] if cascade else c['address'].split('.')[0]
    transport=c.get('transport','raw')
    variant=c.get('matrix_variant')
    if not variant:
        variant={'xhttp':'tls','xhttp-mlkem':'tls-mlkem','xhttp-reality':'tls-reality'}.get(c.get('relay_transport'))
    if not variant:
        variant={'xhttp':'mlkem' if c.get('encryption','none')!='none' else 'tls','xhttp-reality':'reality','ws':'ws','grpc':'grpc'}.get(transport,'raw')
    family=cascade.split('-')[-1] if cascade else ''
    return (bool(cascade),{'ru':0,'fi':1,'de':2,'nl':3}.get(node,9),
            {'raw':0,'tls':1,'mlkem':2,'reality':3,'ws':4,'grpc':5,'tls-mlkem':6,'tls-reality':7}.get(variant,9),
            {'ip4':0,'ipv4':0,'ip6':1,'ipv6':1,'auto':2}.get(family,0))


def main():
    creds=Path(os.environ.get('CREDENTIALS_DIRECTORY','/etc/dkbox-xray'))
    catalog=load_catalog(creds)
    clients=list(catalog.values())
    from cluster_users import owner_state
    state=owner_state(creds)
    from app_bypass import load as load_bypass
    packages=load_bypass(ROOT)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass  # URLs are credentials.
        def do_HEAD(self): self.serve(True)
        def do_GET(self): self.serve(False)
        def serve(self,head):
            parts=urlsplit(self.path)
            page_only=parts.path.endswith('/open')
            subscription_path=parts.path[:-5] if page_only else parts.path
            selected=clients; profile_ids=list(catalog); title=TITLE; user_id='owner'
            if not hmac.compare_digest(subscription_path,state['path']):
                registry_path=Path(os.environ.get('DKBOX_USER_REGISTRY','/var/lib/dkbox2/users/registry.json'))
                if not registry_path.exists():
                    self.send_error(404);return
                try:
                    from user_registry import resolve
                    registry=json.loads(registry_path.read_text())
                    personal=resolve(registry,subscription_path,catalog)
                    if personal:profile_ids=list(next(u['assignments'] for u in registry['users'] if u['id']==personal['id']))
                except (ValueError,KeyError,OSError,TypeError):
                    self.send_error(503,'User registry unavailable');return
                if personal is None:
                    self.send_error(404);return
                selected=personal['clients'];title=personal['title'];user_id=personal['id']
            query=parse_qs(parts.query,keep_blank_values=True)
            views=['page'] if page_only else query.get('view',[])
            if views and (views!=['page'] or 'format' in query):
                self.send_error(400,'Supported view: page');return
            formats=query.get('format',['text'])
            if len(formats)!=1 or formats[0] not in ['text','base64','json']:
                self.send_error(400,'Supported formats: text, base64, json');return
            full=formats[0]=='json'
            ua=self.headers.get('User-Agent','').lower()
            navigation=self.headers.get('Sec-Fetch-Mode')=='navigate' or self.headers.get('Sec-Fetch-Dest')=='document'
            if browser_request(ua,self.headers.get('Accept',''),'format' in query and not page_only,views[0] if views else None,navigation=navigation):
                body=import_page(title,subscription_path,len(selected))
                self.send_response(200)
                for k,v in {'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Vary':'Accept, User-Agent, Sec-Fetch-Mode, Sec-Fetch-Dest','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+COPY_SCRIPT_HASH+"'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",'Content-Length':str(len(body))}.items():self.send_header(k,v)
                self.end_headers()
                if not head:self.wfile.write(body)
                return
            try:
                key=dns_key_for(user_id)
                override=client_dns_policy_for(user_id,key)
            except (ValueError,OSError):
                self.send_error(503,'DNS policy unavailable');return
            # Existing Incy links contain format=text: managed DNS requires a full
            # config. Other clients retain their text/Base64 contract.
            managed=(bool(key) or override is not None) and ('incy' in ua or full) and formats[0]!='base64'
            if managed:full=True
            from app_bypass import read_policy,USERS
            from route_policy import render
            try:
                policy=read_policy(USERS)
            except (ValueError,OSError):
                self.send_error(503,'Policy unavailable');return
            body=json.dumps([render(client_dns_render(full_config(item),key if managed else None,override if managed else None),policy,subscription_path,pid,NODE['own_zones']) for pid,item in zip(profile_ids,selected,strict=True)],ensure_ascii=False).encode() if full else ('\n'.join(vless(item) for item in selected)+'\n').encode()
            if formats[0]=='base64':body=base64.b64encode(body)
            from app_bypass import effective
            try:
                selected_packages=effective(packages,subscription_path,policy)
            except (OSError,ValueError,TypeError,AttributeError):
                self.send_error(503,'Application policy unavailable');return
            response_headers=headers(selected_packages,full,'incy' in ua, 'incy' in ua or 'happ' in ua or 'rawline' in ua,title=title)
            self.send_response(200)
            self.send_header('Vary','Accept, User-Agent, Sec-Fetch-Mode, Sec-Fetch-Dest')
            self.send_header('Content-Type','application/json; charset=utf-8' if full else 'text/plain; charset=utf-8')
            # Keep routing metadata for custom geo files and app policy. Incy
            # preserves a non-empty dns.servers list from the full JSON.
            for k,v in response_headers.items():self.send_header(k,v)
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            if not head:self.wfile.write(body)
    ThreadingHTTPServer(('127.0.0.1',2097),Handler).serve_forever()

if __name__=='__main__':main()
