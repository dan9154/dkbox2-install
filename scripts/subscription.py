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
COPY_SCRIPT='''for (const copyButton of document.querySelectorAll('[data-copy-value]')) {
copyButton.addEventListener('click', async () => {
  const status = document.getElementById(copyButton.dataset.copyStatus);
  copyButton.disabled = true;
  status.textContent = '';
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
    field.className = 'fallback-url';
    copyButton.after(field);
    field.focus(); field.select();
  }
  status.textContent = copied ? 'Ссылка скопирована' : 'Ссылка выделена ниже — нажмите «Копировать».';
  copyButton.disabled = false;
});}'''
COPY_SCRIPT_HASH=base64.b64encode(hashlib.sha256(COPY_SCRIPT.encode()).digest()).decode()


def browser_request(ua, accept, explicit_format=False, view=None, *, navigation=False):
    # The bare URL is the shareable page. Known subscription clients keep their
    # existing response; other clients can request a machine format explicitly.
    browser_ua=any(marker in ua.lower() for marker in ('mozilla/','applewebkit','chrome/','safari/','yabrowser/'))
    if view=='page' or navigation: return True
    # An embedded browser may append its host app's name (Incy/Rawline/Happ)
    # to a browser UA. Its HTML navigation still needs the human page.
    machine_clients=('incy','happ','rawline','v2ray','nextgateway','clash','sing-box','hiddify',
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
:root{color-scheme:dark}
body{margin:0;background:#000;color:#fff;font:16px/1.48 system-ui,sans-serif;min-height:100svh;display:grid;place-items:center;padding:24px 14px}
main{width:min(100%,520px);min-width:0}
header,section{padding:24px}
header{background:#000;border:1px solid #303030;border-radius:24px 24px 0 0}
.brand,a,button,.row{display:flex;align-items:center;gap:12px}
.brand{font-weight:750;letter-spacing:.1em;font-size:14px;color:#fff}
.brand span{margin-left:auto;font-size:13px;font-weight:500;letter-spacing:0;color:#bbb}
h1{font-size:clamp(24px,6vw,32px);line-height:1.18;margin:22px 0 12px;overflow-wrap:anywhere}
.row{flex-wrap:wrap;font-size:14px;color:#ccc;gap:5px 16px}
section{background:#000;border:1px solid #303030;border-top:0;border-radius:0 0 24px 24px}
h2{font-size:18px;margin:0 0 4px}
p,footer{margin:0;color:#bbb;font-size:14px}
a,button{width:100%;margin-top:12px;padding:13px 15px;border-radius:14px;cursor:pointer;text-decoration:none;font:inherit;font-weight:650;color:#fff;border:1px solid #454545;background:#080808;text-align:left}
a:first-of-type{--accent:#5edefd;--tint:#09202a;margin-top:18px}
a:last-of-type{--accent:#c0a0ff;--tint:#1d132f}
a{background:linear-gradient(105deg,var(--tint),#090909);border-color:color-mix(in srgb,var(--accent) 42%,#111)}
a b{width:34px;height:34px;text-align:center;line-height:34px;border-radius:11px;background:var(--accent);color:#090909;font-weight:850;font-size:19px}
a span{margin-left:auto;font-size:22px;color:var(--accent)}
button{justify-content:center;color:#78efbc;border-color:#23523f;background:#061910}
a:hover,button:hover{filter:brightness(1.25)}
summary::marker{color:#78efbc}
:focus-visible{outline:3px solid #facc78;outline-offset:3px}
.status{display:block;color:#86efd1;text-align:center}
.status:not(:empty){margin-top:8px}
details{border-top:1px solid #303030;margin-top:18px;padding-top:14px}
summary{cursor:pointer;font-weight:600;font-size:15px}
details p{margin:12px 0}
.slots,.slots-note{margin-top:16px;border-top:1px solid #303030;padding-top:14px}
.slots dl{display:grid;grid-template-columns:repeat(3,1fr);margin:10px 0;gap:6px}
.slots dl div{background:#121215;border-radius:12px;padding:10px;text-align:center}
.slots dt,.slots p,.slots-note{font-size:13px;color:#bbb}
.slots dd{margin:2px 0 0;font-weight:700;font-size:22px;font-variant-numeric:tabular-nums}
.slots dl div:last-child dd{color:#78efbc}
.slots details{margin:10px 0;border:0;padding:0}
.slots p{margin:6px 0 0}
.downloads{border-top:1px solid #303030;margin:14px 0 0;padding-top:16px}
.downloads h2{font-size:16px}
.downloads nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:10px 0}
.downloads a{margin:0;padding:12px 4px;gap:4px;justify-content:center;font-size:14px;background:#111317;border-color:#393c42;color:var(--accent)}
.downloads a span{margin:0;font-size:18px;line-height:1}
.downloads p{font-size:13px}
.downloads a.play{margin-top:10px;color:#78efbc;border-color:#23523f;background:#061910}
.downloads a.releases{display:inline;padding:0;border:0;background:none;color:#bbaaff;font-size:13px;font-weight:500;text-decoration:underline}
.downloads p+p{margin-top:6px}
footer{text-align:center;padding:16px 8px 0;font-size:13px}
.fallback-url{width:100%;min-height:90px;word-break:break-all;margin-top:10px}
@media(max-width:440px){header,section{padding:18px}body{padding:14px 10px}.brand{gap:7px}.brand span{font-size:12px}}
'''
    return f'''<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<meta name="theme-color" content="#000000"><title>{html.escape(title)}</title><style>{styles}</style></head>
<body><main><header><div class="brand"><svg aria-hidden="true" width="32" height="32" viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2"><circle cx="16" cy="16" r="10"/><ellipse cx="16" cy="16" rx="16" ry="5" transform="rotate(-32 16 16)"/><circle cx="26" cy="6" r="2" fill="currentColor"/></svg>DKBOX<span>Личная подписка</span></div>
<h1>{name}</h1><div class="row"><span>Профилей · <strong>{int(count)}</strong></span><span>Обновляется раз в час*</span></div><p style="font-size:13px;margin-top:8px">* Если в приложении включено автообновление с этим интервалом.</p><!--dkbox-device-overview--></header>
<section><h2>Добавить подписку</h2><p>Нажмите кнопку приложения или скопируйте эту же ссылку и вставьте её в раздел «Подписки».</p>
<a href="incy://import/{safe}"><b aria-hidden="true">I</b>Добавить в Incy<span aria-hidden="true">↗</span></a>
<a href="happ://add/{safe}"><b aria-hidden="true">H</b>Добавить в Happ<span aria-hidden="true">↗</span></a>
<button id="copy-page" data-copy-value="{html.escape(base_url,quote=True)}" data-copy-status="page-copy-status" type="button"><svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="7" y="7" width="11" height="11" rx="2"/><path d="M4 13H3Q2 13 2 11V4Q2 2 4 2H11Q13 2 13 4V5"/></svg>Скопировать ссылку</button>
<small class="status" id="page-copy-status" role="status" aria-live="polite"></small>
<div class="downloads"><h2>Установка на Android</h2>
<a class="play" href="https://play.google.com/store/apps/details?id=llc.itdev.incy" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Открыть Incy в Google Play<span aria-hidden="true">↗</span></a>
<nav aria-label="Скачать APK с GitHub">
<a href="https://github.com/INCY-DEV/incy-platforms/releases/download/latest/Incy.apk" rel="noopener noreferrer" referrerpolicy="no-referrer"><span aria-hidden="true">↓</span>Incy APK</a>
<a href="https://github.com/ttrroyy/RawlineMobile/releases/download/rawline-1.2.6/RawlineMobile-1.2.6-universal.apk" rel="noopener noreferrer" referrerpolicy="no-referrer"><span aria-hidden="true">↓</span>Rawline APK</a>
</nav><p>После загрузки APK с GitHub нажмите «Открыть» в браузере или уведомлении, затем «Установить».</p>
<p>Rawline 1.2.6 · 473 МБ · <a class="releases" href="https://github.com/ttrroyy/RawlineMobile/releases/latest" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Другие версии</a></p></div>
<details><summary>NextGateway (NG)</summary>
<p>Скопируйте ссылку и вставьте её в поле адреса подписки в NG. В заголовках укажите User-Agent <strong>v2rayNG</strong>. После добавления нажмите «Обновить», чтобы загрузить подключения.</p>
<button id="copy-ng" data-copy-value="{html.escape(base_url,quote=True)}" data-copy-status="ng-status" type="button">Скопировать для NextGateway</button>
<small class="status" id="ng-status" role="status" aria-live="polite"></small>
<p>NG получит список подключений. Маршрутизацию настройте в самом шлюзе.</p></details>
<details><summary>Другое приложение или ручной импорт</summary>
<p>Если кнопка не открывает приложение, скопируйте адрес ниже. В разделе «Подписки» нажмите «+», вставьте адрес и обновите список.</p>
<button id="copy-link" data-copy-value="{safe}" data-copy-status="copy-status" type="button">Скопировать адрес для импорта</button><small class="status" id="copy-status" role="status" aria-live="polite"></small>
<p>Incy и Rawline получают правила и обход приложений. Happ получает правила маршрутизации. В v2rayNG правила нужно настроить отдельно.</p>
</details><details><summary>Как обновлять подписку</summary>
<p>Включите автообновление в приложении. Рекомендуемый интервал — один час. Чтобы получить изменения сразу, обновите подписку вручную.</p>
</details></section>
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


def load_catalog(creds):
    from cluster_users import catalog_directory
    central=catalog_directory(creds);catalog={}
    for source in dict.fromkeys((creds,central)):
        discovered={p.name for pattern in ('cascade-*-client.json','direct-*-client.json') for p in source.glob(pattern)}
        names=PROFILE_FILES+sorted(name for name in discovered if name not in PROFILE_FILES)
        catalog.update({Path(name).stem:json.loads((source/name).read_text()) for name in names if (source/name).exists()})
    return dict(sorted(catalog.items(),key=lambda item:profile_order(item[1])))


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
