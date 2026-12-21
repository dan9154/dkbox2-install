"""PIN exchange for shared HTTPS pages. Opt in only on a trusted replica.

Origin is a constant from the verified shared site, never a request header.
The frontend must disable request logging, bound bodies before buffering and
forward only validated commands to the currently elected writer. This module
does not start a listener or grant the subscription process registry access.
"""
import base64
import hashlib
import json
import re


def command(origin, method, headers, body):
    """Untrusted browser -> bounded RPC payload. No caller-supplied user id."""
    if (not re.fullmatch(r'https://[a-z0-9.-]+(?::[0-9]{1,5})?', origin) or method != 'POST'
            or headers.get('Origin') != origin
            or headers.get('Sec-Fetch-Site') != 'same-origin'
            or headers.get('Content-Type') != 'application/json'
            or headers.get('X-DKBOX-Action') != 'reissue'
            or len(body) > 512):
        raise ValueError('Invalid request')
    def unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError('Duplicate field')
        return dict(pairs)
    return validate(json.loads(body.decode('ascii'), object_pairs_hook=unique))


def validate(data):
    if not isinstance(data, dict) or set(data) not in (
            {'link','pin'}, {'link','suffix','proof'}):
        raise ValueError('Invalid fields')
    for key, value in data.items():
        if not isinstance(value, str) or not re.fullmatch('[0-9]{4}' if key == 'pin' else '[a-f0-9]{64}', value):
            raise ValueError('Invalid field')
    return data


def exchange(data):
    """Coordinator only. Do not pass backend exceptions to the browser."""
    import reissue_pin
    if set(data) == {'link','pin'}:
        return reissue_pin.propose(data['link'], data['pin']) or {}
    if set(data) == {'link','suffix','proof'}:
        return {'committed':reissue_pin.confirm(data['link'], data['suffix'], data['proof'])}
    raise ValueError('Invalid command')


CARD = """<section class="card help" id="rekey">
<details><summary>Заменить ссылку и ключи</summary>
<p>Если доступ попал к постороннему, замените ключи. Для нового подключения на каждом устройстве понадобится новая ссылка. Лимиты и расход сохранятся.</p>
<div id="rk-first">
<label for="rk-pin">ПИН от администратора</label>
<p>Забыли ПИН? Попросите администратора выдать новый. Подключения сохранятся.</p>
<input id="rk-pin" type="password" maxlength="4" inputmode="numeric" autocomplete="off" placeholder="4 цифры" style="display:block;width:100%;margin:10px 0;padding:12px;background:#090911;border:1px solid #49445f;border-radius:12px;font-size:16px">
<button class="btn primary" type="button" id="rk-prepare">Подготовить новую ссылку</button>
</div>
<div id="rk-second" hidden>
<p>Старая ссылка пока работает. Сохраните новую до подтверждения. На это есть 10 минут.</p>
<input aria-label="Новая ссылка" readonly id="rk-url" style="width:100%;padding:10px;background:#090911;border:1px solid #49445f;border-radius:12px">
<button class="btn copy" type="button" id="rk-copy">Скопировать новую ссылку</button>
<label style="display:block;padding:14px 0"><input type="checkbox" id="rk-saved"> Я сохранил новую ссылку</label>
<button class="btn" type="button" id="rk-commit" disabled style="background:#652034;width:100%">Отключить старые ключи</button>
<button type="button" id="rk-cancel">Отменить</button>
</div>
<p role="status" aria-live="polite" id="rk-status"></p>
</details></section>"""

SCRIPT = r"""(()=>{
const find=id=>document.getElementById('rk-'+id);
const pin=find('pin'),url=find('url'),saved=find('saved'),status=find('status');
let pending=null,expired=false,timeout;
const say=message=>{status.textContent=message};
const send=async fields=>{
 const token=location.pathname.match(/^\/(?:(?:sub|r)\/)?([a-f0-9]{64})(?:\/open)?$/);
 if(!token||location.protocol!=='https:')throw Error();
 const bytes=new TextEncoder().encode('/sub/'+token[1]);
 const link=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
 const result=await fetch('/_dkbox/key',{method:'POST',mode:'same-origin',credentials:'omit',
  cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(90000),
  headers:{'X-DKBOX-Action':'reissue','Content-Type':'application/json'},body:JSON.stringify({link,...fields})});
 if(result.status===403&&'pin' in fields)return {};
 if(!result.ok)throw Error();
 return result.json();
};
const reset=()=>{
 clearTimeout(timeout);pending=null;pin.value='';url.value='';saved.checked=false;
 find('first').hidden=false;find('second').hidden=true;find('commit').disabled=true;
 say('Старая ссылка продолжает работать.');
};
find('prepare').onclick=async()=>{
 if(!/^[0-9]{4}$/.test(pin.value)){say('Введите четыре цифры.');return}
 find('prepare').disabled=true;say('Проверяем ПИН…');
 const code=pin.value;pin.value='';
 try{
  const result=await send({pin:code});
  if(![result.suffix,result.proof].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x))){
   say('Проверьте ПИН. После пяти ошибок действует пауза 15 минут, при повторении — час, затем сутки.');return
  }
  pending={suffix:result.suffix,proof:result.proof};
  url.value=location.origin+'/'+pending.suffix;saved.checked=false;
  find('first').hidden=true;find('second').hidden=false;say('');
  timeout=setTimeout(()=>{reset();say('Время истекло. Подготовьте ссылку заново.')},600000);
 }catch{say('Не удалось подготовить ссылку. Попробуйте позже.')}
 finally{find('prepare').disabled=false}
};
find('cancel').onclick=reset;
find('copy').onclick=async()=>{
 try{await navigator.clipboard.writeText(url.value);say('Скопировано. Сохраните ссылку в надёжном месте.')}
 catch{url.select();say('Скопируйте выделенную ссылку вручную.')}
};
saved.onchange=()=>{find('commit').disabled=!pending||!saved.checked};
find('commit').onclick=async()=>{
 if(!pending||!saved.checked)return;
 clearTimeout(timeout);
 const fields=pending;pending=null;
 for(const id of ['commit','saved','cancel'])find(id).disabled=true;
 say('Заменяем ключи. Не закрывайте страницу.');
 try{
  if((await send(fields)).committed!==true)throw Error();
  location.replace(url.value);
 }catch{say('Нет подтверждения. Проверьте сохранённую ссылку, затем старую. Не повторяйте замену до проверки.')}
};
window.addEventListener('pagehide',()=>{expired=true;pending=null;url.value='';pin.value='';clearTimeout(timeout)});
window.addEventListener('pageshow',()=>{if(expired)location.reload()});
})();"""


def attach(variant):
    """Only for eligible shared pages. Never put a PIN or proposal in HTML."""
    headers = dict(variant['headers'])
    policy = headers['Content-Security-Policy']
    body = variant['body']
    marker = '<section class="card help">'
    if (marker not in body or 'id="rekey"' in body or 'script-src ' not in policy
            or '</body>' not in body or not headers['Content-Type'].startswith('text/html')):
        raise ValueError('Unsupported page')
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    policy = policy.replace('script-src ', "script-src 'sha256-"+digest+"' ", 1)
    if 'connect-src' not in policy:
        policy += "; connect-src 'self'"
    headers.update({'Cache-Control':'no-store','Content-Security-Policy':policy})
    body = body.replace(marker, CARD+marker, 1).replace('</body>', '<script>'+SCRIPT+'</script></body>', 1)
    return dict(body=body,headers=headers)
