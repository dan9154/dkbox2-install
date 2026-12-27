"""Bounded application probes and separately budgeted recovery decisions."""
import subprocess
import time
import json
from pathlib import Path
PORTS={19491,19492,19640,19660,19680}
API_STATE=Path('/var/lib/dkbox2/warp-reserve-health.json')

def fresh_api(sample, now=None):
    now=time.time() if now is None else now
    return isinstance(sample,dict) and isinstance(sample.get('checked_at'),(int,float)) and 0<=now-sample['checked_at']<300

def saved_api(port, previous=None):
    """Share the observer's bounded probes with the menu and slot recovery.

    Read failures/stale data mean unknown, never healthy. No network request
    is made by this accessor; a fresher rejection supersedes an older success.
    """
    if int(port) not in PORTS:raise ValueError('Unknown WARP listener')
    samples=[previous]
    try:samples.append(json.loads(API_STATE.read_text()).get('api_checks',{}).get(str(port)))
    except (OSError,ValueError,TypeError,AttributeError):pass
    valid=[s for s in samples if fresh_api(s)]
    return max(valid,key=lambda s:s['checked_at']) if valid else None

def with_api(check, sample):
    result=dict(check)
    result['api']=sample
    basic=all(r.get('ok') for r in check['checks']) if check.get('checks') else bool(check.get('ok'))
    result['ok']=bool(basic and sample and sample.get('ok'))
    return result

def rejection_kind(payload):
    # Store only a category. Response text may contain client identifiers.
    try:
        error=json.loads(payload).get('error',{})
        status=error.get('status')
        if status in ('PERMISSION_DENIED','RESOURCE_EXHAUSTED','UNAUTHENTICATED'):return status
        return 'api_error'
    except (ValueError,AttributeError):
        text=payload.lower()
        if 'automated queries' in text or 'unusual traffic' in text:return 'automated_queries'
        return 'html' if '<html' in text else 'other'


def youtube_api(port, *, ephemeral=False):
    """Detect API rejection that generate_204 misses; no cookies or user data.

    A valid next response is an API check, not an authenticated phone test.
    Callers must rate-limit this probe; it must never trigger tunnel restarts.
    """
    if int(port) not in PORTS and not (ephemeral and 1024<=int(port)<=65535):raise ValueError('Unknown WARP listener')
    body={'context':{'client':{'clientName':'WEB','clientVersion':'2.20261207.01.00','hl':'en'}},'videoId':'jNQXAC9IVRw'}
    result={'name':'YouTube API','ok':False,'http_code':0,'checked_at':time.time()}
    try:
        p=subprocess.run(['curl','--noproxy','','-sS','--connect-timeout','3','--max-time','10',
            '--max-filesize','2097152','--proxy','socks5h://127.0.0.1:'+str(port),
            '-H','Content-Type: application/json','--data-binary','@-',
            '-w','\n%{http_code}','https://www.youtube.com/youtubei/v1/next'],
            input=json.dumps(body),capture_output=True,text=True,timeout=12)
        payload,code=p.stdout.rsplit('\n',1);result['http_code']=int(code)
        if code in ('403','429'):result['rejection']=rejection_kind(payload)
        if p.returncode==0 and code=='200':
            data=json.loads(payload)
            result['ok']=isinstance(data,dict) and isinstance(data.get('contents'),dict) and 'error' not in data
        result['reason']='ok' if result['ok'] else ('rejected' if code in ('403','429') else 'unavailable_or_schema_changed')
    except (OSError,ValueError,subprocess.SubprocessError):result['reason']='probe_failed'
    return result

def youtube(port, *, api=False):
    if int(port) not in PORTS:raise ValueError('Unknown WARP listener')
    checks=[]
    for name,url,expected in [('YouTube','https://www.youtube.com/generate_204',204),('YouTube CDN','https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg',200)]:
        try:
            p=subprocess.run(['curl','--noproxy','','-sS','--connect-timeout','2','--max-time','4','--max-filesize','1048576','--proxy','socks5h://127.0.0.1:'+str(port),'-o','/dev/null','-w','%{http_code}',url],capture_output=True,text=True,timeout=6)
            code=int(p.stdout.strip()) if p.stdout.strip().isdigit() else 0
            checks.append({'name':name,'ok':p.returncode==0 and code==expected,'http_code':code})
        except (OSError,ValueError,subprocess.SubprocessError):checks.append({'name':name,'ok':False,'http_code':0})
    result={'ok':all(c['ok'] for c in checks),'checked_at':time.time(),'checks':checks}
    if api:
        result['api']=youtube_api(port);result['ok']=result['ok'] and result['api']['ok']
    return result

def annotate(state,transport,port):
    # The transport recovery decision is already complete. An application error
    # is diagnostic only and never consumes a restart budget.
    result=youtube(port) if not transport.get('failed') else {'ok':False,'checked_at':time.time(),'checks':[]}
    state['youtube']=result
    if not result['ok'] and state.get('status')=='healthy':state['status']='application_degraded'
    return state

def application_recovery(previous, check, now, eligible=True):
    """One restart per ten minutes, only two-target network failure for >=30s."""
    rows=check.get('checks',[])
    failure=len(rows)==2 and all(r.get('ok') is False and r.get('http_code')==0 for r in rows)
    last=previous.get('application_last_restart',0)
    count=previous.get('application_failures',0)+1 if failure else 0
    first=previous.get('application_first_failure',now) if failure and previous.get('application_failures',0) else now
    attempts=0 if check.get('ok') is True else previous.get('application_attempts',0)
    restart=eligible and failure and count>=3 and now-first>=30 and now-last>=600 and attempts<2
    return {'application_failures':count,'application_first_failure':first,
            'application_last_restart':now if restart else last,'application_attempts':attempts+int(restart)},restart


def transport_restart_budget(previous, now, age, eligible=True, *, cold_retry=False):
    """Do not destroy a warming tunnel or loop forever on a bad peer.

    This is a restart limit, not a successful connectivity check. A missing
    monotonic service age is fail-closed. Persist returned state before action.
    """
    times=[t for t in previous.get('transport_restarts',[]) if isinstance(t,(int,float)) and now-t<3600]
    # Only a verified, continuously failed cold boot may shorten the gap.
    # Preserve the hourly ceiling across service restarts and host reboots.
    startup=previous.get('startup') or {}
    fast=cold_retry and startup.get('seen_ok') is False and bool(startup.get('boot'))
    gap=35 if fast else 180
    # A long outage on both ports used to spend all four attempts in
    # about ten minutes. Space the last two out only for the SAME outage.
    # A recovered tunnel starts a fresh outage, never a fresh hourly budget.
    since=previous.get('transport_down_since')
    if not fast and isinstance(since,(float,int)) and 0<since<=now:
        attempts=sum(t>=since for t in times)
        if attempts>=3:gap=1200
        elif attempts==2:gap=900
    reason=None
    if not eligible:reason='ineligible'
    elif age is None or age<0:reason='unknown_start_time'
    elif age<(25 if cold_retry else 180):reason='starting'
    elif len(times)>=4 or (times and now-max(times)<gap):reason='restart_budget'
    restart=reason is None
    if restart:times.append(now)
    return {'transport_restarts':times,'recovery_wait':reason},restart


# Only called for opt-in managed regional routes. No client cookies or identifiers.
def regional_probe(port, *, ephemeral=False, remote=False, address=None):
    if int(port) not in PORTS and not (ephemeral and 1024<=int(port)<=65535):
        raise ValueError('Unknown regional listener')
    options={'remote':True} if remote else {}
    if address is not None:options['address']=address
    data=diagnose(port,'aqz-KE-bpKQ',**options)
    code=data.get('next',data.get('http',0))
    ok=code==200 and data.get('status')=='OK' and data.get('comments') is True
    reason=('ok' if ok else data['failure'] if data.get('failure') else 'login_required' if data.get('status')=='LOGIN_REQUIRED'
            else 'redirect' if data.get('http') in (301,302,303,307,308)
            else 'comments_failed' if data.get('status')=='OK' and data.get('comments') is not True
            else 'region_probe_failed')
    result=dict(ok=ok,http_code=code,region=data.get('gl'),checked_at=time.time(),reason=reason,
                page_ms=data.get('ms'),comments_ms=data.get('comments_ms'))
    # The continuation already called the same /next API. Never infer
    # API availability from a successful watch page or a partial response.
    if data.get('next') in (200,403,429) and not data.get('failure') and (ok or code!=200):
        result['comments_api']=True
    if ok and data.get('page_kbps'):
        result['page_kbps']=data['page_kbps']
    if reason=='login_required' and data.get('bot_check'):
        result['bot_check']=True
    if data.get('rejection') and (code in (403,429) or reason=='redirect'):
        result['rejection']=data['rejection']
    return result


def comments_token(tree):
    if isinstance(tree, dict):
        if 'itemSectionRenderer' in tree:
            section = tree['itemSectionRenderer']
            if section.get('sectionIdentifier') == 'comment-item-section' or section.get('targetId') == 'comments-section':
                for item in section.get('contents', []):
                    endpoint = item.get('continuationItemRenderer', {}).get('continuationEndpoint', {})
                    token = endpoint.get('continuationCommand', {}).get('token')
                    if isinstance(token, str) and token:
                        return token
        for child in tree.values():
            found = comments_token(child)
            if found:
                return found
    elif isinstance(tree, list):
        for item in tree:
            found = comments_token(item)
            if found:
                return found


def public_destination(value):
    import ipaddress
    if not isinstance(value,str) or '%' in value:
        raise ValueError('Invalid probe destination')
    ip=ipaddress.ip_address(value)
    if (not ip.is_global or ip.is_multicast or ip.is_reserved
            or getattr(ip,'ipv4_mapped',None) or getattr(ip,'sixtofour',None)):
        raise ValueError('Public unicast destination required')
    return ip


def video_addresses():
    """Bound NSS resolution including AAAA on hosts without native IPv6."""
    import sys
    try:
        result=subprocess.run([sys.executable,'-I','-c',
            "import socket; print(*sorted({r[4][0] for r in socket.getaddrinfo("
            "'www.youtube.com',443,0,socket.SOCK_STREAM)}))"],
            timeout=3,check=True,capture_output=True,text=True)
    except (OSError,subprocess.SubprocessError):
        return {}
    addresses={}
    for raw in result.stdout.split()[:64]:
        try:ip=public_destination(raw)
        except ValueError:continue
        addresses.setdefault('v'+str(ip.version),str(ip))
    return addresses


def page_rate(metrics):
    # curl counts compressed payload bytes. Exclude connect, TLS and TTFB.
    # Very small bodies and near-instant transfers give unstable estimates.
    try:
        size,first,total=metrics
        size=int(size)
        elapsed=float(total)-float(first)
        if 65536<=size<=6291456 and 0<=float(first)<=float(total)<=15 and elapsed>=.02:
            return round(size*8/(elapsed*1000))
    except (ValueError,TypeError,OverflowError):
        pass
    return None


def challenge_redirect(target):
    # Classify only the first response. Do not follow, store or echo its URL.
    from urllib.parse import urlsplit
    try:
        dest=urlsplit(target)
        return (dest.scheme=='https' and dest.username is None and dest.port in (None,443)
                and dest.hostname in ('www.google.com','google.com','sorry.google.com','www.youtube.com')
                and (dest.path=='/sorry' or dest.path.startswith('/sorry/')))
    except ValueError:
        return False


def diagnose(port, video, *, remote=False, address=None):
    import re, subprocess as sp
    if video not in ('aqz-KE-bpKQ', 'jNQXAC9IVRw'):
        raise ValueError('Unknown control video')
    # Remote checks traverse an extra relay and a CPU-limited probe core.
    limit=7 if remote else 5
    base = ['curl','-q','--compressed','--noproxy','','--max-time',str(limit),'--max-filesize','6291456',
            '-sS','-w','\n%{http_code}']
    proxy='127.0.0.1:'+str(port)
    if address is None:
        base.extend(['--socks5-hostname',proxy])
    else:
        ip=public_destination(address)
        literal=str(ip) if ip.version==4 else '['+str(ip)+']'
        # SOCKS ATYP=1/4 instead of 3, preserving SNI, Host and certificate checks.
        base.extend(['--socks5',proxy,'--resolve','www.youtube.com:443:'+literal])
    start=time.monotonic()
    report={}
    phase='page'
    try:
        # Reuse the existing capped GET. No extra URL, requests or data budget.
        get=base.copy()
        idx=get.index('-w')+1
        get[idx]+=' %{size_download} %{time_starttransfer} %{time_total} %{redirect_url}'
        p=sp.run(get+['https://www.youtube.com/watch?v='+video+'&hl=en'],capture_output=True,timeout=limit+2)
        page,_,trailer=p.stdout.decode(errors='replace').rpartition('\n')
        code,_,metrics=trailer.partition(' ')
        report.update(http=int(code),ms=round(1000*(time.monotonic()-start)))
        if p.returncode:
            report['failure']='page_timeout' if p.returncode==28 else 'page_transfer_failed'
        fields=metrics.split(maxsplit=3)
        if code!='200' or p.returncode:
            if (not p.returncode and code in ('301','302','303','307','308')
                    and len(fields)==4 and challenge_redirect(fields[3])):
                report['rejection']='automated_queries'
            elif not p.returncode and code in ('301','302','303','307','308') and len(fields)==4:
                from urllib.parse import urlsplit
                try:
                    dest=urlsplit(fields[3])
                    if (dest.scheme=='https' and dest.username is None and dest.port in (None,443)
                            and dest.hostname in ('consent.youtube.com','consent.google.com')):
                        report['rejection']='consent_required'
                except ValueError:pass
            return report
        rate=page_rate(fields[:3])
        if rate:report['page_kbps']=rate
        gl=re.search(r'"GL"\s*:\s*"([A-Z]{2})"',page)
        play=re.search(r'"playabilityStatus":\{"status":"([A-Z_]{1,32})"',page)
        report.update(gl=gl[1] if gl else None,status=play[1] if play else None)
        if report['status']=='LOGIN_REQUIRED':
            # Keep only the classification. Do not retain free text from YouTube.
            try:
                status=json.JSONDecoder().raw_decode(page[page.index('{',play.start()):])[0]
                message=str(status.get('reason','')).casefold()
                if 'sign in' in message and 'not a bot' in message:
                    report['bot_check']=True
            except (ValueError,AttributeError,RecursionError):
                pass
            return report
        version=re.search(r'"INNERTUBE_CLIENT_VERSION":"([A-Za-z0-9._-]{1,60})"',page)
        data=re.search(r'var ytInitialData\s*=\s*',page)
        report.update(version=bool(version),initial=bool(data))
        if not version or not data or report['status']!='OK':
            return report
        token=comments_token(json.JSONDecoder().raw_decode(page[data.end():])[0])
        if not token:
            return dict(report,comments='unknown')
        body=dict(context=dict(client=dict(clientName='WEB',clientVersion=version[1],hl='en')),continuation=token)
        # Share the previous two-request budget. A quick page can leave
        # time to distinguish a delayed refusal from a transport timeout.
        remaining=max(1,2*limit-(time.monotonic()-start))
        base[base.index('--max-time')+1]=str(round(remaining,3))
        phase='comments'
        start=time.monotonic()
        p=sp.run(base+['-H','Content-Type: application/json','--data-binary','@-',
            'https://www.youtube.com/youtubei/v1/next'],input=json.dumps(body).encode(),capture_output=True,timeout=remaining+2)
        report['comments_ms']=round(1000*(time.monotonic()-start))
        if p.returncode:
            report['failure']='comments_timeout' if p.returncode==28 else 'comments_transfer_failed'
        payload,_,code=p.stdout.rpartition(b'\n')
        if not p.returncode and code in (b'403',b'429'):
            report['rejection']=rejection_kind(payload.decode(errors='replace'))
        report.update(next=int(code),comments=bool(not p.returncode and code==b'200' and b'"commentThreadRenderer":' in payload))
    except sp.TimeoutExpired:
        report.update(incomplete=True,failure=phase+'_timeout')
    except (ValueError,TypeError,AttributeError,sp.SubprocessError,OSError):
        report['incomplete']=True
    return report
