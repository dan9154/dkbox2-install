#!/usr/bin/env python3
"""One-shot DNS health/metrics snapshot. Never logs query names or DoH keys."""
import datetime,json,pathlib,socket,ssl,struct,subprocess,urllib.request
from native_transaction import atomic

def main():
    result={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'ok':False}
    query=bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001')
    try:
        node=json.loads(pathlib.Path('/etc/dkbox2-dns/node.json').read_text())
        req=urllib.request.Request('http://127.0.0.1:18080/dns-query',data=query,headers={'Content-Type':'application/dns-message'})
        with urllib.request.urlopen(req,timeout=12) as r:answer=r.read()
        assert answer[:2]==query[:2] and answer[2]&128 and not answer[3]&15
        result['local_doh']=True
        with socket.create_connection(('127.0.0.1',853),timeout=12) as sock:
            with ssl.create_default_context().wrap_socket(sock,server_hostname=node.get('dns_host',node['address'])) as tls:
                tls.sendall(struct.pack('!H',len(query))+query)
                def read(n):
                    b=b''
                    while len(b)<n:
                        part=tls.recv(n-len(b))
                        if not part:raise RuntimeError('Short DNS response')
                        b+=part
                    return b
                answer=read(struct.unpack('!H',read(2))[0])
                assert answer[:2]==query[:2] and not answer[3]&15
        result['dot_tls']=True
        with urllib.request.urlopen('http://127.0.0.1:19199/api/metrics',timeout=3) as r:metrics=r.read().decode()
        result['counters']=[line for line in metrics.splitlines() if line.startswith(('forward_query_total{','forward_error_total{','forward_timeout_total{','ratelimit_allowed_total{','ratelimit_rejected_total{','query_total{plugin_tag="observe_','query_total{plugin_tag="guard_dot_'))]
        result['resources']=subprocess.check_output(['systemctl','show','dkbox2-dns','-p','MemoryCurrent','-p','NRestarts']).decode().splitlines()
        result['dot_connections']=subprocess.check_output(['ss','-Hnt','state','established','( sport = :853 )']).decode().splitlines()
        result['ok']=True
    except Exception as error:
        result['error_type']=type(error).__name__
    p=pathlib.Path('/var/lib/dkbox2-dns/health.json')
    atomic(p,json.dumps(result).encode(),p.stat() if p.exists() else None)
    p.chmod(0o640)
    print(json.dumps({k:v for k,v in result.items() if k not in ('counters','resources')}))
    return 0 if result['ok'] else 1

if __name__=='__main__':raise SystemExit(main())
