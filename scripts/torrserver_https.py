"""Dedicated authenticated HTTPS virtual host behind native Xray's cover port."""
import base64
import http.client
import json
import re
import socket
import ssl
from node_config import validate_node


def cover_port(cover):
    matches=re.findall(r'(?m)^\s*listen 127\.0\.0\.1:(18443|18444) ssl(?: http2)? proxy_protocol;\s*$',cover)
    if len(matches)!=1:raise ValueError('Unknown native cover listener; no publication performed')
    return int(matches[0])


def acme(node,redirect=False):
    validate_node(node);host=node['torrserver_site']
    return ('server {\n    listen 80;\n    server_name '+host+';\n'
            '    location ^~ /.well-known/acme-challenge/ { root /var/lib/dkbox-acme; }\n'
            '    location / { '+('return 308 https://'+host+'$request_uri;' if redirect else 'return 404;')+' }\n}\n').encode()


def render(node,port):
    validate_node(node)
    if port not in (18443,18444):raise ValueError('Unsupported native cover port')
    host=node['torrserver_site'];cert='/etc/letsencrypt/live/'+host
    # conf.d/25-* is read before dkbox-local-cover.conf: declare our own
    # compatible format before using it, independent of include ordering.
    log=b'log_format dkbox_ts_source "$remote_addr $realip_remote_addr $proxy_protocol_addr $status";\n'
    return log+acme(node,redirect=True)+('''server {
    listen 127.0.0.1:PORT ssl http2 proxy_protocol;
    server_name HOSTNAME;
    ssl_certificate CERT/fullchain.pem;
    ssl_certificate_key CERT/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    access_log /var/log/nginx/dkbox-source.log dkbox_ts_source;
    client_max_body_size 16m;
    location / {
        proxy_pass http://127.0.0.1:9087;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
'''.replace('PORT',str(port)).replace('HOSTNAME',host).replace('CERT',cert)).encode()


def browser_checks(request,username,password):
    """Check actual browser/API behavior, not just a running process."""
    auth=base64.b64encode((username+':'+password).encode()).decode()
    for body,credential,expected in [(b'{"action":"get"}',auth,200),(b'{"action":"get"}','',401),
                                     (b'{"action":"set","sets":{}}',auth,403)]:
        headers={'Content-Type':'application/json'}
        if credential:headers['Authorization']='Basic '+credential
        status,_,data=request('POST','/settings',body,headers)
        if status!=expected:raise RuntimeError('TorrServer authentication/filter check failed')
        if expected==200 and not isinstance(json.loads(data),dict):raise RuntimeError('Invalid TorrServer settings response')
    origin='https://dkbox-check.invalid'
    status,headers,_=request('OPTIONS','/torrents',b'',{
        'Origin':origin,'Access-Control-Request-Method':'POST',
        'Access-Control-Request-Headers':'authorization,content-type,range'})
    allowed={v.strip().lower() for v in headers.get('access-control-allow-headers','').split(',')}
    if status!=204 or headers.get('access-control-allow-origin')!=origin or not {'authorization','content-type','range'}<=allowed:
        raise RuntimeError('TorrServer browser preflight failed')
    return {'authenticated_read':True,'anonymous_denied':True,'settings_write_denied':True,'browser_preflight':True}


def read_response(response):
    data=response.read(1024*1024+1)
    if len(data)>1024*1024:raise RuntimeError('Oversized TorrServer response')
    return response.status,{k.lower():v for k,v in response.getheaders()},data


def check_local(username,password,port=9087):
    def request(method,path,body,headers):
        connection=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
        try:
            connection.request(method,path,body,headers)
            return read_response(connection.getresponse())
        finally:connection.close()
    return browser_checks(request,username,password)


def check(address,port,host,username,password,context=None):
    """TLS certificate + authenticated browser/API checks; no secrets returned."""
    ctx=context or ssl.create_default_context()
    def request(method,path,body,extra):
        with socket.create_connection((address,port),timeout=10) as raw:
            if port in (18443,18444):raw.sendall(b'PROXY TCP4 192.0.2.1 127.0.0.1 40000 443\r\n')
            with ctx.wrap_socket(raw,server_hostname=host) as stream:
                headers=method+' '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\nContent-Length: '+str(len(body))+'\r\n'
                headers+=''.join(k+': '+v+'\r\n' for k,v in extra.items())
                stream.sendall((headers+'\r\n').encode()+body)
                response=http.client.HTTPResponse(stream);response.begin()
                return read_response(response)
    return {'certificate_verified':True,**browser_checks(request,username,password)}
