"""Six native transports for a clean node; no remote orchestration or x-ui."""
import copy
import re
import uuid

TRANSPORTS=('xhttp','ws','grpc','mlkem','xhttp-reality')


def build(original,nginx,node,pilot,encryption,decryption):
    if len(original.get('inbounds',[]))!=1 or original['inbounds'][0].get('tag')!='pilot-raw':raise ValueError('Transport bootstrap requires one fresh RAW inbound')
    if original['inbounds'][0]['settings'].get('fallbacks'):raise ValueError('Fresh RAW already has fallback configuration')
    if nginx.count('    location / {\n')!=1 or '18443' in nginx:raise ValueError('Configure fresh transports before real-IP and web Guard stages')
    if not encryption.startswith('mlkem768x25519plus.') or not decryption.startswith('mlkem768x25519plus.'):raise ValueError('Installed core did not generate ML-KEM parameters')
    for host in (node['site'],node['address']):
        if not re.fullmatch('[a-z0-9][a-z0-9.-]*',host):raise ValueError('Invalid node host')
    config=copy.deepcopy(original);clients={};locations=''
    for transport,port in zip(TRANSPORTS,(10081,10082,10083,10084,10086)):
        client={'transport':'xhttp' if transport=='mlkem' else transport,'uuid':str(uuid.uuid4()),'address':node['address'],'sni':node['site'],'dial_ipv4':node['ipv4']}
        client['node_id']=node['node']
        if node.get('country_code'):client['country_code']=node['country_code']
        if transport=='grpc':
            client['service_name']='media'+uuid.uuid4().hex;path='/'+client['service_name']+'/'
            stream={'network':'grpc','grpcSettings':{'serviceName':client['service_name']}}
        else:
            path='/assets/'+uuid.uuid4().hex+'/';client['path']=path
            stream={'network':'ws','wsSettings':{'path':path}} if transport=='ws' else {'network':'xhttp','xhttpSettings':{'path':path,'mode':'auto'}}
        settings={'clients':[{'id':client['uuid'],'email':'owner-'+transport+'@dkbox'}],'decryption':decryption if transport=='mlkem' else 'none'}
        if transport=='mlkem':client['encryption']=encryption
        config['inbounds'].append({'tag':'owner-'+transport,'listen':'127.0.0.1','port':port,'protocol':'vless','settings':settings,'streamSettings':stream,'sniffing':copy.deepcopy(original['inbounds'][0].get('sniffing',{}))})
        location='    location ^~ '+path+' {\n'
        if transport=='ws':
            location+='        proxy_pass http://127.0.0.1:'+str(port)+';\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection "upgrade";\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_read_timeout 300s;\n        proxy_send_timeout 300s;\n        proxy_buffering off;\n'
        else:location+='        client_max_body_size 0;\n        client_body_timeout 5m;\n        grpc_read_timeout 315;\n        grpc_send_timeout 5m;\n        grpc_pass grpc://127.0.0.1:'+str(port)+';\n'
        location+='    }\n'
        if transport=='xhttp-reality':
            client.update(public_key=pilot['public_key'],short_id=pilot['short_id'])
            config['inbounds'][0]['settings']['fallbacks']=[{'dest':'127.0.0.1:10085','xver':0}]
            fallback='\nserver {\n    listen 127.0.0.1:10085 http2;\n    server_name _;\n'+location+'    location / { proxy_pass http://127.0.0.1:9118; }\n}\n'
        else:locations+=location
        clients['direct-'+node['node']+'-'+transport+'-client.json']=client
    return config,nginx.replace('    location / {\n',locations+'    location / {\n')+fallback,clients
