'Local DNS installation stages, separated from private fleet orchestration.\n\nNo SSH entry points or deployment inventory. Inputs come from setup-native.'

STAGES = {('deploy-dns.py', 'INSTALL'): '\n'
                               'import '
                               'json,sys,pathlib,subprocess,urllib.request,hashlib,tarfile,tempfile,os,socket,time\n'
                               "x=json.load(sys.stdin); root=pathlib.Path('/etc/dkbox2-dns'); "
                               "binary=pathlib.Path('/opt/dkbox2-dns/oxidns')\n"
                               "assert not root.exists(), 'DNS already staged; refusing overwrite'\n"
                               'for typ,port in '
                               '[(socket.SOCK_STREAM,18080),(socket.SOCK_STREAM,19199),(socket.SOCK_STREAM,5354),(socket.SOCK_DGRAM,5354)]:\n'
                               " with socket.socket(socket.AF_INET,typ) as s:s.bind(('127.0.0.1',port))\n"
                               "before=hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()\n"
                               'with tempfile.TemporaryDirectory() as d:\n'
                               " archive=pathlib.Path(d)/'release.tgz'\n"
                               " with urllib.request.urlopen(x['asset']['url'],timeout=60) as "
                               'r:archive.write_bytes(r.read())\n'
                               ' assert '
                               "hashlib.sha256(archive.read_bytes()).hexdigest()==x['asset']['sha256']\n"
                               ' with tarfile.open(archive) as t:\n'
                               '  members=[m for m in t.getmembers() if m.isfile() and '
                               "pathlib.PurePosixPath(m.name).name=='oxidns']\n"
                               '  assert len(members)==1\n'
                               '  '
                               'binary.parent.mkdir(mode=0o755,exist_ok=True);binary.parent.chmod(0o755);binary.write_bytes(t.extractfile(members[0]).read());binary.chmod(0o755)\n'
                               "subprocess.run(['useradd','--system','--home','/var/lib/dkbox2-dns','--shell','/usr/sbin/nologin','dkbox2-dns'],check=True,capture_output=True)\n"
                               'root.mkdir(mode=0o755);root.chmod(0o755)\n'
                               "c=root/'config.json';c.write_text(json.dumps(x['config']));c.chmod(0o644)\n"
                               "subprocess.run(['install','-d','-o','dkbox2-dns','-g','dkbox2-dns','-m','750','/var/lib/dkbox2-dns'],check=True)\n"
                               "check=subprocess.run([str(binary),'check','-c',str(c),'-d','/var/lib/dkbox2-dns'],capture_output=True)\n"
                               'if check.returncode:raise RuntimeError(check.stderr.decode()[-2000:])\n'
                               "unit='''[Unit]\n"
                               'Description=DKBOX 2.0 OxiDNS resolver\n'
                               'After=network-online.target\n'
                               'Wants=network-online.target\n'
                               '[Service]\n'
                               'User=dkbox2-dns\n'
                               'Group=dkbox2-dns\n'
                               'ExecStartPre=/opt/dkbox2-dns/oxidns check -c /etc/dkbox2-dns/config.json -d '
                               '/var/lib/dkbox2-dns\n'
                               'ExecStart=/opt/dkbox2-dns/oxidns start -c /etc/dkbox2-dns/config.json -d '
                               '/var/lib/dkbox2-dns\n'
                               'Restart=on-failure\n'
                               'RestartSec=3\n'
                               'NoNewPrivileges=true\n'
                               'ProtectSystem=strict\n'
                               'ProtectHome=true\n'
                               'PrivateTmp=true\n'
                               'ReadWritePaths=/var/lib/dkbox2-dns\n'
                               'MemoryMax=192M\n'
                               'TasksMax=128\n'
                               'LimitNOFILE=2048\n'
                               'UMask=0077\n'
                               '[Install]\n'
                               'WantedBy=multi-user.target\n'
                               "'''\n"
                               "pathlib.Path('/etc/systemd/system/dkbox2-dns.service').write_text(unit)\n"
                               "subprocess.run(['systemctl','daemon-reload'],check=True)\n"
                               "subprocess.run(['systemctl','enable','--now','dkbox2-dns'],check=True,capture_output=True)\n"
                               "query=bytes.fromhex('abcd01000001000000000000')+b'\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n"
                               'ok=False\n'
                               'for _ in range(12):\n'
                               ' try:\n'
                               '  '
                               "req=urllib.request.Request('http://127.0.0.1:18080/dns-query',data=query,headers={'Content-Type':'application/dns-message'})\n"
                               '  with urllib.request.urlopen(req,timeout=8) as r:answer=r.read()\n'
                               '  assert answer[:2]==query[:2] and answer[2]&128 and not answer[3]&15\n'
                               '  ok=True;break\n'
                               ' except Exception:time.sleep(1)\n'
                               'if not ok:\n'
                               ' '
                               "subprocess.run(['systemctl','disable','--now','dkbox2-dns'],capture_output=True)\n"
                               " raise RuntimeError('Local DNS probe failed; consumer configuration "
                               "untouched')\n"
                               'assert '
                               "before==hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()\n"
                               "print(json.dumps({'local_doh':True,'xray_config_unchanged':True,'public':False,\n"
                               ' '
                               "'service':subprocess.check_output(['systemctl','is-active','dkbox2-dns']).decode().strip()}))\n",
 ('publish-dns.py', 'REMOTE'): '\n'
                               'import sys,json,pathlib,subprocess,os,time,shutil,hashlib\n'
                               'x=json.load(sys.stdin);os.umask(0o077)\n'
                               "root=pathlib.Path('/etc/dkbox2-dns'); "
                               "cover=pathlib.Path('/etc/nginx/conf.d/dkbox-local-cover.conf')\n"
                               "assert 'dkbox2-dns-location' not in cover.read_text(), 'Already published'\n"
                               "b=pathlib.Path('/root/dkbox2-dns-public-'+str(time.time_ns()));b.mkdir()\n"
                               'for src,name in '
                               "[(cover,'cover'),(root/'config.json','config'),(pathlib.Path('/etc/systemd/system/dkbox2-dns.service'),'unit')]:shutil.copy2(src,b/name)\n"
                               "before=hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()\n"
                               "rb=b/'rollback.sh';rb.write_text('#!/bin/sh\\nset -e\\ncp '+str(b/'cover')+' "
                               "'+str(cover)+'\\ncp '+str(b/'config')+' /etc/dkbox2-dns/config.json\\ncp "
                               "'+str(b/'unit')+' /etc/systemd/system/dkbox2-dns.service\\nrm -f "
                               '/etc/nginx/conf.d/00-dkbox2-dns.conf '
                               '/etc/letsencrypt/renewal-hooks/deploy/dkbox2-dns\\nsystemctl '
                               'daemon-reload\\nsystemctl restart dkbox2-dns\\nnginx -t\\nsystemctl reload '
                               "nginx\\n');rb.chmod(0o700)\n"
                               "subprocess.run(['systemd-run','--unit='+b.name,'--on-active=5m',str(rb)],check=True,capture_output=True)\n"
                               'try:\n'
                               ' '
                               "tls=root/'tls';tls.mkdir(mode=0o750,exist_ok=True);tls.chmod(0o750);shutil.chown(tls,group='dkbox2-dns')\n"
                               " for f in ['fullchain.pem','privkey.pem']:\n"
                               '  '
                               "shutil.copyfile('/etc/letsencrypt/live/dkbox-'+x['node']+'/'+f,tls/f);(tls/f).chmod(0o640);shutil.chown(tls/f,group='dkbox2-dns')\n"
                               " hook=pathlib.Path('/etc/letsencrypt/renewal-hooks/deploy/dkbox2-dns')\n"
                               ' hook.write_text(\'#!/bin/sh\\nset -e\\n[ "$RENEWED_LINEAGE" = '
                               "/etc/letsencrypt/live/dkbox-'+x['node']+' ] || exit 0\\nfor f in "
                               'fullchain.pem privkey.pem; do install -o root -g dkbox2-dns -m 640 '
                               '"$RENEWED_LINEAGE/$f" /etc/dkbox2-dns/tls/$f; done\\nsystemctl restart '
                               "dkbox2-dns\\n');hook.chmod(0o700)\n"
                               " (root/'config.json').write_text(json.dumps(x['config']))\n"
                               ' '
                               "unit=pathlib.Path('/etc/systemd/system/dkbox2-dns.service');unit.write_text(unit.read_text().replace('NoNewPrivileges=true','AmbientCapabilities=CAP_NET_BIND_SERVICE\\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\\nNoNewPrivileges=true'))\n"
                               " lines=['map_hash_bucket_size 128;','map $uri $dkbox_dns_identity {','    "
                               'default "";\']\n'
                               " for user,key in x['keys'].items():lines.append('    /resolve/'+key+' "
                               "'+user+';')\n"
                               " lines+=['}', 'limit_req_zone $dkbox_dns_identity zone=dkbox_dns_key:1m "
                               "rate=50r/s;',\n"
                               "         'limit_conn_zone $dkbox_dns_identity "
                               "zone=dkbox_dns_connections:1m;',\n"
                               '         \'log_format dkbox_dns "$time_iso8601 $remote_addr '
                               '$dkbox_dns_identity $status $request_time";\']\n'
                               ' '
                               "pathlib.Path('/etc/nginx/conf.d/00-dkbox2-dns.conf').write_text('\\n'.join(lines)+'\\n')\n"
                               " location='''    # dkbox2-dns-location\n"
                               '    location ^~ /resolve/ {\n'
                               '        if ($dkbox_dns_identity = "") { return 403; }\n'
                               '        limit_except GET POST { deny all; }\n'
                               '        limit_req zone=dkbox_dns_key burst=100 nodelay;\n'
                               '        limit_req_status 429;\n'
                               '        limit_conn dkbox_dns_connections 32;\n'
                               '        client_max_body_size 64k;\n'
                               '        client_body_timeout 10s;\n'
                               '        access_log /var/log/nginx/dkbox2-dns.log dkbox_dns;\n'
                               '        error_log /dev/null;\n'
                               '        rewrite ^ /dns-query break;\n'
                               '        proxy_pass http://127.0.0.1:18080;\n'
                               '        proxy_connect_timeout 3s;\n'
                               '        proxy_read_timeout 15s;\n'
                               '        proxy_set_header X-Forwarded-For "";\n'
                               '    }\n'
                               "'''\n"
                               " text=cover.read_text();pos=text.index('    "
                               "ssl_protocols');pos=text.index('\\n',pos)+1\n"
                               ' cover.write_text(text[:pos]+location+text[pos:])\n'
                               ' '
                               "subprocess.run(['/opt/dkbox2-dns/oxidns','check','-c',str(root/'config.json')],check=True,capture_output=True)\n"
                               " subprocess.run(['nginx','-t'],check=True,capture_output=True)\n"
                               " subprocess.run(['systemctl','daemon-reload'],check=True)\n"
                               " subprocess.run(['systemctl','restart','dkbox2-dns'],check=True)\n"
                               ' time.sleep(2)\n'
                               ' '
                               "subprocess.run(['systemctl','is-active','dkbox2-dns'],check=True,capture_output=True)\n"
                               " subprocess.run(['systemctl','reload','nginx'],check=True)\n"
                               ' assert '
                               "before==hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()\n"
                               ' '
                               "print(json.dumps({'backup':str(b),'timer':b.name+'.timer','xray_config_unchanged':True}))\n"
                               'except BaseException as error:\n'
                               " detail=getattr(error,'stderr',b'') or str(error).encode()\n"
                               " detail=detail.decode(errors='replace')\n"
                               ' for secret in '
                               "x['keys'].values():detail=detail.replace(secret,'[redacted]')\n"
                               ' print(detail,file=sys.stderr)\n'
                               ' '
                               "subprocess.run(['sh',str(rb)],capture_output=True);subprocess.run(['systemctl','stop',b.name+'.timer'],capture_output=True);raise\n",
 ('install-dns-monitor.py', 'CODE'): '\n'
                                     'import json,sys,pathlib,subprocess\n'
                                     'x=json.load(sys.stdin)\n'
                                     "p=pathlib.Path('/opt/dkbox2/scripts/dns-health.py');p.write_text(x['script']);p.chmod(0o644)\n"
                                     "p=pathlib.Path('/opt/dkbox2/scripts/guard_dns_observer.py');p.write_text(x['observer']);p.chmod(0o644)\n"
                                     "pathlib.Path('/var/log/nginx/dkbox2-dns.log').touch(exist_ok=True)\n"
                                     "pathlib.Path('/etc/dkbox2-dns/node.json').write_text(json.dumps(x['node']))\n"
                                     "pathlib.Path('/etc/systemd/system/dkbox2-dns-health.service').write_text('[Unit]\\nDescription=DKBOX "
                                     'DNS health '
                                     'snapshot\\n[Service]\\nType=oneshot\\nNice=10\\nCPUWeight=10\\nExecStart=/usr/bin/python3 '
                                     "/opt/dkbox2/scripts/dns-health.py\\n')\n"
                                     "pathlib.Path('/etc/systemd/system/dkbox2-dns-health.timer').write_text('[Unit]\\nDescription=DKBOX "
                                     'DNS health every minute\\n[Timer]\\nOnBootSec=90s\\nOnCalendar=*-*-* '
                                     "*:*:05\\nAccuracySec=1s\\n[Install]\\nWantedBy=timers.target\\n')\n"
                                     "pathlib.Path('/etc/systemd/system/dkbox2-guard-dns-observer.service').write_text('[Unit]\\nDescription=DKBOX "
                                     'Guard DNS observation '
                                     'only\\n[Service]\\nType=oneshot\\nNice=10\\nCPUWeight=10\\nExecStart=/usr/bin/python3 '
                                     "/opt/dkbox2/scripts/guard_dns_observer.py\\nNoNewPrivileges=true\\n')\n"
                                     "pathlib.Path('/etc/systemd/system/dkbox2-guard-dns-observer.timer').write_text('[Unit]\\nDescription=DKBOX "
                                     'Guard DNS observation every '
                                     'minute\\n[Timer]\\nOnBootSec=110s\\nOnCalendar=*-*-* '
                                     "*:*:25\\nAccuracySec=1s\\n[Install]\\nWantedBy=timers.target\\n')\n"
                                     "pathlib.Path('/etc/logrotate.d/dkbox2-dns').write_text('/var/log/nginx/dkbox2-dns.log "
                                     '{\\n daily\\n rotate 7\\n compress\\n missingok\\n notifempty\\n '
                                     "copytruncate\\n}\\n')\n"
                                     "subprocess.run(['systemctl','daemon-reload'],check=True)\n"
                                     "subprocess.run(['systemctl','enable','--now','dkbox2-dns-health.timer'],check=True,capture_output=True)\n"
                                     "subprocess.run(['systemctl','enable','--now','dkbox2-guard-dns-observer.timer'],check=True,capture_output=True)\n"
                                     "subprocess.run(['systemctl','start','dkbox2-dns-health'],check=True)\n"
                                     "print(pathlib.Path('/var/lib/dkbox2-dns/health.json').read_text())\n",
 ('deploy-dns-geo.py', 'APPLY'): '\n'
                                 'import json,sys,pathlib,time,subprocess as sp,os,shutil,hashlib\n'
                                 "x=json.load(sys.stdin);p=pathlib.Path('/etc/dkbox2-dns/config.json')\n"
                                 "assert json.loads(p.read_text())==x['before']\n"
                                 "b=pathlib.Path('/root/dkbox2-dns-geo-'+str(time.time_ns()));b.mkdir(mode=0o700)\n"
                                 "shutil.copy2(p,b/'before.json');new=b/'candidate.json';new.write_text(json.dumps(x['after']));new.chmod(p.stat().st_mode&0o777)\n"
                                 "sp.run(['/opt/dkbox2-dns/oxidns','check','-c',str(new)],check=True,capture_output=True)\n"
                                 "xp=sp.check_output(['systemctl','show','dkbox-xray','-p','MainPID','--value']).strip()\n"
                                 "xh=hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()\n"
                                 "script=b/'restore.sh';script.write_text('#!/bin/sh\\ncp "
                                 "'+str(b/'before.json')+' '+str(p)+'\\nsystemctl restart "
                                 "dkbox2-dns\\n');script.chmod(0o700)\n"
                                 "unit=b.name;sp.run(['systemd-run','--unit='+unit,'--on-active=3m',str(script)],check=True,capture_output=True)\n"
                                 'try:\n'
                                 ' '
                                 "os.replace(new,p);sp.run(['systemctl','restart','dkbox2-dns'],check=True)\n"
                                 ' for i in range(15):\n'
                                 "  q=sp.run(['systemctl','start','dkbox2-dns-health'],capture_output=True)\n"
                                 '  if q.returncode==0:break\n'
                                 '  time.sleep(2)\n'
                                 " else:raise RuntimeError('DNS unhealthy')\n"
                                 ' assert '
                                 "json.loads(pathlib.Path('/var/lib/dkbox2-dns/health.json').read_text())['ok']\n"
                                 ' assert '
                                 "sp.check_output(['systemctl','show','dkbox-xray','-p','MainPID','--value']).strip()==xp\n"
                                 ' assert '
                                 "hashlib.sha256(pathlib.Path('/etc/dkbox-xray/server.json').read_bytes()).hexdigest()==xh\n"
                                 ' '
                                 "print(json.dumps({'backup':str(b),'timer':unit+'.timer','health':True,'xray_unchanged':True}))\n"
                                 'except BaseException:\n'
                                 ' '
                                 "sp.run(['sh',str(script)],check=True);sp.run(['systemctl','stop',unit+'.timer']);raise\n",
 ('install-dns-rule-updater.py', 'INSTALL'): '\n'
                                             'import pathlib,subprocess,json,sys\n'
                                             'x=json.load(sys.stdin)\n'
                                             "service=pathlib.Path('/etc/systemd/system/dkbox2-dns-rules.service')\n"
                                             "timer=pathlib.Path('/etc/systemd/system/dkbox2-dns-rules.timer')\n"
                                             "service.write_text('[Unit]\\nDescription=Refresh DKBOX2 DNS "
                                             'rule exports after '
                                             'geodata\\nAfter=dkbox2-geodata.service\\n[Service]\\nType=oneshot\\nExecStart=/usr/bin/python3 '
                                             "/opt/dkbox2/scripts/update-dns-rules.py\\nTimeoutStartSec=5min\\n')\n"
                                             "timer.write_text('[Unit]\\nDescription=Daily DKBOX2 DNS rule "
                                             'export refresh\\n[Timer]\\nOnCalendar=*-*-* 05:45:00 '
                                             "UTC\\nRandomizedDelaySec=10min\\nPersistent=true\\n[Install]\\nWantedBy=timers.target\\n')\n"
                                             "subprocess.run(['systemctl','daemon-reload'],check=True,capture_output=True)\n"
                                             "subprocess.run(['systemctl','enable','--now','dkbox2-dns-rules.timer'],check=True,capture_output=True)\n"
                                             "subprocess.run(['systemctl','start','dkbox2-dns-rules.service'],check=True,capture_output=True)\n"
                                             'assert '
                                             "subprocess.check_output(['systemctl','is-enabled','dkbox2-dns-rules.timer']).strip()==b'enabled'\n"
                                             'assert '
                                             "subprocess.check_output(['systemctl','is-active','dkbox2-dns']).strip()==b'active'\n"
                                             "print(json.dumps({'timer_enabled':True,'service_run':True,'dns_active':True}))\n"}
