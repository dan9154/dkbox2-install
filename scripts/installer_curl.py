"""Bounded curl file downloads for the verified Lampac/.NET installer."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from install_progress import emit

def download(args, real=None, runner=subprocess.Popen, sleeper=time.sleep, limits=(15,32768,45,300)):
    real=real or os.environ['DKBOX_REAL_CURL']
    args=list(args);index=None;url=None
    for i,arg in enumerate(args):
        if arg in ('-o','--output') and i+1<len(args):index=i+1
        if arg.startswith('https://'):url=arg
    if index is None or args[index] in ('-','/dev/null') or url is None:
        # Version/HEAD requests must also finish; preserve their stdout contract.
        return subprocess.call([real,*args,'--connect-timeout','15','--max-time','120','--retry','2','--retry-max-time','180','--proto','=https','--proto-redir','=https','--tlsv1.2'])
    target=Path(args[index]);fd,name=tempfile.mkstemp(prefix='.dkbox-download-',dir=target.parent);os.close(fd)
    part=Path(name);last=1
    expected=os.environ.get('DKBOX_LAMPAC_SHA256') if url==os.environ.get('DKBOX_LAMPAC_RELEASE_URL') else None
    try:
        for attempt,family in enumerate(('', '--ipv4', '--ipv6'),1):
            part.write_bytes(b'');argv=list(args);argv[index]=str(part)
            # Later options override the upstream script's unbounded retry policy.
            argv += ['--connect-timeout',str(limits[0]),'--speed-limit',str(limits[1]),'--speed-time',str(limits[2]),
                     '--max-time',str(limits[3]),'--retry','0','--proto','=https','--proto-redir','=https','--tlsv1.2']
            if family:argv.append(family)
            emit('download' if attempt==1 else 'download-retry',attempt=attempt,bytes=0,rate=0)
            process=runner([real,*argv]);previous=0;stamp=time.monotonic()
            try:
                while process.poll() is None:
                    sleeper(.5);now=time.monotonic();size=part.stat().st_size
                    emit('download',attempt=attempt,bytes=size,rate=max(0,(size-previous)/max(.001,now-stamp)))
                    previous=size;stamp=now
                last=process.wait()
            finally:
                if process.poll() is None:process.kill();process.wait()
            if last==0 and part.stat().st_size:
                if expected:
                    h=hashlib.sha256()
                    with part.open('rb') as f:
                        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
                    if h.hexdigest()!=expected:last=65;continue
                os.replace(part,target);emit('download-done',attempt=attempt,bytes=target.stat().st_size);return 0
            last=last or 65
            if attempt<3:sleeper(2)
        emit('download-failed',attempt=3);return last
    finally:part.unlink(missing_ok=True)

if __name__=='__main__':raise SystemExit(download(sys.argv[1:]))
