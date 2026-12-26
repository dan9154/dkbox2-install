"""Confirm local media and HTTPS availability at the end of a fresh install."""
import os
from pathlib import Path
import subprocess
import time

from install_progress import emit

LOCKS = ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock',
         '/var/cache/apt/archives/lock', '/var/lib/apt/lists/lock')
UNITS = ('apt-daily.service', 'apt-daily-upgrade.service')


def show(*args):
    return subprocess.check_output(
        ['systemctl', 'show', *args, '--value'], text=True, timeout=4,
        stderr=subprocess.DEVNULL).split()


def busy():
    # The long-lived unattended-upgrades shutdown helper alone is not a job.
    states = show('-p', 'ActiveState', *UNITS)
    if len(states) != len(UNITS) or any(s not in ('inactive', 'failed') for s in states):
        return True
    # Observe kernel locks without taking a lock or removing any dpkg file.
    targets = set()
    for path in LOCKS:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        targets.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
    for line in Path('/proc/locks').read_text().splitlines():
        fields = line.split()
        if len(fields) >= 6 and fields[1] != '->' and fields[3] == 'WRITE':
            major, minor, inode = fields[5].split(':')
            if (int(major, 16), int(minor, 16), int(inode)) in targets:
                return True
    return False


def processes():
    services = ('lampac', 'nginx', 'dkbox-xray', 'dkbox2-subscription')
    pids = show('-p', 'MainPID', *services)
    if len(pids) != len(services) or any(int(p) <= 1 for p in pids):
        return None
    return pids


def responds(url, *args):
    code = subprocess.check_output(
        ['curl', '-q', '--noproxy', '*', '--silent', '--max-time', '4',
         '--output', '/dev/null', '--write-out', '%{http_code}', *args, url],
        text=True, timeout=6, stderr=subprocess.DEVNULL)
    return code == '200'


def sample(site):
    if busy():
        return 'waiting-packages', None
    before = processes()
    if not before or not responds('http://127.0.0.1:9118/'):
        return 'waiting-lampac', None
    if not responds('https://'+site+'/', '--resolve', site+':443:127.0.0.1'):
        return 'waiting-https', None
    if busy():
        return 'waiting-packages', None
    if before != processes():
        return 'waiting-services', None
    return 'stable-services', before


def wait_ready(site, deadline):
    previous = None
    count = 0
    started = time.monotonic()
    limit = min(1800, deadline - time.time() - 30)
    last = None
    while time.monotonic() - started < limit and time.time() < deadline - 30:
        try:
            kind, current = sample(site)
        except (OSError, ValueError, subprocess.SubprocessError):
            kind, current = 'waiting-services', None
        if not current or current != previous:
            count = 0
        if current:
            count += 1
        previous = current
        emit(kind, completed=count, total=3)
        if last != kind or current:
            print(kind, count, int(time.monotonic()-started), flush=True)
        last = kind
        if count == 3:
            return
        time.sleep(5)
    raise TimeoutError('Fresh readiness failed: '+str(last))


if __name__ == '__main__':
    import install_safety
    from node_config import load_node
    receipt = install_safety.active()
    if not receipt or not any(s['script']=='install_readiness.py' and s['state']=='running'
                              for s in receipt['stages']):
        raise SystemExit('Not a running fresh installation')
    wait_ready(load_node(required=True)['site'], receipt['deadline'])
