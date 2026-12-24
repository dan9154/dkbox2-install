"""Verify the local HTTPS target while nginx replaces its workers."""
import socket
import ssl
import time


def wait_for_cover(host, timeout=10, *, port=8443):
    """Old default-reject workers may still own 8443 when nginx reload returns."""
    ctx=ssl.create_default_context()
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    deadline=time.monotonic()+timeout
    while True:
        try:
            with socket.create_connection(('127.0.0.1',port),max(.1,deadline-time.monotonic())) as raw:
                with ctx.wrap_socket(raw,server_hostname=host) as tls:
                    if tls.version()!='TLSv1.3' or tls.selected_alpn_protocol()!='h2':
                        raise RuntimeError('HTTPS requires TLS 1.3 and HTTP/2')
                    return
        except (ConnectionRefusedError,ConnectionResetError):
            pass
        except ssl.SSLError as exc:
            if getattr(exc,'reason',None)!='TLSV1_UNRECOGNIZED_NAME':
                raise
        if time.monotonic()>=deadline:
            raise TimeoutError('Nginx did not activate HTTPS for '+host+' on 127.0.0.1:'+str(port))
        time.sleep(.15)
