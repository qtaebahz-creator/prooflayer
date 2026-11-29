#!/usr/bin/env python3
"""Phase 57 disposable-lab primary-only TCP proxy. NOT a hardened production proxy.

For each inbound PostgreSQL TCP session select a member whose Patroni /primary
REST health returns HTTP 200; reject connections if no healthy primary exists.
No background polling state is trusted and no standby fallback is permitted.
"""
from __future__ import annotations
import os, socket, socketserver, selectors, time, urllib.error, urllib.request

TARGETS=[]
for item in os.environ.get('PHASE57_BACKENDS','pg1:8008,pg2:8008').split(','):
    name,port=item.strip().rsplit(':',1)
    if name not in ('pg1','pg2') or not port.isdigit():
        raise SystemExit('lab backends only')
    TARGETS.append((name,int(port)))
if len(TARGETS)!=2 or len({x[0] for x in TARGETS})!=2:
    raise SystemExit('exactly two distinct lab backends required')

# Resolve the disposable lab members while both containers exist. Docker DNS
# might stop resolving a service after its container is SIGKILLed; getaddrinfo
# can block beyond the timeout supplied to urlopen()/create_connection().
# A fixed per-lab IP snapshot avoids a DNS stall in the proxy accept threads.
# This is specific to the disposable Compose lab, not production discovery.
BACKEND_IPS = {}
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def pin_lab_addresses(timeout=30):
    deadline=time.monotonic()+timeout
    for host,_ in TARGETS:
        while host not in BACKEND_IPS:
            try:
                ip=socket.gethostbyname(host)
                # Docker lab is IPv4-only for the PostgreSQL backends.
                socket.inet_aton(ip)
                BACKEND_IPS[host]=ip
                print('PHASE57_PINNED_BACKEND %s %s'%(host,ip),flush=True)
            except OSError as exc:
                if time.monotonic()>=deadline:
                    raise RuntimeError('lab backend DNS unavailable during startup: '+host) from exc
                time.sleep(0.5)

def select_primary():
    winners=[]
    for host,port in TARGETS:
        try:
            with HTTP.open('http://%s:%s/primary'%(BACKEND_IPS.get(host,host),port),timeout=1.5) as r:
                if r.status==200: winners.append(host)
        except (urllib.error.URLError,TimeoutError,OSError):
            pass
    # Fail closed if there is no primary or inconsistent dual-primary claim.
    return winners[0] if len(winners)==1 else None

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        leader=select_primary()
        if not leader:return
        try:
            upstream=socket.create_connection((BACKEND_IPS.get(leader,leader),5432),timeout=3)
        except OSError:return
        # Bidirectional stream relay. Do not use a shared stop flag: EOF in one
        # direction must not discard the remaining PostgreSQL response bytes.
        with upstream, selectors.DefaultSelector() as sel:
            upstream.setblocking(False)
            self.request.setblocking(False)
            sel.register(self.request, selectors.EVENT_READ, upstream)
            sel.register(upstream, selectors.EVENT_READ, self.request)
            while sel.get_map():
                for key, _ in sel.select(timeout=30):
                    src=key.fileobj
                    dst=key.data
                    try:
                        chunk=src.recv(65536)
                        if chunk:
                            # Send all the bytes even when destination is nonblocking.
                            dst.setblocking(True)
                            try: dst.sendall(chunk)
                            finally: dst.setblocking(False)
                        else:
                            sel.unregister(src)
                            try: dst.shutdown(socket.SHUT_WR)
                            except OSError: pass
                    except OSError:
                        try: sel.unregister(src)
                        except (KeyError, ValueError): pass
                        try: dst.shutdown(socket.SHUT_WR)
                        except OSError: pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True

if __name__=='__main__':
    port=int(os.environ.get('PHASE57_PROXY_PORT','15432'))
    if port!=15432:raise SystemExit('unexpected lab listener')
    pin_lab_addresses()
    with Server(('0.0.0.0',port),Handler) as srv:
        print('PHASE57_LOCAL_PROXY_READY 0.0.0.0:%d'%port,flush=True)
        srv.serve_forever(poll_interval=0.2)
