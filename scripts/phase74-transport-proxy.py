#!/usr/bin/env python3
"""Phase74 disposable HTTPS-terminating fault proxy. NEVER deploy as production reverse proxy.

Two verified mTLS legs (probe -> proxy -> etcd), with RBAC token forwarded unchanged.
Drop the downstream TCP connection only AFTER etcd returned a successful compare-and-swap.
This is transport-level response loss, not a raw packet-loss experiment or host failure.
"""
import hashlib
import http.server
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

CERT=Path('/work/phase74/runtime-certs')
ALLOWED=('/v3/kv/txn', '/v3/kv/range')
STATE={'dropped':0,'forwarded':0,'committed_request_digest':None}

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass  # Never log authorization bearer tokens.
    def do_GET(self):
        if self.path!='/phase74/status':return self.send_error(404)
        result=json.dumps(STATE,separators=(',',':')).encode()
        self.send_response(200);self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(result)));self.end_headers();self.wfile.write(result)
    def do_POST(self):
        if self.path not in ALLOWED:return self.send_error(404)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 1<=n<=1048576:raise ValueError('invalid_content_length')
            body=self.rfile.read(n)
            if not isinstance(json.loads(body),dict):raise ValueError('invalid_json')
            token=self.headers.get('Authorization','')
            if not token or len(token)>8192:raise ValueError('missing_auth')
            ctx=ssl.create_default_context(cafile=str(CERT/'ca.crt'))
            ctx.load_cert_chain(str(CERT/'probe.crt'),str(CERT/'probe.key'))
            ctx.check_hostname=True;ctx.verify_mode=ssl.CERT_REQUIRED
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
            req=urllib.request.Request('https://etcd1:2379'+self.path,data=body,headers={'Content-Type':'application/json','Authorization':token},method='POST')
            with opener.open(req,timeout=6) as resp:
                response=resp.read(1048576)
                parsed=json.loads(response)
                STATE['forwarded']+=1
                if self.path=='/v3/kv/txn' and parsed.get('succeeded') is True and STATE['dropped']==0:
                    STATE['dropped']=1
                    STATE['committed_request_digest']=hashlib.sha256(body).hexdigest()
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    self.close_connection=True
                    return
                self.send_response(resp.status)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(response)))
                self.end_headers();self.wfile.write(response)
        except (ValueError,urllib.error.HTTPError,urllib.error.URLError,ssl.SSLError,OSError):
            try:self.send_error(502)
            except (OSError,ssl.SSLError):pass

if __name__=='__main__':
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT/'server.crt'),str(CERT/'server.key'))
    ctx.load_verify_locations(cafile=str(CERT/'ca.crt'))
    ctx.verify_mode=ssl.CERT_REQUIRED
    server=http.server.HTTPServer(('0.0.0.0',8443),Handler)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    print('PHASE74_DISPOSABLE_HTTPS_PROXY_READY',flush=True)
    server.serve_forever()
