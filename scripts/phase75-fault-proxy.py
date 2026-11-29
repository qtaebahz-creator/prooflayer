#!/usr/bin/env python3
"""Disposable TLS-terminating proxy for PRE, POST and DELAY faults.
No passthrough production mode; never performs fencing or promotion.
"""
import hashlib, http.server, json, os, socket, ssl, time, urllib.error, urllib.request
from pathlib import Path
MODE=os.environ.get('PHASE75_MODE')
if MODE not in ('pre','post','delay'): raise SystemExit('invalid_mode')
CERT=Path('/work/phase74/runtime-certs')
STATE={'mode':MODE,'dropped':0,'forwarded':0,'upstream_commit_observed':False,'request_digest':None}
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def json_response(self,payload):
        b=json.dumps(payload,sort_keys=True).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if self.path!='/phase75/status':return self.send_error(404)
        return self.json_response(STATE)
    def do_POST(self):
        if self.path!='/v3/kv/txn':return self.send_error(404)
        if STATE['dropped']>=1:return self.send_error(409)
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 1<=length<=1048576:raise ValueError('bad_length')
            body=self.rfile.read(length)
            data=json.loads(body)
            if not isinstance(data,dict) or not isinstance(data.get('compare'),list) or len(data['compare'])!=2:raise ValueError('not_disposable_cas')
            token=self.headers.get('Authorization','')
            if not 0<len(token)<8192:raise ValueError('bad_token')
            STATE['request_digest']=hashlib.sha256(body).hexdigest()
            if MODE=='pre':
                STATE['dropped']=1
            else:
                ctx=ssl.create_default_context(cafile=str(CERT/'ca.crt'))
                ctx.load_cert_chain(str(CERT/'probe.crt'),str(CERT/'probe.key'))
                ctx.verify_mode=ssl.CERT_REQUIRED;ctx.check_hostname=True
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
                req=urllib.request.Request('https://etcd1:2379/v3/kv/txn',data=body,headers={'Authorization':token,'Content-Type':'application/json'},method='POST')
                with opener.open(req,timeout=8) as response:
                    result=json.loads(response.read(1048576))
                    if response.status!=200 or result.get('succeeded') is not True:raise ValueError('commit_not_confirmed')
                    STATE['forwarded']=1;STATE['upstream_commit_observed']=True;STATE['dropped']=1
            if MODE=='delay': time.sleep(3)
            self.connection.shutdown(socket.SHUT_RDWR);self.connection.close();self.close_connection=True
        except (OSError, ValueError, urllib.error.URLError, ssl.SSLError):
            try:self.send_error(502)
            except OSError:pass
if __name__=='__main__':
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT/'server.crt'),str(CERT/'server.key'))
    ctx.load_verify_locations(cafile=str(CERT/'ca.crt'));ctx.verify_mode=ssl.CERT_REQUIRED
    server=http.server.HTTPServer(('0.0.0.0',8443),Handler)
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    print('PHASE75_PROXY_READY_'+MODE,flush=True)
    server.serve_forever()
