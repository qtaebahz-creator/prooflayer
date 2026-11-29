"""Disposable authenticated HTTPS idempotency endpoint; does NOT modify production routes."""
import hashlib, json, re, sys
from urllib.parse import urlsplit
sys.path.insert(0,'/opt/phase59')
import http_lab as old
from prooflayer.foundation_runtime import Handler
from prooflayer.foundation.db import PostgresConfig, PostgresConnectionFactory
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation.auth import AuthenticationError
from psycopg.conninfo import make_conninfo

PATH='/__phase60_lab/write'
class LabWriteHandler(Handler):
    def do_POST(self):
        if urlsplit(self.path).path != PATH:
            return super().do_POST()
        self._lab('POST')
    def do_GET(self):
        if urlsplit(self.path).path != PATH:
            return super().do_GET()
        self._lab('GET')
    def _lab(self,method):
        if method == 'POST' and not self.server.origin_policy.allows(method,self.headers):
            return self._write_json_error(403,'origin_not_allowed')
        try:
            principal=self.server.auth_api.authenticate_request(self.headers)
            tenant=TenantContext(principal.tenant_id)
        except AuthenticationError:
            return self._write_json_error(401,'invalid_credentials_or_session')
        key=self.headers.get('Idempotency-Key','')
        if not re.fullmatch(r'[A-Za-z0-9_-]{8,80}',key):
            return self._write_json_error(400,'invalid_idempotency_key')
        if self.headers.get('Transfer-Encoding'):
            return self._write_json_error(400,'invalid_transfer_encoding')
        try:
            length=int(self.headers.get('Content-Length','0'))
            if method=='POST' and (length<2 or length>4096):
                return self._write_json_error(413,'invalid_body_size')
            if method=='GET' and length:
                return self._write_json_error(400,'body_not_allowed')
            body=json.loads(self.rfile.read(length).decode('utf8')) if method=='POST' else None
            if method=='POST' and (not isinstance(body,dict) or sorted(body)!=['value'] or not isinstance(body['value'],str) or len(body['value'])>100):
                return self._write_json_error(400,'invalid_payload')
        except (ValueError,UnicodeError):
            return self._write_json_error(400,'invalid_payload')
        try:
            with self.server.phase60_factory.session(tenant) as c:
                if method=='POST':
                    digest=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                    row=c.execute("""INSERT INTO phase60_test_writes(tenant_id,request_key,payload_sha256,payload_json)
                         VALUES (%s,%s,%s,%s::jsonb) ON CONFLICT (tenant_id,request_key) DO NOTHING
                         RETURNING request_key""",(tenant.tenant_id,key,digest,json.dumps(body))).fetchone()
                    saved=c.execute('SELECT payload_sha256 FROM phase60_test_writes WHERE request_key=%s',(key,)).fetchone()
                    if not saved:raise RuntimeError('idempotency result missing')
                    if saved[0]!=digest:return self._lab_response(409,{'error':'idempotency_payload_conflict'})
                    return self._lab_response(201 if row else 200,{'key':key,'state':'committed','replay':not bool(row)})
                else:
                    row=c.execute('SELECT payload_sha256 FROM phase60_test_writes WHERE request_key=%s',(key,)).fetchone()
                    return self._lab_response(200 if row else 404,{'state':'committed' if row else 'not_found','key':key})
        except Exception:
            # An error may occur after commit but before acknowledgement.
            # Never claim failure or retry the write automatically.
            return self._lab_response(503,{'state':'unknown','retryable_with_same_key':True})
    def _lab_response(self,status,payload):
        from prooflayer.foundation.auth_http import AuthHTTPResponse
        data=json.dumps(payload,separators=(',',':')).encode()
        self._write_auth_response(AuthHTTPResponse(status,data,(
            ('Content-Type','application/json'),('Cache-Control','no-store'),
            ('X-Content-Type-Options','nosniff'))))

def serve():
    # Keep Phase59 actual service creation intact; replace the request handler only.
    # The server factory is wrapped so old.serve uses our handler.
    orig=old.FoundationHTTPServer
    class Phase60Server(orig):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.RequestHandlerClass=LabWriteHandler
            dsn=make_conninfo(host='proxy',port=15432,dbname='postgres',user='phase58_app',
                 password=__import__('os').environ['PHASE58_APP_PASSWORD'],connect_timeout=5)
            self.phase60_factory=PostgresConnectionFactory(PostgresConfig(dsn))
    old.FoundationHTTPServer=Phase60Server
    old.serve()
if __name__=='__main__':serve()
