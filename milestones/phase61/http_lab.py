"""Phase61 TEST-ONLY HTTPS transaction outcome injection; no production route changes."""
import hashlib, importlib.util, json, os, re, socket, sys
from urllib.parse import urlsplit

# Phase60 and Phase61 both contain http_lab.py. A plain 'import http_lab'
# resolves to Phase61 while it is being imported, causing a circular import.
# Load the inherited Phase60 handler by its explicit path and unique module name.
_phase60_spec = importlib.util.spec_from_file_location('prooflayer_phase60_http_lab', '/opt/phase60/http_lab.py')
if _phase60_spec is None or _phase60_spec.loader is None:
    raise ImportError('phase60 HTTP handler is missing')
phase60 = importlib.util.module_from_spec(_phase60_spec)
_phase60_spec.loader.exec_module(phase60)
from prooflayer.foundation.auth import AuthenticationError
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation.auth_http import AuthHTTPResponse

PATH='/__phase61_lab/write'
class OutcomeHandler(phase60.LabWriteHandler):
    def do_POST(self):
        if urlsplit(self.path).path!=PATH: return super().do_POST()
        return self._outcome('POST')
    def do_GET(self):
        if urlsplit(self.path).path!=PATH: return super().do_GET()
        return self._outcome('GET')
    def _outcome(self, method):
        if os.environ.get('P61_LAB_ENABLED')!='1':
            return self._write_json_error(404,'not_found')
        if method=='POST' and not self.server.origin_policy.allows(method,self.headers):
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
        injection=self.headers.get('X-Lab-Failure-Point','none')
        if method=='GET' and injection!='none':
            return self._write_json_error(400,'invalid_injection')
        if injection not in ('none','before_commit','after_commit_before_response'):
            return self._write_json_error(400,'invalid_injection')
        try:
            length=int(self.headers.get('Content-Length','0'))
            if (method=='GET' and length) or (method=='POST' and not 2<=length<=4096):
                return self._write_json_error(400,'invalid_body_size')
            payload=json.loads(self.rfile.read(length)) if method=='POST' else None
            if method=='POST' and (not isinstance(payload,dict) or sorted(payload)!=['value'] or not isinstance(payload['value'],str) or len(payload['value'])>100):
                return self._write_json_error(400,'invalid_payload')
        except (ValueError,UnicodeError):
            return self._write_json_error(400,'invalid_payload')
        if method=='POST':
            digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        try:
            # Return HTTP only AFTER session context has exited successfully (commit).
            with self.server.phase60_factory.session(tenant) as con:
                if method=='POST':
                    row=con.execute("""INSERT INTO phase61_test_writes(tenant_id,request_key,payload_sha256,payload_json)
                       VALUES (%s,%s,%s,%s::jsonb) ON CONFLICT (tenant_id,request_key) DO NOTHING
                       RETURNING request_key""",(tenant.tenant_id,key,digest,json.dumps(payload))).fetchone()
                    saved=con.execute('SELECT payload_sha256 FROM phase61_test_writes WHERE request_key=%s',(key,)).fetchone()
                    if not saved: raise RuntimeError('missing persisted row')
                    conflict=saved[0]!=digest
                    if injection=='before_commit' and not conflict:
                        raise PlannedRollback()
                    status=409 if conflict else (201 if row else 200)
                    data={'key':key,'state':'conflict' if conflict else 'committed','replay':not bool(row)}
                else:
                    saved=con.execute('SELECT payload_sha256 FROM phase61_test_writes WHERE request_key=%s',(key,)).fetchone()
                    status=200 if saved else 404
                    data={'key':key,'state':'committed' if saved else 'not_found'}
            # Session committed here, never before.
            if method=='POST' and injection=='after_commit_before_response' and status!=409:
                self.close_connection=True
                try: self.connection.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                self.connection.close()
                return
            return self._lab_response(status,data)
        except PlannedRollback:
            return self._lab_response(503,{'key':key,'state':'rolled_back','retryable_with_same_key':True})
        except Exception:
            return self._lab_response(503,{'key':key,'state':'unknown','retryable_with_same_key':True})
class PlannedRollback(Exception): pass

def serve():
    phase60.LabWriteHandler=OutcomeHandler
    phase60.serve()
if __name__=='__main__':serve()
