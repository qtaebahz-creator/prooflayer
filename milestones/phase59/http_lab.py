"""Phase59: real ProofLayer HTTP handler over ephemeral localhost TLS; disposable only."""
import datetime, ipaddress, os, ssl, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from psycopg.conninfo import make_conninfo
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.contracts_http import ContractsHTTPAPI, PostgresContractCatalog
from prooflayer.foundation.db import PostgresConfig, PostgresConnectionFactory
from prooflayer.foundation.http_security import BrowserOriginPolicy
from prooflayer.foundation.login_throttle import LoginThrottle
from prooflayer.foundation.postgres_auth import PostgresAuthService, PostgresTenantDirectory
from prooflayer.foundation_runtime import FoundationHTTPServer

TLS_DIR=Path('/tmp/phase59-ephemeral-tls')
def create_tls():
    TLS_DIR.mkdir(mode=0o700,exist_ok=True)
    key=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-datetime.timedelta(minutes=5))
          .not_valid_after(now+datetime.timedelta(hours=4))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]),critical=False)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .sign(key,hashes.SHA256()))
    keyfile=TLS_DIR/'key.pem'; certfile=TLS_DIR/'cert.pem'
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.chmod(0o600);certfile.chmod(0o600)
    return str(certfile),str(keyfile)

def serve():
    # No remote host port: Docker internal network only; TLS cert generated at runtime.
    dsn=make_conninfo(host='proxy',port=15432,dbname='postgres',user='phase58_app',password=os.environ['PHASE58_APP_PASSWORD'],connect_timeout=5)
    factory=PostgresConnectionFactory(PostgresConfig(dsn))
    auth=AuthHTTPAPI(PostgresAuthService(factory),PostgresTenantDirectory(factory),cookie_secure=True)
    def readiness():
        try:
            with factory.session() as con:
                con.execute('SELECT 1').fetchone()
            return {'configured': True, 'reachable': True}
        except Exception:
            return {'configured': True, 'reachable': False}
    server=FoundationHTTPServer(('0.0.0.0',18443),auth,
             ContractsHTTPAPI(auth,PostgresContractCatalog(factory)),
             origin_policy=BrowserOriginPolicy('https://localhost:18443'),
             login_throttle=LoginThrottle(limit=15,window_seconds=60),
             readiness_probe=readiness)
    certfile,keyfile=create_tls()
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile,keyfile)
    server.socket=context.wrap_socket(server.socket,server_side=True)
    print('PASS PHASE59_REAL_PROOFLAYER_HTTP_TLS_LISTENING',flush=True)
    server.serve_forever(poll_interval=0.2)
if __name__=='__main__':serve()
