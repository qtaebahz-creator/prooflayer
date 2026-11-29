"""Real HTTPS client; strict TLS certificate verification, tenant/session/contract checks."""
import http.client, json, os, pathlib, ssl, sys, time
BASE='localhost'; PORT=18443; COOKIEFILE=pathlib.Path('/tmp/phase59-cookies.json')

def request(method,path,body=None,cookie=None,origin=None):
    ctx=ssl.create_default_context(cafile='/tmp/phase59-ephemeral-tls/cert.pem')
    conn=http.client.HTTPSConnection(BASE,PORT,timeout=9,context=ctx)
    headers={}
    if cookie:headers['Cookie']=cookie
    if body is not None:headers['Content-Type']='application/json'
    if origin is not None:headers['Origin']=origin
    conn.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers=headers)
    response=conn.getresponse(); data=response.read(); code=response.status
    heads=dict(response.getheaders());conn.close()
    try:payload=json.loads(data) if data else {}
    except ValueError:raise RuntimeError('non-JSON HTTP response')
    return code,payload,heads

def check(test,message):
    if not test:raise RuntimeError(message)

def poll_ready():
    deadline=time.monotonic()+80
    while time.monotonic()<deadline:
        try:
            code,_,_=request('GET','/readyz')
            if code==200:return
        except (OSError,ssl.SSLError,http.client.HTTPException):pass
        time.sleep(2)
    raise RuntimeError('HTTP readiness did not recover')

def get_contract(k,cookie,expected):
    code,body,_=request('GET','/v1/contracts/detail?contract_id=contract-'+k,cookie=cookie)
    check(code==expected,'HTTP contract access status mismatch')
    if expected==200:
        check(body['contract']['contractId']=='contract-'+k,'HTTP wrong contract')
        check(any(e['type']=='created' for e in body['events']),'HTTP event list incomplete')

def pre():
    poll_ready()
    state={}
    check(request('GET','/v1/auth/me')[0]==401,'anonymous access accepted')
    for k in ('A','B'):
        code,body,h=request('POST','/v1/auth/login',{'tenant_slug':'p58-'+k,'email':'p59-'+k.lower()+'@example.test','password':os.environ['P59_LOGIN_PASSWORD']},origin='https://localhost:18443')
        check(code==200 and body['user']['tenant_id'].startswith('1' if k=='A' else '2'),'login failed')
        ck=h.get('Set-Cookie','')
        check('Secure' in ck and 'HttpOnly' in ck and 'SameSite=Strict' in ck,'cookie security flags absent')
        state[k]=ck.split(';',1)[0]
        get_contract(k,state[k],200)
        get_contract('B' if k=='A' else 'A',state[k],404)
    check(request('POST','/v1/auth/login',{'tenant_slug':'p58-A','email':'p59-a@example.test','password':'wrong'},origin='https://localhost:18443')[0]==401,'invalid credentials accepted')
    check(request('POST','/v1/auth/logout',cookie=state['A'],origin='https://malicious.example')[0]==403,'CSRF origin bypass')
    COOKIEFILE.write_text(json.dumps(state))
    COOKIEFILE.chmod(0o600)
    print('PASS PHASE59_REAL_HTTPS_LOGIN_COOKIE_TENANT_RLS_BEFORE_FAILOVER')

def during():
    # Read-only, bounded observation during failure, not an uptime guarantee.
    try:
        code,body,_=request('GET','/readyz')
    except (OSError,ssl.SSLError,http.client.HTTPException) as exc:
        raise RuntimeError('HTTP readiness endpoint unavailable during database failover') from exc
    check(code in (200,503),'unexpected HTTP readiness response status')
    check(body.get('status') in ('ready','not_ready'),'unexpected readiness contract')
    print('PASS PHASE59_HTTP_READINESS_DURING_FAILOVER',flush=True)

def after():
    poll_ready()
    state=json.loads(COOKIEFILE.read_text())
    for k in ('A','B'):
        code,body,_=request('GET','/v1/auth/me',cookie=state[k])
        check(code==200 and body['user']['email']=='p59-'+k.lower()+'@example.test','persisted session unavailable after failover')
        get_contract(k,state[k],200)
        get_contract('B' if k=='A' else 'A',state[k],404)
    print('PASS PHASE59_REAL_HTTP_SESSIONS_AND_TENANCY_AFTER_FAILOVER')

def rejoin():
    after()
    state=json.loads(COOKIEFILE.read_text())
    code,_,h=request('POST','/v1/auth/logout',cookie=state['A'],origin='https://localhost:18443')
    check(code==204 and 'Max-Age=0' in h.get('Set-Cookie',''),'logout failed')
    check(request('GET','/v1/auth/me',cookie=state['A'])[0]==401,'revoked session accepted')
    check(request('GET','/v1/auth/me',cookie=state['B'])[0]==200,'cross-tenant revocation')
    print('PASS PHASE59_HTTP_LOGOUT_REVOCATION_AND_REJOIN')

if __name__=='__main__':
    {'pre':pre,'during':during,'after':after,'rejoin':rejoin}[sys.argv[1]]()
