"""Concurrent HTTPS calls, tenant isolation and post-failover reconciliation."""
import concurrent.futures,json,os,pathlib,sys,http.client,ssl,time
sys.path.insert(0,'/opt/phase59')
import http_probe as old
STATE=pathlib.Path('/tmp/phase60-observations.json')
BASE='/__phase60_lab/write'

def call(method,key,cookie,body=None):
    ctx=ssl.create_default_context(cafile='/tmp/phase59-ephemeral-tls/cert.pem')
    con=http.client.HTTPSConnection('localhost',18443,timeout=7,context=ctx)
    heads={'Cookie':cookie,'Idempotency-Key':key}
    if method=='POST':heads.update({'Origin':'https://localhost:18443','Content-Type':'application/json'})
    try:
        con.request(method,BASE,body=json.dumps(body).encode() if body is not None else None,headers=heads)
        r=con.getresponse(); raw=r.read(); return r.status,json.loads(raw)
    finally:con.close()

def cookies():return json.loads(old.COOKIEFILE.read_text())
def require(ok,message):
    if not ok:raise RuntimeError(message)
def pre():
    cs=cookies()
    for k in ('A','B'):
        key='phase60-concurrent-'+k
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            answers=list(pool.map(lambda _:call('POST',key,cs[k],{'value':'shared'}),range(12)))
        require(sum(s==201 for s,_ in answers)==1,'exactly one insert response expected in steady-state')
        require(all(s in (200,201) for s,_ in answers),'non-idempotent concurrent replay')
        require(call('POST',key,cs[k],{'value':'changed'})[0]==409,'different payload accepted')
        require(call('GET',key,cs[k])[0]==200,'tenant row not found')
        require(call('GET','phase60-concurrent-'+('B' if k=='A' else 'A'),cs[k])[0]==404,'cross tenant key visible')
    require(call('POST','phase60-no-cookie-A','',{'value':'x'})[0]==401,'anonymous write accepted')
    require(call('POST','invalid','',{'value':'x'})[0]==401,'unauthorized accepted')
    print('PASS PHASE60_CONCURRENT_HTTPS_TENANT_IDEMPOTENCY_PRE',flush=True)
def during():
    # This is a bounded attempt after SIGKILL, not proof an in-flight request survives.
    cs=cookies(); results={}
    for k in ('A','B'):
        try:
            status,body=call('POST','phase60-failover-'+k,cs[k],{'value':'during'})
            require(status in (200,201,503),'unexpected during outage response')
            results[k]={'status':status,'state':body.get('state')}
        except (OSError,TimeoutError,ssl.SSLError,http.client.HTTPException):
            results[k]={'status':'transport_unknown'}
    STATE.write_text(json.dumps(results))
    print('PASS PHASE60_BOUNDED_DURING_FAILOVER_ATTEMPTS',flush=True)
def after():
    cs=cookies(); during=json.loads(STATE.read_text())
    for k in ('A','B'):
        key='phase60-failover-'+k
        status,body=call('GET',key,cs[k])
        require(status in (200,404),'reconciliation status unknown')
        first=call('POST',key,cs[k],{'value':'during'})
        require(first[0] in (200,201),'same-key safe replay not accepted')
        second=call('POST',key,cs[k],{'value':'during'})
        require(second[0]==200 and second[1].get('replay') is True,'duplicate execution after recovery')
        require(call('GET',key,cs[k])[0]==200,'reconciled commit missing')
        if during[k]['status']==201: require(first[0]==200,'acknowledged commit lost (within lab preverified scope)')
    print('PASS PHASE60_HTTPS_RECONCILIATION_AND_REPLAY_POST',flush=True)
def rejoin():
    cs=cookies()
    for k in ('A','B'):
        for name in ('concurrent','failover'):
            require(call('GET','phase60-'+name+'-'+k,cs[k])[0]==200,'rejoin missing idempotency row')
        require(call('GET','phase60-concurrent-'+('B' if k=='A' else 'A'),cs[k])[0]==404,'rejoin RLS leak')
    print('PASS PHASE60_REJOIN_TENANT_REPLAY_INTEGRITY',flush=True)
if __name__=='__main__':globals()[sys.argv[1]]()
