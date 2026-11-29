"""Phase61 HTTP failure injection and same-key outcome reconciliation."""
import http.client, json, pathlib, ssl, sys
# Read the Phase59 cookie hand-off directly; milestones/phase60/phase61 contain
# colliding http_probe.py names and must not be imported by basename.
COOKIEFILE=pathlib.Path('/tmp/phase59-cookies.json')
def cookies():
    return json.loads(COOKIEFILE.read_text())
BASE='/__phase61_lab/write'
STATE=pathlib.Path('/tmp/phase61-observations.json')
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def call(method,key,cookie,payload=None,injection='none'):
    ctx=ssl.create_default_context(cafile='/tmp/phase59-ephemeral-tls/cert.pem')
    con=http.client.HTTPSConnection('localhost',18443,timeout=7,context=ctx)
    headers={'Cookie':cookie,'Idempotency-Key':key}
    if method=='POST':headers.update({'Origin':'https://localhost:18443','Content-Type':'application/json','X-Lab-Failure-Point':injection})
    try:
        con.request(method,BASE,body=json.dumps(payload).encode() if payload is not None else None,headers=headers)
        r=con.getresponse();return r.status,json.loads(r.read())
    finally:con.close()
def ambiguous(method,key,cookie,payload,mode):
    try: return call(method,key,cookie,payload,mode)
    except (OSError,TimeoutError,ssl.SSLError,http.client.HTTPException):return 'transport_unknown',{}
def pre():
    cs=cookies()
    for t in ('A','B'):
        cookie=cs[t]; base='phase61-'+t
        # Before COMMIT: transaction rolls back; GET must find no committed row.
        code,res=call('POST',base+'-rollback',cookie,{'value':'once'},'before_commit')
        require(code==503 and res['state']=='rolled_back','planned rollback not observed')
        require(call('GET',base+'-rollback',cookie)[0]==404,'rolled-back row persisted')
        # After COMMIT: drop HTTP ACK; GET shows the durable write.
        status,_=ambiguous('POST',base+'-lostack',cookie,{'value':'once'},'after_commit_before_response')
        require(status=='transport_unknown','commit ACK was not actually lost')
        require(call('GET',base+'-lostack',cookie)[0]==200,'committed row missing after lost ACK')
        status,reply=call('POST',base+'-lostack',cookie,{'value':'once'})
        require(status==200 and reply.get('replay') is True,'unsafe duplicate after lost ACK')
        require(call('POST',base+'-lostack',cookie,{'value':'other'})[0]==409,'conflicting payload accepted')
        require(call('GET','phase61-'+('B' if t=='A' else 'A')+'-lostack',cookie)[0]==404,'RLS cross-tenant leak')
    print('PASS PHASE61_ROLLBACK_AND_LOST_ACK_WITH_REAL_HTTPS',flush=True)
def during():
    cs=cookies();statuses={}
    for t in ('A','B'):
        status,_=ambiguous('POST','phase61-'+t+'-during',cs[t],{'value':'during'},'none')
        require(status in (200,201,503,'transport_unknown'),'invalid outage outcome')
        statuses[t]=status
    STATE.write_text(json.dumps(statuses))
    print('PASS PHASE61_AMBIGUOUS_DURING_FAILOVER_ATTEMPTS',flush=True)
def after():
    cs=cookies();statuses=json.loads(STATE.read_text())
    for t in ('A','B'):
        cookie=cs[t];key='phase61-'+t+'-during'
        status,_=call('GET',key,cookie)
        require(status in (200,404),'cannot reconcile outcome')
        s,_=call('POST',key,cookie,{'value':'during'})
        require(s in (200,201),'retry failed')
        s,response=call('POST',key,cookie,{'value':'during'})
        require(s==200 and response.get('replay') is True,'duplicate on replay')
        require(call('GET',key,cookie)[0]==200,'durable outcome missing')
        if statuses[t]==201: require(status==200,'acknowledged request lost')
        # Planned rollback safely retried after promotion.
        s,_=call('POST','phase61-'+t+'-rollback',cookie,{'value':'once'})
        require(s==201,'rolled back transaction unable to commit on retry')
    print('PASS PHASE61_OUTCOME_RECONCILIATION_AFTER_FAILOVER',flush=True)
def rejoin():
    cs=cookies()
    for t in ('A','B'):
        for key in ('lostack','rollback','during'):
            require(call('GET','phase61-'+t+'-'+key,cs[t])[0]==200,'rejoin missing row')
        require(call('GET','phase61-'+('B' if t=='A' else 'A')+'-lostack',cs[t])[0]==404,'RLS leak after rejoin')
    print('PASS PHASE61_REJOIN_AND_RLS_OUTCOME_INTEGRITY',flush=True)
if __name__=='__main__':globals()[sys.argv[1]]()
