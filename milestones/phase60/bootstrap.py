"""Only dedicated disposable Phase60 table. Never run outside this lab."""
import os, psycopg
with psycopg.connect(host='proxy',port=15432,dbname='postgres',user='postgres',password=os.environ['PGPASSWORD'],connect_timeout=8) as c:
    with c.transaction():
        c.execute("""CREATE TABLE phase60_test_writes (
           tenant_id uuid NOT NULL, request_key text NOT NULL,
           payload_sha256 text NOT NULL, payload_json jsonb NOT NULL,
           created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
           PRIMARY KEY (tenant_id,request_key))""")
        c.execute('ALTER TABLE phase60_test_writes ENABLE ROW LEVEL SECURITY')
        c.execute('ALTER TABLE phase60_test_writes FORCE ROW LEVEL SECURITY')
        c.execute("""CREATE POLICY phase60_tenant_policy ON phase60_test_writes
           USING (tenant_id::text=current_setting('app.tenant_id',true))
           WITH CHECK (tenant_id::text=current_setting('app.tenant_id',true))""")
        c.execute('GRANT SELECT, INSERT ON phase60_test_writes TO phase58_app')
print('PASS PHASE60_DISPOSABLE_RLS_TABLE')
