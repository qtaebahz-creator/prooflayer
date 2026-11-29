"""One-time fixture user creation, within throwaway Phase58 database only."""
import os,uuid,psycopg
from prooflayer.foundation.auth import hash_password
from psycopg import sql
IDS={'A':'10000000-0000-4000-8000-000000000058','B':'20000000-0000-4000-8000-000000000058'}
with psycopg.connect(host='proxy',port=15432,dbname='postgres',user='postgres',password=os.environ['PGPASSWORD'],connect_timeout=8) as c:
    with c.transaction():
        for k,tenant in IDS.items():
            c.execute('INSERT INTO users(id,tenant_id,email,display_name,password_hash,role) VALUES (%s,%s,%s,%s,%s,%s)',
                   (str(uuid.uuid4()),tenant,'p59-'+k.lower()+'@example.test','Lab '+k,hash_password(os.environ['P59_LOGIN_PASSWORD']),'owner'))
        c.execute('GRANT SELECT ON users TO phase58_app')
        c.execute('GRANT SELECT, INSERT, UPDATE ON sessions TO phase58_app')
print('PASS PHASE59_DISPOSABLE_USERS_AND_SESSION_GRANTS')
