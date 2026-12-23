"""Local operator console. Admin identity is provisioned explicitly by environment."""
import os, time, hashlib
from fastapi import HTTPException
from .database import transaction, event, verify
from . import storage
from .risk import assess

def install(app, session):
    def admin(db, req):
        s = session(db, req)
        if s['name'] != os.getenv('SENTINEL_ADMIN', ''):
            raise HTTPException(403, 'Operator access required.')
        if s['mfa'] < time.time()-300:
            raise HTTPException(428, 'Fresh MFA required.')
        return s
    from fastapi import Request
    @app.get('/api/operator')
    def overview(req: Request):
        with transaction() as db:
            admin(db, req)
            return {'users':[dict(r) for r in db.execute('SELECT name FROM users ORDER BY name')], 'events':[dict(r) for r in db.execute('SELECT ts,actor,action,outcome,detail FROM events ORDER BY id DESC LIMIT 100')], 'audit':verify(db)}
    @app.post('/api/operator/revoke/{name}')
    def revoke(name: str, req: Request):
        with transaction() as db:
            s=admin(db,req)
            if name==s['name']: raise HTTPException(400,'Cannot revoke own operator session.')
            count=db.execute('DELETE FROM sessions WHERE name=?',(name,)).rowcount
            event(db,s['name'],'Operator revoke','Allowed',f'{name}: {count} sessions')
            return {'count':count}
    @app.post('/api/operator/repair')
    def repair(req: Request):
        with transaction() as db:
            s=admin(db,req)
            files=[dict(r) for r in db.execute('SELECT id,digest FROM files')]
        repaired=failed=0
        for f in files:
            data,_,_=storage.fetch(f['id'],f['digest'])
            if data is None: failed+=1; continue
            for i in range(3):
                existing=storage.try_request(i,'GET',f['id'])
                if existing is not None and hashlib.sha256(existing).hexdigest()==f['digest']: continue
                if storage.try_request(i,'PUT',f['id'],data) is None: failed+=1
                else: repaired+=1
        with transaction() as db: event(db,s['name'],'Replica repair','Allowed',f'{repaired} repaired; {failed} failures')
        return {'repaired':repaired,'failed':failed}
    @app.get('/api/lab/{scenario}')
    def lab(scenario: str, req: Request):
        cases={'normal':(0,1,12,0,0),'bulk':(0,15,12,0,0),'login':(5,0,12,1,0),'denials':(0,0,2,1,5)}
        with transaction() as db: session(db,req)
        if scenario not in cases: raise HTTPException(404,'Unknown scenario')
        score,reasons=assess(*cases[scenario])
        return {'score':score,'reasons':reasons,'decision':'Revoke' if score>=60 else 'MFA' if score>=30 else 'Allow','simulation':True}
