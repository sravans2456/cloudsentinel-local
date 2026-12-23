import base64
import binascii
import hashlib
import hmac
import os
import secrets
import struct
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from . import storage
from .database import event, init, transaction, verify
from .risk import assess

init()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])
MAX = 8 * 1024**2
NAME = r"^[a-z0-9][a-z0-9._-]{2,31}$"
COOKIE = "sentinel_session"

class Login(BaseModel):
    name: str = Field(pattern=NAME)
    proof: str = Field(pattern="^[0-9a-f]{64}$")
    code: str = Field(default="", max_length=6)

class Signup(Login):
    public: str = Field(max_length=2200)
    vault: str = Field(max_length=9000)

class Upload(BaseModel):
    name: str = Field(min_length=1, max_length=180)
    level: Literal["Public", "Internal", "Confidential", "Restricted"]
    iv: str = Field(max_length=32)
    wrapped: str = Field(max_length=1024)
    data: str = Field(max_length=11200000)
    ms: float = Field(ge=0, le=3600000, allow_inf_nan=False)

class Share(BaseModel):
    recipient: str = Field(pattern=NAME)
    wrapped: str = Field(max_length=1024)
    hours: int = Field(ge=1, le=168)

class Factor(BaseModel):
    code: str = Field(pattern=r"^[0-9]{6}$")

def fail(code, message):
    raise HTTPException(code, message)

def decode(s):
    try:
        return base64.b64decode(s, validate=True)
    except (ValueError, binascii.Error):
        fail(400, "Invalid encoded data.")

def hashed(value):
    return hashlib.sha256(value.encode()).hexdigest()

def verifier(proof, salt):
    return hashlib.scrypt(proof.encode(), salt=salt, n=2**14, r=8, p=1)

def valid_otp(db, user, code):
    now = int(time.time()) // 30
    for step in [now, now-1, now+1]:
        mac = hmac.digest(base64.b32decode(user["secret"]), struct.pack(">Q",step), "sha1")
        pos = mac[-1] & 15
        n = (int.from_bytes(mac[pos:pos+4], "big") & 0x7fffffff) % 1000000
        if step > user["last_step"] and hmac.compare_digest(f"{n:06}", code):
            db.execute("UPDATE users SET last_step=? WHERE name=?", (step,user["name"]))
            return True
    return False

def recent(db, actor, action, outcome, seconds):
    return db.execute("SELECT count(*) FROM events WHERE actor=? AND action=? AND outcome=? AND ts>=?",
                      (actor,action,outcome,int(time.time())-seconds)).fetchone()[0]

def factor(db, user, code):
    if recent(db,user["name"],"MFA","Denied",300) >= 5:
        fail(429,"Too many codes. Try again in five minutes.")
    if not valid_otp(db,user,code):
        event(db,user["name"],"MFA","Denied","Invalid or already used code")
        fail(403,"Invalid or already used code. Enter a fresh authenticator code.")

def cookie(response, key, value, age):
    response.set_cookie(key,value,httponly=True,samesite="strict",max_age=age,
                        secure=os.environ.get("HTTPS_COOKIES")=="1",path="/")

@app.middleware("http")
async def boundaries(req: Request, call_next):
    origin = req.headers.get("origin")
    if req.method not in ("GET","HEAD") and origin and urlparse(origin).netloc != req.headers.get("host"):
        return JSONResponse({"detail":"Cross-origin request rejected."},403)
    if req.method not in ("GET","HEAD") and req.url.path.startswith("/api/"):
        size = req.headers.get("content-length", "0" if req.method == "DELETE" else "")
        if not size.isdigit() or int(size) > 11300000:
            return JSONResponse({"detail":"Request size exceeds the demo limit."},413)
        if int(size) and req.headers.get("content-type","").split(";")[0] != "application/json":
            return JSONResponse({"detail":"JSON required."},415)
    res = await call_next(req)
    res.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                        "Referrer-Policy":"no-referrer","Content-Security-Policy":
                        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; worker-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    return res

@app.post("/api/signup")
def signup(body: Signup):
    if len(decode(body.public)) != 422 or len(decode(body.vault)) < 1200:
        fail(400,"Invalid key bundle.")
    with transaction() as db:
        if db.execute("SELECT 1 FROM users WHERE name=?",(body.name,)).fetchone():
            fail(409,"Username is already registered.")
        salt = secrets.token_bytes(16)
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        db.execute("INSERT INTO users(name,salt,verifier,public,vault,secret) VALUES(?,?,?,?,?,?)",
                   (body.name,salt,verifier(body.proof,salt),body.public,body.vault,secret))
        event(db,body.name,"Registration","Allowed","Authenticator enrollment issued")
    return {"secret":secret}

@app.post("/api/login")
def login(body: Login, req: Request, response: Response):
    with transaction() as db:
        if recent(db,body.name,"Login","Denied",300) >= 5:
            fail(429,"Login temporarily locked. Try again in five minutes.")
        u = db.execute("SELECT * FROM users WHERE name=?",(body.name,)).fetchone()
        if not u or not hmac.compare_digest(verifier(body.proof,u["salt"]),u["verifier"]):
            event(db,body.name,"Login","Denied","Invalid credentials")
            fail(401,"Invalid credentials.")
        device = hashed(req.cookies.get("sentinel_device",""))
        known = db.execute("SELECT 1 FROM devices WHERE name=? AND token=?",(body.name,device)).fetchone()
        if not known and not body.code:
            event(db,body.name,"Login","Challenge","Unfamiliar device")
            fail(428,"Enter the six-digit authenticator code for this device.")
        mfa = 0
        if body.code:
            factor(db,u,body.code)
            mfa = int(time.time())
        if not known:
            device_token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO devices VALUES(?,?)",(body.name,hashed(device_token)))
            cookie(response,"sentinel_device",device_token,86400*30)
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires<=? OR token=?", (int(time.time()),hashed(req.cookies.get(COOKIE,""))))
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                   (hashed(token),body.name,int(time.time())+3600,mfa,int(not known)))
        cookie(response,COOKIE,token,3600)
        event(db,body.name,"Login","Allowed","Verified new device" if not known else "Known device")
        return {"vault":u["vault"],"public":u["public"],"name":u["name"]}

def session(db, req):
    s = db.execute("SELECT * FROM sessions WHERE token=? AND expires>?",
                   (hashed(req.cookies.get(COOKIE,"")),int(time.time()))).fetchone()
    if not s:
        fail(401,"Session ended. Sign in again.")
    return s

@app.post("/api/logout")
def logout(req: Request, response: Response):
    with transaction() as db:
        db.execute("DELETE FROM sessions WHERE token=?",(hashed(req.cookies.get(COOKIE,"")),))
    response.delete_cookie(COOKIE)
    return {"ok":True}

@app.post("/api/mfa")
def mfa(body: Factor, req: Request):
    with transaction() as db:
        s = session(db,req)
        factor(db,db.execute("SELECT * FROM users WHERE name=?",(s["name"],)).fetchone(),body.code)
        db.execute("UPDATE sessions SET mfa=? WHERE token=?",(int(time.time()),s["token"]))
        event(db,s["name"],"MFA","Allowed","Step-up verified for five minutes")
    return {"ok":True}

def policy(db,s,action,level):
    name = s["name"]
    failures = recent(db,name,"Login","Denied",300)
    downloads = recent(db,name,"Download","Allowed",60)
    denials = db.execute("SELECT count(*) FROM events WHERE actor=? AND outcome='Denied' AND ts>=?",
                         (name,int(time.time())-300)).fetchone()[0]
    score, reasons = assess(failures,downloads,datetime.now(timezone.utc).hour,s["new_device"],denials)
    detail = f"Risk {score}/100 · " + (", ".join(reasons) or "Ordinary activity")
    if score >= 60:
        event(db,name,action,"Denied",detail + " · Session revoked")
        db.execute("DELETE FROM sessions WHERE token=?",(s["token"],))
        fail(403,"High-risk session revoked. " + detail)
    if (score >= 30 or level in ("Restricted","Confidential")) and s["mfa"] < time.time()-300:
        event(db,name,action,"Challenge",detail)
        fail(428,"Step-up required. Enter a fresh authenticator code.")
    return detail

def file_access(db,req,key,action,owner_only=False):
    s = session(db,req)
    f = db.execute("SELECT * FROM files WHERE id=?",(key,)).fetchone()
    g = db.execute("SELECT wrapped FROM grants WHERE file=? AND name=? AND (expires IS NULL OR expires>?)",
                   (key,s["name"],int(time.time()))).fetchone()
    if not f or not g or (owner_only and f["owner"] != s["name"]):
        event(db,s["name"],action,"Denied","File permission missing or expired")
        fail(403,"File permission missing or expired.")
    return s,f,g,policy(db,s,action,f["level"])

@app.post("/api/files")
def upload(body: Upload, req: Request):
    with transaction() as db:
        s = session(db,req)
        detail = policy(db,s,"Upload",body.level)
        data = decode(body.data)
        if not 16 <= len(data) <= MAX+16 or len(decode(body.iv)) != 12 or len(decode(body.wrapped)) != 384:
            fail(400,"Invalid encrypted package or file exceeds 8 MiB.")
        key = uuid.uuid4().hex
        if None in storage.all_nodes("PUT",key,data):
            storage.all_nodes("DELETE",key)
            event(db,s["name"],"Upload","Unavailable","Three replicas required for new uploads")
            fail(503,"Upload needs all three nodes. Restore the offline node and retry.")
        db.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?)",
                   (key,body.name,s["name"],body.level,body.iv,hashlib.sha256(data).hexdigest(),len(data)-16,body.ms,int(time.time())))
        db.execute("INSERT INTO grants VALUES(?,?,?,NULL)",(key,s["name"],body.wrapped))
        event(db,s["name"],"Upload","Allowed",f"{body.level} · 3 replicas · {detail}")
        return {"id":key}

@app.get("/api/files/{key}/download")
def download(key: str, req: Request):
    with transaction() as db:
        s,f,g,detail = file_access(db,req,key,"Download")
        data,node,errors = storage.fetch(key,f["digest"])
        if errors:
            event(db,s["name"],"Replica fallback","Warning","; ".join(errors))
        if data is None:
            fail(503,"No healthy replica with matching integrity.")
        event(db,s["name"],"Download","Allowed",f"Node {node} · {detail}")
        return {"data":base64.b64encode(data).decode(),"iv":f["iv"],"wrapped":g["wrapped"],"node":node,"name":f["name"]}

@app.get("/api/files/{key}/recipient/{name}")
def recipient(key: str, name: str, req: Request):
    with transaction() as db:
        s,f,g,_ = file_access(db,req,key,"Prepare share",True)
        user = db.execute("SELECT public FROM users WHERE name=?",(name,)).fetchone()
        if not user or name==s["name"]:
            fail(400,"Choose another registered username.")
        return {"public":user["public"],"wrapped":g["wrapped"]}

@app.post("/api/files/{key}/shares")
def share(key: str, body: Share, req: Request):
    with transaction() as db:
        s,f,g,detail = file_access(db,req,key,"Share",True)
        if body.recipient==s["name"] or len(decode(body.wrapped))!=384 or not db.execute("SELECT 1 FROM users WHERE name=?",(body.recipient,)).fetchone():
            fail(400,"Invalid recipient or wrapped key.")
        expires = int(time.time())+3600*body.hours
        db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?,?)",(key,body.recipient,body.wrapped,expires))
        event(db,s["name"],"Share","Allowed",f"Granted to {body.recipient} · {detail}")
    return {"ok":True}

@app.delete("/api/files/{key}/shares/{name}")
def revoke(key: str, name: str, req: Request):
    with transaction() as db:
        s,f,g,detail = file_access(db,req,key,"Revoke",True)
        if name==s["name"]:
            fail(400,"Owner retains access.")
        db.execute("DELETE FROM grants WHERE file=? AND name=?",(key,name))
        event(db,s["name"],"Revoke","Allowed",f"Revoked {name} · {detail}")
    return {"ok":True}

@app.get("/api/overview")
def overview(req: Request):
    with transaction() as db:
        s = session(db,req)
        now = int(time.time())
        files = [dict(r) for r in db.execute("""SELECT f.id,f.name,f.owner,f.level,f.size,f.ms,f.created,g.expires
                  FROM files f JOIN grants g ON f.id=g.file WHERE g.name=? AND (g.expires IS NULL OR g.expires>?) ORDER BY f.created DESC""",(s["name"],now))]
        shares = [dict(r) for r in db.execute("""SELECT g.file,g.name,g.expires FROM grants g JOIN files f ON f.id=g.file
                    WHERE f.owner=? AND g.name!=f.owner AND g.expires>?""",(s["name"],now))]
        events = [dict(r) for r in db.execute("SELECT ts,action,outcome,detail FROM events WHERE actor=? ORDER BY id DESC LIMIT 40",(s["name"],))]
        blocked = db.execute("SELECT count(*) FROM events WHERE actor=? AND outcome='Denied'",(s["name"],)).fetchone()[0]
    return {"files":files,"shares":shares,"events":events,"blocked":blocked,"operator":s["name"] == os.getenv("SENTINEL_ADMIN", ""),"nodes":[r is not None for r in storage.all_nodes("GET","health")]}

@app.get("/api/audit")
def audit(req: Request):
    with transaction() as db:
        session(db,req)
        return {"valid":verify(db)}

from .admin import install
install(app, session)

app.mount("/",StaticFiles(directory=Path(__file__).resolve().parents[1]/"frontend",html=True),name="ui")
