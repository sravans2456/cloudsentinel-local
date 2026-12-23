import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from fastapi import HTTPException

ROOT = Path(os.environ.get("SENTINEL_DATA", "data"))
ROOT.mkdir(parents=True, exist_ok=True)
KEYFILE = ROOT / "audit.key"
if not KEYFILE.exists():
    with KEYFILE.open("xb") as f:
        f.write(secrets.token_bytes(32))
    KEYFILE.chmod(0o600)
KEY = KEYFILE.read_bytes()

def connect():
    db = sqlite3.connect(ROOT / "catalog.sqlite3", timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db

@contextmanager
def transaction():
    db = connect()
    try:
        db.execute("BEGIN IMMEDIATE")
        yield db
        db.commit()
    except HTTPException:
        db.commit()  # Policy failures can create audit records or invalidate sessions.
        raise
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()

def init():
    with transaction() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt BLOB,verifier BLOB,public TEXT,vault TEXT,secret TEXT,last_step INTEGER DEFAULT -1);
        CREATE TABLE IF NOT EXISTS devices(name TEXT,token TEXT,PRIMARY KEY(name,token));
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,name TEXT,expires INTEGER,mfa INTEGER,new_device INTEGER);
        CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,name TEXT,owner TEXT,level TEXT,iv TEXT,digest TEXT,size INTEGER,ms REAL,created INTEGER);
        CREATE TABLE IF NOT EXISTS grants(file TEXT REFERENCES files(id),name TEXT REFERENCES users(name),wrapped TEXT,expires INTEGER,PRIMARY KEY(file,name));
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT,outcome TEXT,detail TEXT,tag TEXT);
        CREATE INDEX IF NOT EXISTS behavior ON events(actor,ts);
        """)
def signature(prev, values):
    raw = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()
    return hmac.new(KEY, prev.encode() + raw, hashlib.sha256).hexdigest()

def event(db, actor, action, outcome, detail=""):
    row = db.execute("SELECT id,tag FROM events ORDER BY id DESC LIMIT 1").fetchone()
    values = [(row["id"] + 1) if row else 1, int(time.time()), actor, action, outcome, detail]
    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)", (*values, signature(row["tag"] if row else "", values)))

def verify(db):
    prev = ""
    for expected, row in enumerate(db.execute("SELECT * FROM events ORDER BY id"), 1):
        if row["id"] != expected or not hmac.compare_digest(row["tag"], signature(prev, list(row)[:-1])):
            return False
        prev = row["tag"]
    return True
