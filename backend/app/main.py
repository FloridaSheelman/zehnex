import os, re, hmac, hashlib, secrets, sqlite3, time
from pathlib import Path
from typing import Optional
import httpx
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field

ROOT = Path(__file__).resolve().parents[2]
DB_PATH = Path(os.getenv("ZEHNEX_DB_PATH", "/data/zehnex.sqlite3"))
try:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
except OSError:
    DB_PATH = ROOT / "zehnex.sqlite3"
SECRET = os.getenv("ZEHNEX_SECRET_KEY", "")
ADMIN_EMAILS = {x.strip().lower() for x in os.getenv("ZEHNEX_ADMIN_EMAILS", "atimovumar4@gmail.com").split(",") if x.strip()}
app = FastAPI(title="ZEHNEX CORE", version="0.1.0")
app.mount("/assets", StaticFiles(directory=ROOT / "assets"), name="assets")

def db():
    con=sqlite3.connect(DB_PATH); con.row_factory=sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at INTEGER NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, created_at INTEGER NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))""")
    return con

def hash_password(password: str, salt: Optional[bytes]=None):
    salt=salt or secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,310000)
    return salt.hex()+":"+digest.hex()

def verify_password(password, encoded):
    try:
        salt_hex,digest_hex=encoded.split(":")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt_hex),310000).hex(),digest_hex)
    except Exception: return False

def token_for(user):
    if not SECRET: raise HTTPException(503,"Authentication is not configured: set ZEHNEX_SECRET_KEY.")
    payload=f"{user['id']}:{user['email']}:{user['role']}:{int(time.time())+86400}"
    sig=hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return secrets.token_urlsafe(8)+"."+payload.encode().hex()+"."+sig

def current_user(authorization: Optional[str]=Header(None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Sign in required.")
    try:
        _,encoded,sig=authorization[7:].split(".")
        payload=bytes.fromhex(encoded).decode()
        expected=hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
        if not SECRET or not hmac.compare_digest(sig,expected): raise ValueError()
        uid,email,role,expiry=payload.split(":")
        if int(expiry)<time.time(): raise ValueError()
        with db() as con: user=con.execute("SELECT id,name,email,role FROM users WHERE id=? AND email=?",(int(uid),email)).fetchone()
        if not user: raise ValueError()
        return dict(user)
    except Exception: raise HTTPException(401,"Session expired. Sign in again.")

class Register(BaseModel):
    name: str=Field(min_length=2,max_length=80)
    email: EmailStr
    password: str=Field(min_length=10,max_length=128)
class Login(BaseModel):
    email: EmailStr
    password: str=Field(min_length=1,max_length=128)
class ChatInput(BaseModel):
    message: str=Field(min_length=1,max_length=12000)
    provider: str="auto"

@app.get("/")
def home(): return FileResponse(ROOT/"index.html")
@app.get("/styles.css")
def styles(): return FileResponse(ROOT/"styles.css",media_type="text/css")
@app.get("/app.js")
def script(): return FileResponse(ROOT/"app.js",media_type="application/javascript")
@app.get("/api/health")
def health(): return {"status":"ok","service":"ZEHNEX CORE","version":"0.1.0"}
@app.post("/api/auth/register")
def register(data:Register):
    if not SECRET: raise HTTPException(503,"Early access registration is temporarily closed until the server secret is configured.")
    email=str(data.email).lower()
    role="admin" if email in ADMIN_EMAILS else "user"
    try:
        with db() as con:
            cur=con.execute("INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",(data.name.strip(),email,hash_password(data.password),role,int(time.time())))
            user={"id":cur.lastrowid,"name":data.name.strip(),"email":email,"role":role}
    except sqlite3.IntegrityError: raise HTTPException(409,"An account with this email already exists.")
    return {"access_token":token_for(user),"token_type":"bearer","user":user}
@app.post("/api/auth/login")
def login(data:Login):
    with db() as con: user=con.execute("SELECT id,name,email,password_hash,role FROM users WHERE email=?",(str(data.email).lower(),)).fetchone()
    if not user or not verify_password(data.password,user["password_hash"]): raise HTTPException(401,"Incorrect email or password.")
    safe={k:user[k] for k in ("id","name","email","role")}
    return {"access_token":token_for(safe),"token_type":"bearer","user":safe}
@app.get("/api/auth/me")
def me(user=Depends(current_user)): return {"user":user}
@app.get("/api/models")
def models(user=Depends(current_user)):
    return {"models":[{"id":"gpt","name":"GPT","available":bool(os.getenv("OPENAI_API_KEY"))},{"id":"claude","name":"Claude","available":bool(os.getenv("ANTHROPIC_API_KEY"))},{"id":"grok","name":"Grok","available":bool(os.getenv("XAI_API_KEY"))}]}
async def ask_provider(provider, prompt):
    if provider=="grok":
        key=os.getenv("XAI_API_KEY"); url="https://api.x.ai/v1/chat/completions"; model=os.getenv("XAI_MODEL","grok-3-mini")
        headers={"Authorization":f"Bearer {key}"} if key else {}
        body={"model":model,"messages":[{"role":"user","content":prompt}]}
    elif provider=="gpt":
        key=os.getenv("OPENAI_API_KEY"); url="https://api.openai.com/v1/chat/completions"; model=os.getenv("OPENAI_MODEL","gpt-4o-mini")
        headers={"Authorization":f"Bearer {key}"} if key else {}
        body={"model":model,"messages":[{"role":"user","content":prompt}]}
    elif provider=="claude":
        key=os.getenv("ANTHROPIC_API_KEY"); url="https://api.anthropic.com/v1/messages"; model=os.getenv("ANTHROPIC_MODEL","claude-3-5-haiku-latest")
        headers={"x-api-key":key or "","anthropic-version":"2023-06-01"}
        body={"model":model,"max_tokens":1200,"messages":[{"role":"user","content":prompt}]}
    else: raise HTTPException(400,"Unknown model provider.")
    if not key: raise HTTPException(503,f"{provider.upper()} API key is not configured on the server.")
    async with httpx.AsyncClient(timeout=45) as client:
        response=await client.post(url,headers=headers,json=body)
    if response.status_code>=400: raise HTTPException(502,f"{provider.upper()} provider request failed.")
    data=response.json()
    return data["content"][0]["text"] if provider=="claude" else data["choices"][0]["message"]["content"]
@app.post("/api/chat")
async def chat(data:ChatInput,user=Depends(current_user)):
    order=["grok","gpt","claude"] if data.provider=="auto" else [data.provider]
    errors=[]
    for provider in order:
        try:
            answer=await ask_provider(provider,data.message)
            with db() as con:
                con.executemany("INSERT INTO messages(user_id,role,content,created_at) VALUES(?,?,?,?)",[(user["id"],"user",data.message,int(time.time())),(user["id"],"assistant",answer,int(time.time()))])
            return {"answer":answer,"provider":provider}
        except HTTPException as exc:
            if data.provider!="auto": raise exc
            errors.append(str(exc.detail))
    raise HTTPException(503,"No AI provider is configured. Add an API key in the server environment.")
@app.get("/api/admin/summary")
def admin_summary(user=Depends(current_user)):
    if user["role"]!="admin": raise HTTPException(403,"Administrator access required.")
    with db() as con:
        users=con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        messages=con.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    return {"users":users,"messages":messages,"admin":user["email"]}
