
import os
import hmac
import hashlib
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="ANONA USERS Auth")

DB_PATH = os.getenv("AUTH_DB_PATH", "anona_auth.db")
INTERNAL_SECRET = os.getenv("AUTH_INTERNAL_SECRET", "")


def connect():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS codes (
                code_hash TEXT PRIMARY KEY,
                telegram_id TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)


def hash_code(code):
    return hmac.new(
        INTERNAL_SECRET.encode(),
        code.encode(),
        hashlib.sha256
    ).hexdigest()


class IssueRequest(BaseModel):
    telegram_id: str


class VerifyRequest(BaseModel):
    code: str


@app.on_event("startup")
def startup():
    if len(INTERNAL_SECRET) < 32:
        raise RuntimeError("AUTH_INTERNAL_SECRET must be at least 32 characters")
    init_db()


@app.get("/health")
def health():
    return {"status": "ok", "service": "ANONA USERS Auth"}


@app.post("/telegram/issue")
def issue_code(
    data: IssueRequest,
    x_internal_secret: str = Header(default="")
):
    if not hmac.compare_digest(x_internal_secret, INTERNAL_SECRET):
        raise HTTPException(status_code=403, detail="Forbidden")

    if not data.telegram_id.isdigit():
        raise HTTPException(status_code=400, detail="Invalid Telegram ID")

    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hash_code(code)
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)

    with connect() as db:
        db.execute(
            "DELETE FROM codes WHERE expires_at < ?",
            (datetime.now(timezone.utc).isoformat(),)
        )
        db.execute(
            "INSERT INTO codes (code_hash, telegram_id, expires_at) VALUES (?, ?, ?)",
            (code_hash, data.telegram_id, expires.isoformat())
        )

    return {"code": code, "expires_in": 300}


@app.post("/auth/verify")
def verify_code(data: VerifyRequest):
    if len(data.code) != 6 or not data.code.isdigit():
        raise HTTPException(status_code=400, detail="Invalid code")

    code_hash = hash_code(data.code)

    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT telegram_id, expires_at FROM codes WHERE code_hash = ?",
            (code_hash,)
        ).fetchone()

        if not row:
            raise HTTPException(status_code=401, detail="Invalid or expired code")

        db.execute("DELETE FROM codes WHERE code_hash = ?", (code_hash,))

        expires = datetime.fromisoformat(row["expires_at"])
        if expires <= datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Invalid or expired code")

        telegram_id = row["telegram_id"]

    return {"verified": True, "telegram_id": telegram_id}
