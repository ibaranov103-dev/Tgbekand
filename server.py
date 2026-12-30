import hashlib
import hmac
import json
import os
import sqlite3
import time
from typing import Dict, List

import jwt
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")
ALGO = "HS256"
DB_PATH = "messenger.db"

app = FastAPI(title="TG Clone Backend")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS friendships (
                user_id INTEGER NOT NULL,
                friend_id INTEGER NOT NULL,
                PRIMARY KEY (user_id, friend_id)
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                text TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )


init_db()


def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    salt, digest = stored.split("$", 1)
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return hmac.compare_digest(check, digest)


def make_token(user_id: int, username: str) -> str:
    return jwt.encode(
        {"sub": user_id, "username": username, "exp": int(time.time()) + 86400 * 7},
        SECRET,
        algorithm=ALGO,
    )


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET, algorithms=[ALGO])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Невалидный токен") from exc


class AuthPayload(BaseModel):
    username: str
    password: str
    display_name: str | None = None


class FriendPayload(BaseModel):
    username: str


class ConnectionManager:
    def __init__(self) -> None:
        self.sockets: Dict[int, List[WebSocket]] = {}

    async def connect(self, user_id: int, ws: WebSocket) -> None:
        await ws.accept()
        self.sockets.setdefault(user_id, []).append(ws)

    def disconnect(self, user_id: int, ws: WebSocket) -> None:
        if user_id in self.sockets:
            self.sockets[user_id] = [s for s in self.sockets[user_id] if s is not ws]
            if not self.sockets[user_id]:
                del self.sockets[user_id]

    async def send_to_user(self, user_id: int, payload: dict) -> None:
        for ws in list(self.sockets.get(user_id, [])):
            try:
                await ws.send_text(json.dumps(payload, ensure_ascii=False))
            except Exception:
                self.disconnect(user_id, ws)


manager = ConnectionManager()


def get_user_from_header(authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    return decode_token(authorization.split(" ", 1)[1])


@app.get("/")
def serve_client():
    return FileResponse("client.html")


@app.post("/api/register")
def register(data: AuthPayload):
    username = data.username.strip().lstrip("@").lower()
    if len(username) < 3 or len(data.password) < 4:
        raise HTTPException(status_code=400, detail="Логин от 3 символов, пароль от 4")
    display_name = (data.display_name or username).strip()
    pw_hash = hash_password(data.password)
    try:
        with db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)",
                (username, display_name, pw_hash),
            )
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Такой @username уже занят")
    return {"token": make_token(user_id, username), "user": {"id": user_id, "username": username, "display_name": display_name}}


@app.post("/api/login")
def login(data: AuthPayload):
    username = data.username.strip().lstrip("@").lower()
    with db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not row or not verify_password(data.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    return {
        "token": make_token(row["id"], row["username"]),
        "user": {"id": row["id"], "username": row["username"], "display_name": row["display_name"]},
    }


@app.get("/api/friends")
def list_friends(authorization: str | None = None):
    payload = get_user_from_header(authorization)
    uid = int(payload["sub"])
    with db() as conn:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.display_name
            FROM friendships f
            JOIN users u ON u.id = f.friend_id
            WHERE f.user_id = ?
            ORDER BY u.display_name
            """,
            (uid,),
        ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/friends")
def add_friend(data: FriendPayload, authorization: str | None = None):
    payload = get_user_from_header(authorization)
    uid = int(payload["sub"])
    target = data.username.strip().lstrip("@").lower()
    with db() as conn:
        friend = conn.execute("SELECT id, username, display_name FROM users WHERE username = ?", (target,)).fetchone()
        if not friend:
            raise HTTPException(status_code=404, detail="Пользователь не найден")
        if friend["id"] == uid:
            raise HTTPException(status_code=400, detail="Нельзя добавить самого себя")
        conn.execute("INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)", (uid, friend["id"]))
        conn.execute("INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)", (friend["id"], uid))
    return dict(friend)


@app.get("/api/messages/{peer_id}")
def get_messages(peer_id: int, authorization: str | None = None):
    payload = get_user_from_header(authorization)
    uid = int(payload["sub"])
    with db() as conn:
        rows = conn.execute(
            """
            SELECT id, sender_id, receiver_id, text, created_at
            FROM messages
            WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
            ORDER BY id ASC
            """,
            (uid, peer_id, peer_id, uid),
        ).fetchall()
    return [dict(r) for r in rows]


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str):
    payload = decode_token(token)
    uid = int(payload["sub"])
    await manager.connect(uid, websocket)
    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            if msg.get("type") != "message":
                continue
            peer_id = int(msg["to"])
            text = str(msg.get("text", "")).strip()
            if not text:
                continue
            created_at = int(time.time())
            with db() as conn:
                cur = conn.execute(
                    "INSERT INTO messages (sender_id, receiver_id, text, created_at) VALUES (?, ?, ?, ?)",
                    (uid, peer_id, text, created_at),
                )
                msg_id = cur.lastrowid
            record = {
                "type": "message",
                "id": msg_id,
                "sender_id": uid,
                "receiver_id": peer_id,
                "text": text,
                "created_at": created_at,
            }
            await manager.send_to_user(uid, record)
            await manager.send_to_user(peer_id, record)
    except WebSocketDisconnect:
        manager.disconnect(uid, websocket)

