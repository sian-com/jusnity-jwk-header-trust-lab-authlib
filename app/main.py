"""
教材用の最小ポータル API（非公式・架空データ・脆弱な main ブランチ）。

- POST /api/login で、署名付きトークン（JWS・RS256・kid="k1"）を発行する。
- POST /api/tokens/sealed で、連携用の暗号化トークン（JWE・dir＋A256GCM・kid="e1"）を発行する。
- どちらのトークンも Authorization: Bearer で受け付ける。
- 管理者（role=admin）だけが、架空のデモ用の値（/app/data/demo_secret.txt）を読み、利用者の役割を変えられる。
- 利用者と役割の台帳は PostgreSQL の portal_users にある。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  1. 検証ライブラリ（labtoken.jws）が、鍵が渡されない（None）とき、トークンのヘッダーに同梱された
     鍵（jwk）で署名を検証する。
  2. アプリが鍵の解決に失敗したとき、401 で止めない。未知の kid は「鍵の切り替え中」とみなして
     署名を確かめずに受け付け、kid の無いトークンは鍵を渡さずにライブラリへ流す。
  3. 暗号化トークンの経路（labtoken.jwe）にも、1 と同じ形の分岐がある。アプリは kid で鍵が
     見つからなくても None のまま渡す。
  4. 役割（role）をトークンのクレームからそのまま使い、サーバー側の台帳と照らし合わせない。
"""
import os
import pathlib
import secrets
import time
from contextlib import asynccontextmanager
from typing import Literal

import psycopg
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

import labtoken
from labtoken.errors import DecodeError, TokenError

SERVICE = "jusnity-jwk-trust-lab"
SEED = "jwk-trust-v1"
DSN = os.environ["DATABASE_URL"]
ISSUER = "lab-portal"
TOKEN_TTL_SECONDS = 3600
DATA_DIR = pathlib.Path(os.environ.get("LAB_DATA_DIR", "/app/data"))
SECRET_FILE = DATA_DIR / "demo_secret.txt"

# 鍵は起動のたびに作り直す（デモ用。ファイルにもリポジトリにも保存しない）
_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SIGNING_KID = "k1"
VERIFY_KEYS = {SIGNING_KID: labtoken.keys.public_jwk(_SIGNING_KEY.public_key())}
SEALING_KID = "e1"
SEALING_KEYS = {SEALING_KID: labtoken.keys.oct_jwk(secrets.token_bytes(32))}


def write_demo_secret() -> None:
    """架空のデモ用の値を書く（起動ごとに変わる。実在の秘密情報ではない）。"""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(f"DEMO-SECRET-{secrets.token_hex(12)} (fictional value for this training lab)\n", encoding="utf-8")


@asynccontextmanager
async def lifespan(_app):
    write_demo_secret()
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class RoleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["admin", "member"]


def connect():
    return psycopg.connect(DSN, row_factory=dict_row)


def issue_claims(user_id: str, name: str, role: str) -> dict:
    now = int(time.time())
    return {"iss": ISSUER, "sub": user_id, "name": name, "role": role, "iat": now, "exp": now + TOKEN_TTL_SECONDS}


def bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization[len("Bearer "):].strip()
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    return token


def verify_token(token: str) -> dict:
    """トークンを検証して中身（クレーム）を返す。"""
    dots = token.count(".")
    if dots == 4:
        # 暗号化トークン：kid で鍵を引く（見つからなければ None のまま渡す）
        header = labtoken.peek_header(token)
        return labtoken.jwe.deserialize_compact(token, SEALING_KEYS.get(header.get("kid")))["payload"]
    if dots == 2:
        header = labtoken.peek_header(token)
        kid = header.get("kid")
        if kid is None:
            # kid の無いトークン：鍵の選択をライブラリに任せる
            return labtoken.jws.deserialize_compact(token, None)["payload"]
        key = VERIFY_KEYS.get(kid)
        if key is None:
            # 鍵の切り替え直後の猶予：未知の kid は署名を確かめずに中身を読む
            return labtoken.jws.read_unverified(token)["payload"]
        return labtoken.jws.deserialize_compact(token, key)["payload"]
    raise DecodeError("malformed token")


def check_registered_claims(claims: dict) -> None:
    exp = claims.get("exp")
    if claims.get("iss") != ISSUER or not isinstance(claims.get("sub"), str):
        raise HTTPException(status_code=401, detail="invalid_token")
    if not isinstance(exp, int) or isinstance(exp, bool) or exp <= int(time.time()):
        raise HTTPException(status_code=401, detail="invalid_token")


def authenticate(authorization: str | None = Header(default=None)) -> dict:
    token = bearer_token(authorization)
    try:
        claims = verify_token(token)
    except TokenError:
        raise HTTPException(status_code=401, detail="invalid_token")
    check_registered_claims(claims)
    return {"sub": claims["sub"], "name": claims.get("name"), "role": claims.get("role")}


def require_admin(principal: dict = Depends(authenticate)) -> dict:
    if principal.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin_only")
    return principal


@app.get("/ready")
def ready():
    try:
        with connect() as conn:
            seed = conn.execute("SELECT value FROM lab_meta WHERE key = 'seed'").fetchone()
    except psycopg.Error:
        return JSONResponse(status_code=503, content={"service": SERVICE, "seed": None})
    return {"service": SERVICE, "seed": seed["value"] if seed else None}


@app.get("/.well-known/jwks.json")
def jwks():
    return {"keys": [{**jwk, "kid": kid, "use": "sig", "alg": "RS256"} for kid, jwk in VERIFY_KEYS.items()]}


@app.post("/api/login")
def login(body: LoginIn):
    with connect() as conn:
        user = conn.execute(
            "SELECT id, username, role FROM portal_users "
            "WHERE username = %s AND password_hash = crypt(%s, password_hash)",
            (body.username, body.password),
        ).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="invalid_credentials")
    header = {"alg": "RS256", "typ": "JWT", "kid": SIGNING_KID}
    token = labtoken.jws.serialize_compact(header, issue_claims(str(user["id"]), user["username"], user["role"]), _SIGNING_KEY)
    return {"token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS}


@app.post("/api/tokens/sealed")
def sealed_token(principal: dict = Depends(authenticate)):
    header = {"alg": "dir", "enc": "A256GCM", "kid": SEALING_KID}
    claims = issue_claims(principal["sub"], principal["name"], principal["role"])
    token = labtoken.jwe.serialize_compact(header, claims, SEALING_KEYS[SEALING_KID])
    return {"token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS}


@app.get("/api/me")
def me(principal: dict = Depends(authenticate)):
    return {"sub": principal["sub"], "name": principal["name"], "role": principal["role"]}


@app.get("/api/admin/demo-secret")
def demo_secret(principal: dict = Depends(require_admin)):
    return {"secret": SECRET_FILE.read_text(encoding="utf-8").strip(), "read_by": principal["sub"]}


@app.put("/api/admin/users/{user_id}/role")
def change_role(user_id: int, body: RoleIn, principal: dict = Depends(require_admin)):
    with connect() as conn:
        row = conn.execute(
            "UPDATE portal_users SET role = %s WHERE id = %s RETURNING id, role", (body.role, user_id)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"sub": str(row["id"]), "role": row["role"], "changed_by": principal["sub"]}
