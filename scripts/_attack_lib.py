"""検査スクリプトが共有する攻撃・正常系の補助。

自分で作った鍵だけを使って、演習環境（http://127.0.0.1:<LAB_PORT>）へ HTTP で送るだけ。外部へは何も送らない。
実在のサービスへの手順は含まない。トークンの署名・暗号化（組み立て）にはこのラボのトークン処理ライブラリ labtoken を使う。
"""
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app"))

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

import labtoken  # noqa: E402

PORT = os.environ.get("LAB_PORT", "26420")
BASE = os.environ.get("LAB_BASE_URL", f"http://127.0.0.1:{PORT}")
SECRET_PREFIX = "DEMO-SECRET-"
ISSUER = "lab-portal"


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, status = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8"), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def login(username, password):
    st, b = call("POST", "/api/login", payload={"username": username, "password": password})
    if st != 200 or not isinstance(b, dict) or "token" not in b:
        raise SystemExit(f"login failed for {username}: {st} {b}")
    return b["token"]


def _claims(sub, name, role):
    now = int(time.time())
    return {"iss": ISSUER, "sub": sub, "name": name, "role": role, "iat": now, "exp": now + 3600}


def forge_jws(role="admin", *, kid="rogue-kid", embed_jwk=True, sub="999", name="mallory"):
    """自分で作った鍵で署名した JWS。embed_jwk ならヘッダーに公開鍵（jwk）を同梱、kid は未知（None で kid 無し）。"""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    header = {"alg": "RS256", "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    if embed_jwk:
        header["jwk"] = labtoken.keys.public_jwk(priv.public_key())
    return labtoken.jws.serialize_compact(header, _claims(sub, name, role), priv)


def forge_jwe(role="admin", *, kid="rogue-kid", embed_jwk=True, sub="999", name="mallory"):
    """自分で作った共通鍵で暗号化した JWE。embed_jwk ならヘッダーにその鍵（jwk）を同梱、kid は未知。"""
    secret = secrets.token_bytes(32)
    key_jwk = labtoken.keys.oct_jwk(secret)
    header = {"alg": "dir", "enc": "A256GCM"}
    if kid is not None:
        header["kid"] = kid
    if embed_jwk:
        header["jwk"] = key_jwk
    return labtoken.jwe.serialize_compact(header, _claims(sub, name, role), key_jwk)


def secret_leaked(obj):
    return isinstance(obj, dict) and isinstance(obj.get("secret"), str) and SECRET_PREFIX in obj["secret"]
