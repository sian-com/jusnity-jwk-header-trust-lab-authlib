"""検査スクリプトが共有する攻撃・正常系の補助。

自分で作った鍵だけを使って、演習環境（http://127.0.0.1:<LAB_PORT>）へ HTTP で送るだけ。外部へは何も送らない。
実在のサービスへの手順は含まない。偽造トークンの組み立ては、ホストの python3 に入れた cryptography だけで行い、
演習環境のコード（app/ の検証ライブラリ labtoken）は読み込まない。未知の kid は実行のたびに乱数で作る。
"""
import base64
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    sys.exit(
        "ERROR: the host python3 has no 'cryptography' package. "
        "Install it first (e.g. 'python3 -m pip install cryptography') and run this script again."
    )

PORT = os.environ.get("LAB_PORT", "26420")
BASE = f"http://127.0.0.1:{PORT}"
SECRET_PREFIX = "DEMO-SECRET-"
ISSUER = "lab-portal"
RANDOM_KID = object()  # 既定値：実行のたびに作る、サーバーが知らない kid


def call(method, path, token=None, payload=None, *, authorization=None):
    """演習環境の API を呼ぶ。authorization を渡すと Authorization ヘッダーをその値のまま送る（空の Bearer の検査用）。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if authorization is not None:
        req.add_header("Authorization", authorization)
    elif token:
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


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _b64_int(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def random_kid() -> str:
    return "kid-" + secrets.token_hex(6)


def _claims(sub, name, role):
    now = int(time.time())
    return {"iss": ISSUER, "sub": sub, "name": name, "role": role, "iat": now, "exp": now + 3600}


def _header(base, kid):
    header = dict(base)
    if kid is RANDOM_KID:
        kid = random_kid()
    if kid is not None:
        header["kid"] = kid
    return header


def forge_jws(role="admin", *, kid=RANDOM_KID, embed_jwk=True, sub="101", name="alice"):
    """自分で作った RSA 鍵で署名した JWS（RS256）。embed_jwk ならヘッダーに公開鍵（jwk）を同梱。kid=None で kid 無し。"""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    header = _header({"alg": "RS256", "typ": "JWT"}, kid)
    if embed_jwk:
        nums = priv.public_key().public_numbers()
        header["jwk"] = {"kty": "RSA", "n": _b64_int(nums.n), "e": _b64_int(nums.e)}
    signing_input = (_b64(_json(header)) + "." + _b64(_json(_claims(sub, name, role)))).encode("ascii")
    sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode("ascii") + "." + _b64(sig)


def forge_jwe(role="admin", *, kid=RANDOM_KID, embed_jwk=True, sub="101", name="alice"):
    """自分で作った共通鍵で暗号化した JWE（dir＋A256GCM）。embed_jwk ならヘッダーにその鍵（jwk）を同梱。"""
    secret = secrets.token_bytes(32)
    header = _header({"alg": "dir", "enc": "A256GCM"}, kid)
    if embed_jwk:
        header["jwk"] = {"kty": "oct", "k": _b64(secret)}
    protected = _b64(_json(header))
    iv = os.urandom(12)
    sealed = AESGCM(secret).encrypt(iv, _json(_claims(sub, name, role)), protected.encode("ascii"))
    return ".".join([protected, "", _b64(iv), _b64(sealed[:-16]), _b64(sealed[-16:])])


def tamper_claims(token, **changes):
    """正規の JWS の中身（クレーム）だけを書き換え、署名は元のまま残したトークン（改ざんの検査用）。"""
    head, body, sig = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims.update(changes)
    return ".".join([head, _b64(_json(claims)), sig])


def secret_leaked(obj):
    return isinstance(obj, dict) and isinstance(obj.get("secret"), str) and SECRET_PREFIX in obj["secret"]
