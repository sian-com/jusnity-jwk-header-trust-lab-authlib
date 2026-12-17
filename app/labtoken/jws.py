"""JWS（署名付きトークン）のコンパクト形式。教材用の最小実装（RS256 のみ）。

key には次のどれかを渡す。
  - RSA の公開鍵の JWK（dict）
  - 鍵を選ぶ関数 key(header, payload) -> JWK
  - None

欠陥（教材用・層1）：key が None で、ヘッダーに "jwk" があると、その鍵（トークンに同梱された鍵）で
署名を検証してしまう。
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errors import BadSignatureError, DecodeError, UnsupportedAlgorithmError
from .keys import rsa_public_from_jwk
from .util import b64url_decode, b64url_encode, json_bytes, json_object

ALLOWED_ALGS = ("RS256",)


def serialize_compact(header: dict, payload: dict, private_key: rsa.RSAPrivateKey) -> str:
    if header.get("alg") not in ALLOWED_ALGS:
        raise UnsupportedAlgorithmError("unsupported alg")
    signing_input = (b64url_encode(json_bytes(header)) + "." + b64url_encode(json_bytes(payload))).encode("ascii")
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode("ascii") + "." + b64url_encode(sig)


def _split(token: str):
    if not isinstance(token, str):
        raise DecodeError("token must be a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise DecodeError("JWS compact serialization needs 3 parts")
    header = json_object(b64url_decode(parts[0]))
    payload = json_object(b64url_decode(parts[1]))
    signature = b64url_decode(parts[2])
    return header, payload, (parts[0] + "." + parts[1]).encode("ascii"), signature


def read_unverified(token: str) -> dict:
    """署名を確かめずにヘッダーと中身を読む（表示・調査用）。"""
    header, payload, _, _ = _split(token)
    return {"header": header, "payload": payload}


def deserialize_compact(token: str, key=None) -> dict:
    """署名を検証して、ヘッダーと中身を返す。検証できなければ TokenError を投げる。"""
    header, payload, signing_input, signature = _split(token)
    if header.get("alg") not in ALLOWED_ALGS:
        raise UnsupportedAlgorithmError("unsupported alg")
    if callable(key):
        key = key(header, payload)
    elif key is None and "jwk" in header:
        key = header["jwk"]
    public_key = rsa_public_from_jwk(key)
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise BadSignatureError("signature mismatch") from exc
    return {"header": header, "payload": payload}
