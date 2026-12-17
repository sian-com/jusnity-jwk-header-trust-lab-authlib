"""JWE（暗号化トークン）のコンパクト形式。教材用の最小実装（alg=dir・enc=A256GCM のみ）。

key には次のどれかを渡す。
  - 共通鍵（kty=oct）の JWK（dict）
  - 鍵を選ぶ関数 key(header, None) -> JWK
  - None

欠陥（教材用・層3）：key が None で、ヘッダーに "jwk" があると、その鍵（トークンに同梱された鍵）で
復号してしまう（JWS 側と同じ形の分岐）。
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import DecodeError, DecryptError, UnsupportedAlgorithmError
from .keys import oct_from_jwk
from .util import b64url_decode, b64url_encode, json_bytes, json_object

ALLOWED_ALG = "dir"
ALLOWED_ENC = "A256GCM"


def serialize_compact(header: dict, payload: dict, key_jwk: dict) -> str:
    if header.get("alg") != ALLOWED_ALG or header.get("enc") != ALLOWED_ENC:
        raise UnsupportedAlgorithmError("unsupported alg/enc")
    protected = b64url_encode(json_bytes(header))
    iv = os.urandom(12)
    sealed = AESGCM(oct_from_jwk(key_jwk)).encrypt(iv, json_bytes(payload), protected.encode("ascii"))
    ciphertext, tag = sealed[:-16], sealed[-16:]
    return ".".join([protected, "", b64url_encode(iv), b64url_encode(ciphertext), b64url_encode(tag)])


def prepare_key(header: dict, key):
    if callable(key):
        key = key(header, None)
    elif key is None and "jwk" in header:
        key = header["jwk"]
    return key


def deserialize_compact(token: str, key=None) -> dict:
    """復号して、ヘッダーと中身を返す。復号できなければ TokenError を投げる。"""
    if not isinstance(token, str):
        raise DecodeError("token must be a string")
    parts = token.split(".")
    if len(parts) != 5:
        raise DecodeError("JWE compact serialization needs 5 parts")
    header = json_object(b64url_decode(parts[0]))
    if header.get("alg") != ALLOWED_ALG or header.get("enc") != ALLOWED_ENC:
        raise UnsupportedAlgorithmError("unsupported alg/enc")
    if parts[1] != "":
        raise DecodeError("alg=dir must not carry an encrypted key")
    iv, ciphertext, tag = (b64url_decode(p) for p in parts[2:])
    secret = oct_from_jwk(prepare_key(header, key))
    try:
        plaintext = AESGCM(secret).decrypt(iv, ciphertext + tag, parts[0].encode("ascii"))
    except (InvalidTag, ValueError) as exc:
        raise DecryptError("decryption failed") from exc
    return {"header": header, "payload": json_object(plaintext)}
