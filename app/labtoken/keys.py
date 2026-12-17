"""JWK（JSON Web Key）と暗号ライブラリの鍵オブジェクトの相互変換。"""
from cryptography.hazmat.primitives.asymmetric import rsa

from .errors import InvalidKeyError
from .util import b64url_decode, b64url_encode


def _int_from_b64(value) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def _b64_from_int(value: int) -> str:
    return b64url_encode(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def public_jwk(public_key: rsa.RSAPublicKey) -> dict:
    nums = public_key.public_numbers()
    return {"kty": "RSA", "n": _b64_from_int(nums.n), "e": _b64_from_int(nums.e)}


def rsa_public_from_jwk(jwk) -> rsa.RSAPublicKey:
    """RSA の公開鍵の JWK を、署名の検証に使える鍵オブジェクトにする。"""
    if jwk.get("kty") != "RSA":
        raise InvalidKeyError("RSA key required")
    try:
        return rsa.RSAPublicNumbers(e=_int_from_b64(jwk["e"]), n=_int_from_b64(jwk["n"])).public_key()
    except (KeyError, ValueError) as exc:
        raise InvalidKeyError("invalid RSA JWK") from exc


def oct_jwk(secret: bytes) -> dict:
    return {"kty": "oct", "k": b64url_encode(secret)}


def oct_from_jwk(jwk) -> bytes:
    """共通鍵（kty=oct）の JWK を、AES-256-GCM の鍵（32 バイト）にする。"""
    if jwk.get("kty") != "oct":
        raise InvalidKeyError("oct key required")
    try:
        secret = b64url_decode(jwk["k"])
    except KeyError as exc:
        raise InvalidKeyError("invalid oct JWK") from exc
    if len(secret) != 32:
        raise InvalidKeyError("A256GCM requires a 256-bit key")
    return secret
