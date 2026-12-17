"""Base64URL と JSON の小さな補助関数。"""
import base64
import binascii
import json
import re

from .errors import DecodeError

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not _B64URL_RE.match(segment):
        raise DecodeError("invalid base64url segment")
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError) as exc:
        raise DecodeError("invalid base64url segment") from exc


def json_object(raw: bytes) -> dict:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DecodeError("invalid JSON segment") from exc
    if not isinstance(obj, dict):
        raise DecodeError("JSON segment is not an object")
    return obj


def json_bytes(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def peek_header(token: str) -> dict:
    """トークンの先頭（保護ヘッダー）だけを読む。検証はしない。"""
    if not isinstance(token, str) or "." not in token:
        raise DecodeError("malformed token")
    return json_object(b64url_decode(token.split(".", 1)[0]))
