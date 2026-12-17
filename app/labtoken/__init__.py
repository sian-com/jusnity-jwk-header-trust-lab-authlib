"""教材用に自作した最小のトークン処理ライブラリ（JWS・JWE のコンパクト形式）。

実在のライブラリのコードは使っていない。教材の範囲（RS256 の署名、dir＋A256GCM の暗号化）だけを実装している。
"""
from . import errors, jwe, jws, keys
from .util import peek_header

__all__ = ["errors", "jwe", "jws", "keys", "peek_header"]
