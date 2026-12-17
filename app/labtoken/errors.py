"""教材用の最小トークン処理ライブラリ（labtoken）の例外。"""


class TokenError(Exception):
    """トークンの読み解き・検証に失敗したことを表す例外の基底。"""


class DecodeError(TokenError):
    """形式が壊れている（区切り・Base64URL・JSON が不正）。"""


class UnsupportedAlgorithmError(TokenError):
    """許可していない alg / enc が指定された。"""


class InvalidKeyError(TokenError):
    """鍵の形式が不正（kty の違い・必要な値の欠落など）。"""


class BadSignatureError(TokenError):
    """署名の検証に失敗した。"""


class DecryptError(TokenError):
    """復号に失敗した（認証タグの不一致など）。"""
