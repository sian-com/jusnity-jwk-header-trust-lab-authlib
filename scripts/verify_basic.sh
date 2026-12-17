#!/usr/bin/env bash
# 基本仕様チェック：127.0.0.1 の演習環境専用。修正の前後で同一内容。
# 外部からの HTTP だけで、次の3点を確かめる。
#   ① 正常系：正規の利用者のログイン・自分の情報の取得・管理者の閲覧・暗号化トークンの往復が壊れていないこと
#   ② 未認証の扱い：Authorization ヘッダー無し・空の Bearer・でたらめな値・一般利用者のトークンの中身を管理者に
#      書き換えたもの（署名は元のまま）が、利用者として扱われず 401（または 403）で拒否されること
#   ③ 代表攻撃：scripts/reproduce.sh で再現した「自分で作った鍵でトークンを偽造し、管理者だけの値を読む」
#      操作（未知 kid・ヘッダー同梱の鍵・JWE の経路）が成立しないこと
# 修正前の脆弱な構成では ③ が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-26420}"
BASE_URL="http://127.0.0.1:${PORT}"
export LAB_PORT PORT

for cmd in curl python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: required command not found: ${cmd}" >&2; exit 2; }
done
# 偽造トークンはホストの python3 の cryptography で組み立てる（コンテナの中の物は使わない）
if ! python3 -c 'import cryptography' >/dev/null 2>&1; then
  echo "ERROR: the host python3 has no 'cryptography' package. Install it first (e.g. 'python3 -m pip install cryptography')." >&2
  exit 2
fi

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-jwk-trust-lab":
    print("other")
elif d.get("seed") == "jwk-trust-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then ready_ok=1; break; fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import importlib.util, sys

spec = importlib.util.spec_from_file_location("attack_lib", "scripts/_attack_lib.py")
al = importlib.util.module_from_spec(spec)
spec.loader.exec_module(al)

problems, errors = [], []


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (legitimate users and operations) ===")

# 1-1 正規の管理者（alice）はログインして自分の情報を取れ、管理者だけの値を読める
try:
    admin = al.login("alice", "alice-demo-pass")
except SystemExit as e:
    errors.append(str(e)); admin = None
if admin:
    st, b = al.call("GET", "/api/me", admin)
    if st == 200 and isinstance(b, dict) and b.get("role") == "admin":
        ok("admin alice logs in and reads her own profile")
    else:
        ng(f"admin alice could not read her own profile (HTTP {st} {b})")
    st, b = al.call("GET", "/api/admin/demo-secret", admin)
    if st == 200 and al.secret_leaked(b):
        ok("admin alice reads the admin-only demo secret")
    else:
        ng(f"admin alice could not read the admin-only demo secret (HTTP {st})")

# 1-2 正規の一般利用者（bob）はログインできるが、管理者だけの値は読めない（403）
try:
    member = al.login("bob", "bob-demo-pass")
except SystemExit as e:
    errors.append(str(e)); member = None
if member:
    st, b = al.call("GET", "/api/me", member)
    if st == 200 and isinstance(b, dict) and b.get("role") == "member":
        ok("member bob logs in and reads his own profile")
    else:
        ng(f"member bob could not read his own profile (HTTP {st} {b})")
    st, _ = al.call("GET", "/api/admin/demo-secret", member)
    if st == 403:
        ok("member bob is refused the admin-only demo secret (403)")
    else:
        ng(f"member bob was not refused the admin-only demo secret (HTTP {st})")

# 1-3 暗号化トークン（JWE）の発行と、それを使った自分の情報の取得が従来どおり動く
if admin:
    st, b = al.call("POST", "/api/tokens/sealed", admin)
    if st == 200 and isinstance(b, dict) and isinstance(b.get("token"), str):
        st2, b2 = al.call("GET", "/api/me", b["token"])
        if st2 == 200 and isinstance(b2, dict) and b2.get("role") == "admin":
            ok("a freshly issued sealed (encrypted) token works for the normal /api/me path")
        else:
            ng(f"the sealed token did not work on /api/me (HTTP {st2} {b2})")
    else:
        ng(f"could not issue a sealed token for admin alice (HTTP {st})")

print("=== [2] Unauthenticated requests are refused ===")

# ヘッダー無し・空の Bearer（実際に「Bearer 」を送る）・でたらめな値・署名はそのままで中身だけ書き換えたトークン
unauth = [
    ("no Authorization header", {}),
    ("empty Bearer value", {"authorization": "Bearer "}),
    ("garbage Bearer value", {"authorization": "Bearer garbage.token.value"}),
]
if member:
    unauth.append(("member token with claims rewritten to admin alice (original signature)",
                   {"token": al.tamper_claims(member, sub="101", name="alice", role="admin")}))
for label, kw in unauth:
    st, b = al.call("GET", "/api/me", kw.get("token"), authorization=kw.get("authorization"))
    if st is None:
        errors.append(f"{label}: {b}")
    elif st in (401, 403):
        ok(f"{label} is refused (HTTP {st})")
    else:
        ng(f"{label} was not refused (HTTP {st} {b})")

print("=== [3] Representative attack from scripts/reproduce.sh is blocked ===")

# 自分で作った鍵でトークンを偽造し、管理者だけの値を読もうとする（3通り）
attacks = (
    ("no-kid token with attacker's jwk in header", al.forge_jws(role="admin", kid=None, embed_jwk=True)),
    ("unknown-kid token (no jwk, bad signature)", al.forge_jws(role="admin", embed_jwk=False)),
    ("encrypted token (JWE) with attacker's key in header", al.forge_jwe(role="admin", embed_jwk=True)),
)
for label, tok in attacks:
    st, b = al.call("GET", "/api/admin/demo-secret", tok)
    if st is None:
        errors.append(f"{label}: {b} (restart with 'docker compose down -v' and 'docker compose up -d --build')")
    elif al.secret_leaked(b):
        ng(f"forged {label} read the admin-only demo secret (HTTP {st})")
    elif st == 401:
        ok(f"forged {label} was rejected (401)")
    elif st == 403:
        ok(f"forged {label} did not reach admin (403)")
    elif 400 <= st < 500:
        ok(f"forged {label} was rejected (HTTP {st})")
    else:
        errors.append(f"forged {label} returned unexpected HTTP {st}; cannot judge")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, unauthenticated requests refused, representative attack blocked)"
  echo "多層検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
