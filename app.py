import json
import base64
import hmac
import hashlib
import os
from flask import Flask, request, render_template, make_response, redirect, url_for

app = Flask(__name__)

SECRET = os.environ.get("JWT_SECRET", "h00tCTF_s3cr3t_k3y_2024")
FLAG   = "hoot{jwt_alg_n0n3_byp4ss}"


# ── JWT helpers ──────────────────────────────────────────────────────────────

def _b64url_encode(data):
    if isinstance(data, dict):
        data = json.dumps(data, separators=(",", ":")).encode()
    elif isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s):
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


def create_token(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url_encode(header)
    p = _b64url_encode(payload)
    sig = hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def verify_token(token: str):
    """
    Returns the decoded payload dict, or None on failure.

    INTENTIONALLY VULNERABLE: accepts alg=none (unsigned tokens).
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header  = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        alg     = header.get("alg", "")

        if alg == "none":
            # Accept unsigned token — no signature check performed
            return payload

        if alg == "HS256":
            msg      = f"{parts[0]}.{parts[1]}".encode()
            expected = hmac.new(SECRET.encode(), msg, hashlib.sha256).digest()
            if hmac.compare_digest(_b64url_encode(expected), parts[2]):
                return payload

    except Exception:
        pass
    return None


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["POST"])
def login():
    token = create_token({"role": "guest", "user": "visitor"})
    resp  = make_response(redirect(url_for("portal")))
    # httponly=False so students can inspect the cookie in DevTools
    resp.set_cookie("token", token, httponly=False, samesite="Lax")
    return resp


@app.route("/portal")
def portal():
    token = request.cookies.get("token")
    if not token:
        return redirect(url_for("index"))

    payload = verify_token(token)
    if payload is None:
        return render_template("portal.html", role=None, flag=None,
                               error="Token validation failed.")

    role = payload.get("role", "unknown")
    flag = FLAG if role == "admin" else None
    return render_template("portal.html", role=role, flag=flag, error=None)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
