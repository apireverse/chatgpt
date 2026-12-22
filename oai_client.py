#!/usr/bin/env python3
"""ChatGPT Android backend client - full build.

Recovered from com.openai.chatgpt 1.2026.342 (arm64-v8a):
  POST https://auth.openai.com/api/accounts/authorize      (PKCE + nonce)
  POST https://auth.openai.com/api/accounts/oauth/token     (code / refresh_token)
  POST /backend-api/sentinel/chat-requirements
  POST /backend-api/f/conversation         (text/event-stream)
  GET  /backend-api/models?iim=true&supports_model_picker_upgrade_presets=true

Stdlib only. The app stores a DPoP token, but the backend accepts it as a
plain Bearer token; no DPoP proof is needed.

Termux:
  cd ~
  python oai_client.py --import-app                 # root: pull token from installed app
  python oai_client.py --token-file ~/oai_token.json --models
  python oai_client.py "Привет" --model gpt-6
  python oai_client.py --status

  # token, account_id, conversation_id and history persist in ~/.oai_state.json
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

BASE = os.getenv("OAI_BASE_URL", "https://android.chat.openai.com").rstrip("/")
TOKEN = os.getenv("OAI_TOKEN", "")
ACCOUNT = os.getenv("OAI_ACCOUNT_ID", "")
MODEL = os.getenv("OAI_MODEL", "")
CLIENT_SESSION_ID = str(uuid.uuid4())
APP_VERSION = "1.2026.342"

_HOME = os.getenv("HOME") or str(Path(__file__).resolve().parent)
STATE_FILE = Path(os.getenv("OAI_STATE", str(Path(_HOME) / ".oai_state.json")))

CLIENT_ID = os.getenv("OAI_CLIENT_ID", "app_xwBKzt04752TTSfXnki17hmB")
REDIRECT_URI = os.getenv("OAI_REDIRECT_URI", "https://platform.openai.com/auth/ext_callback")
AUTH_BASE = "https://auth.openai.com"
TOKEN_PATHS = ("/api/accounts/oauth/token", "/oauth/token")
APP_PREFS = "/data/data/com.openai.chatgpt/shared_prefs/com.auth0.authentication.storage.xml"


class ApiError(Exception):
    pass


# ---------- HTTP ----------

def headers(path, extra=None):
    h = {
        "Authorization": f"Bearer {TOKEN}",
        "ChatGPT-Account-Id": ACCOUNT,
        "oai-session-id": CLIENT_SESSION_ID,
        "X-Client-Version": APP_VERSION,
        "OAI-Client-Type": "android",
        "OAI-Package-Name": "com.openai.chatgpt",
        "X-Platform": "android",
        "X-OpenAI-Target-Path": path,
        "User-Agent": f"ChatGPT/{APP_VERSION} Android",
        "Accept": "application/json",
    }
    if extra:
        h.update(extra)
    return h


def request(method, path, body=None, extra=None):
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
    h = dict(extra or {})
    if body is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers(path, h))
    try:
        return urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        raise ApiError(f"HTTP {e.code} on {path}: {raw[:800]}") from None
    except urllib.error.URLError as e:
        raise ApiError(f"network error on {path}: {e.reason}") from None


def get_json(method, path, body=None):
    with request(method, path, body) as r:
        return json.loads(r.read().decode())


def get_requirements():
    return get_json("POST", "/backend-api/sentinel/chat-requirements", {})


def get_models():
    r = get_json("GET", "/backend-api/models?iim=true&supports_model_picker_upgrade_presets=true")
    slugs = [m["slug"] for m in (r.get("models") or []) if m.get("slug")]
    for v in r.get("versions") or []:
        for p in v.get("intelligence_presets") or []:
            if p.get("model_slug"):
                slugs.append(p["model_slug"])
    return r.get("default_model_slug", ""), sorted(set(slugs))


# ---------- state / JWT ----------

def load_state():
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def jwt_claims(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def jwt_claim(token, key):
    claims = jwt_claims(token)
    if key in claims:
        return claims[key]
    return (claims.get("https://api.openai.com/auth") or {}).get(key)


def account_from_token(token):
    return jwt_claim(token, "chatgpt_account_id") or jwt_claim(token, "user_id") or ""


def expiry_from_token(token):
    exp = jwt_claim(token, "exp")
    return float(exp) if exp else 0.0


# ---------- token acquisition ----------

def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def start_login(state):
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    oauth_state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    state.update({
        "oauth_verifier": verifier,
        "oauth_state": oauth_state,
        "oauth_nonce": nonce,
    })
    save_state(state)

    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": oauth_state,
        "nonce": nonce,
        "scope": os.getenv("OAI_SCOPE", "openid profile email"),
    })
    if os.getenv("OAI_RESOURCE"):
        query += "&resource=" + urllib.parse.quote(os.environ["OAI_RESOURCE"], safe="")
    url = f"{AUTH_BASE}/api/accounts/authorize?{query}"

    print("Open this URL, log in, then paste the final URL or its ?code= value:\n")
    print(url)
    print()
    print(f"[redirect_uri = {REDIRECT_URI}]")
    print("If rejected, retry with:")
    print("  OAI_REDIRECT_URI='com.openai.chat://auth/ext_callback' python oai_client.py --login")
    print()
    opener = shutil.which("termux-open-url") or shutil.which("xdg-open")
    if opener:
        try:
            subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[opened with {opener}]")
        except Exception:
            pass
    print("Then:  python oai_client.py --code '<code or full URL>'")
    return url


def extract_code(value):
    value = value.strip()
    if "code=" in value:
        codes = urllib.parse.parse_qs(urllib.parse.urlparse(value).query).get("code")
        return codes[0] if codes else None
    return value


def post_token(form):
    last = ""
    for path in TOKEN_PATHS:
        req = urllib.request.Request(
            AUTH_BASE + path,
            data=form,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}: {e.read().decode()[:500]}"
        except urllib.error.URLError as e:
            last = f"network error: {e.reason}"
    raise ApiError("token endpoint failed: " + last)


def apply_tokens(state, tok):
    token = tok.get("access_token", "")
    if not token:
        raise ApiError("no access_token in token response")
    state["token"] = token
    if tok.get("refresh_token"):
        state["refresh_token"] = tok["refresh_token"]
    exp = tok.get("expires_in")
    state["expires_at"] = time.time() + int(exp) if exp else expiry_from_token(token)
    account = account_from_token(token)
    if account:
        state["account_id"] = account
    save_state(state)
    return token, state.get("account_id", "")


def exchange_code(state, code):
    verifier = state.get("oauth_verifier")
    if not verifier:
        raise ApiError("no PKCE verifier: run --login first")
    form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code": code,
        "code_verifier": verifier,
    }).encode()
    token, account = apply_tokens(state, post_token(form))
    for k in ("oauth_verifier", "oauth_state", "oauth_nonce"):
        state.pop(k, None)
    save_state(state)
    return token, account


def refresh_access_token(state):
    rt = state.get("refresh_token")
    if not rt:
        raise ApiError("no refresh_token in state; run --import-app or --login")
    form = urllib.parse.urlencode({
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": rt,
    }).encode()
    return apply_tokens(state, post_token(form))


def ensure_token(state, force=False):
    global TOKEN
    exp = float(state.get("expires_at") or 0)
    if not force and (not exp or time.time() < exp - 300):
        return
    if not state.get("refresh_token"):
        if force:
            raise ApiError("no refresh_token; run --import-app or --login")
        return
    TOKEN, _ = refresh_access_token(state)
    print("[refreshed access token]", file=sys.stderr)


def import_app_token(state):
    """Pull the session token out of the installed app (needs root via su)."""
    try:
        xml = subprocess.check_output(
            ["su", "-c", "cat " + APP_PREFS], text=True, stderr=subprocess.STDOUT, timeout=30
        )
    except Exception as e:
        raise ApiError(f"cannot read app prefs: {e}") from None
    try:
        root = ET.fromstring(xml)
    except Exception as e:
        raise ApiError(f"bad prefs XML: {e}") from None
    vals = {s.get("name"): (s.text or "") for s in root.iter("string")}

    def val(suffix):
        for k, v in vals.items():
            if k.endswith(suffix):
                return v
        return ""

    token = val("com.auth0.access_token")
    if not token:
        raise ApiError("no access_token in app prefs")
    state["token"] = token
    state["refresh_token"] = val("com.auth0.refresh_token") or None
    state["token_type"] = val("com.auth0.token_type")
    state["user_id"] = val("user_id")
    state["scope"] = val("com.auth0.scope")
    account = account_from_token(token)
    if account:
        state["account_id"] = account
    exp = expiry_from_token(token)
    if exp:
        state["expires_at"] = exp
    save_state(state)
    return token, state.get("account_id", ""), exp


def import_token_file(state, path):
    try:
        saved = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as e:
        raise ApiError(f"cannot read token file: {e}") from None
    if saved.get("token"):
        state["token"] = saved["token"]
    if saved.get("account_id"):
        state["account_id"] = saved["account_id"]
    if saved.get("refresh_token"):
        state["refresh_token"] = saved["refresh_token"]
    for k in ("token_type", "user_id", "scope"):
        if saved.get(k):
            state[k] = saved[k]
    if saved.get("expires"):
        try:
            state["expires_at"] = datetime.datetime.fromisoformat(saved["expires"]).timestamp()
        except Exception:
            pass
    if not state.get("expires_at") and state.get("token"):
        state["expires_at"] = expiry_from_token(state["token"])
    save_state(state)


# ---------- SSE parsing ----------

def walk_strings(obj, key):
    """First string value for key anywhere in a JSON tree."""
    if isinstance(obj, dict):
        v = obj.get(key)
        if isinstance(v, str):
            return v
        for val in obj.values():
            found = walk_strings(val, key)
            if found:
                return found
    elif isinstance(obj, list):
        for val in obj:
            found = walk_strings(val, key)
            if found:
                return found
    return None


def find_message_id(obj):
    if isinstance(obj, dict):
        m = obj.get("message")
        if isinstance(m, dict) and isinstance(m.get("id"), str):
            return m["id"]
        for val in obj.values():
            found = find_message_id(val)
            if found:
                return found
    elif isinstance(obj, list):
        for val in obj:
            found = find_message_id(val)
            if found:
                return found
    return None


def assistant_text(obj):
    """Full assistant text in one SSE event, or None.

    The backend re-sends the complete accumulated content.parts on every
    assistant message event. It is a replacement, not a delta: appending
    each event duplicates the text exponentially.
    """
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, list):
            stack.extend(cur)
            continue
        if not isinstance(cur, dict):
            continue
        msg = cur.get("message")
        if isinstance(msg, dict):
            author = msg.get("author")
            role = author.get("role") if isinstance(author, dict) else author
            if role == "assistant":
                content = msg.get("content")
                if isinstance(content, dict):
                    parts = content.get("parts")
                    if isinstance(parts, list):
                        return "".join(p for p in parts if isinstance(p, str))
        stack.extend(cur.values())
    return None


def stream_error(obj):
    etype = obj.get("type") if isinstance(obj, dict) else None
    if etype in ("error", "stream_error", "unauthorized"):
        text = walk_strings(obj, "message") or walk_strings(obj, "error") or json.dumps(obj)[:300]
        return str(text)
    return None


# ---------- chat ----------

def build_body(text, state, model, use_history):
    messages = []
    if use_history and state.get("history"):
        for m in state["history"][-20:]:
            messages.append({
                "author": {"role": m["role"]},
                "content": {"content_type": "text", "parts": [m["text"]]},
            })
    messages.append({
        "author": {"role": "user"},
        "content": {"content_type": "text", "parts": [text]},
    })

    offset = -time.timezone // 60 if time.daylight == 0 else -time.altzone // 60
    body = {
        "action": "next",
        "model": model or "auto",
        "messages": messages,
        "conversation_id": state.get("conversation_id") if use_history else None,
        "parent_message_id": state.get("parent_message_id") if use_history else None,
        "stream": True,
        "timezone_offset_min": offset,
        "history_and_training_disabled": False,
    }
    return {k: v for k, v in body.items() if v is not None}


def stream_reply(text, model, use_history, state, quiet=False):
    try:
        reqs = get_requirements()
    except ApiError as e:
        print(f"[sentinel warning] {e}", file=sys.stderr)
        reqs = {}
    token = reqs.get("token")

    body = build_body(text, state, model, use_history)
    extra = {"Accept": "text/event-stream"}
    if token:
        extra["OpenAI-Sentinel-Chat-Requirements-Token"] = token

    printed = ""
    new_conv = None
    new_parent = None
    with request("POST", "/backend-api/f/conversation", body, extra) as r:
        data_lines = []
        for raw in r:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    payload = "\n".join(data_lines)
                    data_lines = []
                    if payload.strip() == "[DONE]":
                        break
                    try:
                        obj = json.loads(payload)
                    except Exception:
                        obj = None
                    if obj is not None:
                        err = stream_error(obj)
                        if err:
                            raise ApiError(f"stream error: {err}")
                        cid = walk_strings(obj, "conversation_id")
                        mid = find_message_id(obj)
                        if cid:
                            new_conv = cid
                        if mid:
                            new_parent = mid
                        full = assistant_text(obj)
                        if full is not None and full != printed:
                            delta = full[len(printed):] if full.startswith(printed) else full
                            printed = full
                            if delta and not quiet:
                                sys.stdout.write(delta)
                                sys.stdout.flush()
                continue
            if line.startswith(":") or line.startswith("event:"):
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())

    reply = printed
    if not quiet:
        sys.stdout.write("\n")

    if new_conv:
        state["conversation_id"] = new_conv
    if new_parent:
        state["parent_message_id"] = new_parent
    history = state.get("history", [])
    history.append({"role": "user", "text": text})
    if reply:
        history.append({"role": "assistant", "text": reply})
    state["history"] = history[-40:]
    save_state(state)
    return reply


# ---------- CLI ----------

def build_parser():
    p = argparse.ArgumentParser(description="ChatGPT Android backend client (stdlib only)")
    p.add_argument("message", nargs="?", help="message text")
    p.add_argument("--token", default=TOKEN, help="Bearer access token (or OAI_TOKEN)")
    p.add_argument("--token-file", help="JSON with {token, account_id, refresh_token, expires}")
    p.add_argument("--import-app", action="store_true", help="pull token from installed app via su")
    p.add_argument("--account-id", default=ACCOUNT, help="ChatGPT account id (or OAI_ACCOUNT_ID)")
    p.add_argument("--base", default=BASE, help="base URL (or OAI_BASE_URL)")
    p.add_argument("--model", default=MODEL, help="model slug, e.g. gpt-6 (or OAI_MODEL)")
    p.add_argument("--reset", action="store_true", help="new conversation, clear state")
    p.add_argument("--refresh", action="store_true", help="force refresh the access token")
    p.add_argument("--models", action="store_true", help="print model catalog and exit")
    p.add_argument("--status", action="store_true", help="print saved session state and exit")
    p.add_argument("--login", action="store_true", help="print/start the OAuth login URL")
    p.add_argument("--code", help="authorization code or final callback URL from --login")
    p.add_argument("--no-history", action="store_true", help="do not reuse saved conversation/history")
    p.add_argument("--quiet", action="store_true", help="print only the final reply")
    return p


def main():
    global TOKEN, ACCOUNT, BASE
    p = build_parser()
    args = p.parse_args()

    state = {} if args.reset else load_state()

    if args.import_app:
        token, account, exp = import_app_token(state)
        print("imported from app")
        print("token:", token[:24] + "…")
        print("account:", account or "(not in JWT)")
        if exp:
            print("expires:", datetime.datetime.fromtimestamp(exp).isoformat())
        return

    if args.token_file:
        import_token_file(state, args.token_file)

    TOKEN = args.token or TOKEN or state.get("token", "")
    ACCOUNT = args.account_id or ACCOUNT or state.get("account_id", "")
    BASE = args.base.rstrip("/") if args.base else BASE

    if args.login:
        start_login(state)
        return

    if args.code is not None:
        token, account = exchange_code(state, extract_code(args.code))
        print("logged in")
        print("token:", token[:24] + "…")
        print("account:", account or "(not in JWT — pass --account-id)")
        TOKEN, ACCOUNT = token, account
        return

    if args.refresh:
        ensure_token(state, force=True)
        print("token:", TOKEN[:24] + "…")
        return

    if args.status:
        exp = float(state.get("expires_at") or 0)
        print("state file:", STATE_FILE)
        print("token:", (TOKEN[:24] + "…") if TOKEN else "(none)")
        print("account:", ACCOUNT or "(none)")
        print("expires:", datetime.datetime.fromtimestamp(exp).isoformat() if exp else "(unknown)")
        print("conversation:", state.get("conversation_id") or "(none)")
        print("history:", len(state.get("history", [])))
        return

    ensure_token(state)

    if args.models:
        if not TOKEN:
            p.error("no token: run --import-app / --login first, or pass --token")
        default, slugs = get_models()
        print("default:", default)
        for s in slugs:
            print(" -", s)
        return

    if not args.message:
        p.error("provide a message")
    if not TOKEN:
        p.error("no token: run --import-app / --login first, or pass --token")
    if not ACCOUNT:
        p.error("no account id: pass --account-id")

    reply = stream_reply(args.message, args.model, not args.no_history, state, args.quiet)
    if args.quiet:
        print(reply)
    print(f"\n[conversation: {state.get('conversation_id', 'n/a')}]", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except ApiError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        sys.exit(130)
