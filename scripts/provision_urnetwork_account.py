#!/usr/bin/env python3
"""Standalone URnetwork free-account provisioning helper (NOT coupled to ResiPool runtime).

Workflow:
1. Create a disposable mailbox via `tempmail new` on the requested domain.
2. Call `POST /auth/network-create` on https://api.bringyour.com.
3. Wait for the verification email via `tempmail wait` and extract the code.
4. Call `POST /auth/verify` (falling back to `/auth/login-with-password` if needed) to obtain `by_jwt`.
5. Call `POST /account/api-key` to mint a long-lived `urn_...` API key.
6. Verify read-only `GET /network/proxies` returns HTTP 200.
7. Save `<out_dir>/<lane_id>.json` (mode 0600) and `<out_dir>/<lane_id>.full.json` (mode 0600).

Security:
- Never prints email addresses, passwords, verification codes, JWTs, or API keys.
- Stops immediately if any CAPTCHA / anti-bot challenge appears in an API response.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import secrets
import string
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

DEFAULT_API_BASE = "https://api.bringyour.com"
DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def build_opener(proxy_url: str | None) -> urllib.request.OpenerDirector:
    if not proxy_url:
        return urllib.request.build_opener()
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    return urllib.request.build_opener(handler)


def api_json(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    timeout: int = 30,
) -> tuple[int, dict[str, Any]]:
    headers = {"User-Agent": DEFAULT_UA}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            return err.code, json.loads(raw)
        except Exception:
            return err.code, {"raw": raw[:400]}


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = k.lower()
            if any(
                s in kl
                for s in ("jwt", "token", "api_key", "password", "code", "secret", "email", "user_auth")
            ):
                out[k] = "<redacted>"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def generate_password(length: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(max(length - 4, 12)))
    return (
        secrets.choice(string.ascii_uppercase)
        + secrets.choice(string.ascii_lowercase)
        + secrets.choice(string.digits)
        + core
        + "!"
    )


def has_captcha_error(data: dict[str, Any]) -> bool:
    raw = json.dumps(data.get("error") or {}).lower()
    return any(
        tok in raw
        for tok in ("captcha", "turnstile", "recaptcha", "hcaptcha", "verify you are human", "robot")
    )


def extract_verify_code(tempmail_bin: str, profile: str, mails: list[dict[str, Any]]) -> str | None:
    for mail in mails:
        subj = str(mail.get("subject") or "")
        text = str(mail.get("text") or mail.get("body") or mail.get("html") or "")
        mid = mail.get("id")
        if not text and mid is not None:
            proc = subprocess.run(
                [tempmail_bin, "read", str(mid), "--profile", profile],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                try:
                    mobj = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    mobj = {}
                subj = subj or str(mobj.get("subject") or "")
                text = str(mobj.get("text") or mobj.get("body") or mobj.get("html") or "")
        haystack = f"{subj}\n{text}"
        m = re.search(r"\b([A-Za-z0-9]{6,10})\s+is your URnetwork verification code", haystack, re.I)
        if not m:
            m = re.search(r"verification code[:\s]+([A-Za-z0-9]{6,10})", haystack, re.I)
        if m:
            return m.group(1)
    return None


def write_json_0600(path: pathlib.Path, data: dict[str, Any]) -> None:
    old_umask = os.umask(0o077)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    finally:
        os.umask(old_umask)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Standalone URnetwork registration & API-key helper using tempmail"
    )
    parser.add_argument("--lane-id", required=True, help="Target lane id, e.g. lane-3")
    parser.add_argument("--domain", required=True, help="tempmail domain, e.g. mindthus.com")
    parser.add_argument("--out-dir", default="./lanes", help="Output directory (default: ./lanes)")
    parser.add_argument("--profile", default=None, help="tempmail profile name (default: resipool-<lane-id>)")
    parser.add_argument("--tempmail-bin", default="tempmail", help="Path to tempmail binary")
    parser.add_argument("--proxy", default=None, help="Optional HTTP/HTTPS proxy URL for egress IP isolation")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="URnetwork API base URL")
    parser.add_argument("--user-name", default=None, help="Display name for account creation")
    parser.add_argument("--network-name", default=None, help="Optional network_name override")
    parser.add_argument("--key-name", default=None, help="API key name (default: resipool-<lane-id>)")
    parser.add_argument("--wait-timeout", default="120s", help="tempmail wait timeout (default: 120s)")
    parser.add_argument("--check-egress", action="store_true", help="Print masked egress IP check before create")
    args = parser.parse_args()

    profile = args.profile or f"resipool-{args.lane_id}"
    key_name = args.key_name or f"resipool-{args.lane_id}"
    network_name = args.network_name or f"urn{secrets.token_hex(4)}edge"
    user_name = args.user_name or f"User {secrets.token_hex(2).upper()}"
    out_dir = pathlib.Path(args.out_dir)
    lane_file = out_dir / f"{args.lane_id}.json"
    full_file = out_dir / f"{args.lane_id}.full.json"

    if lane_file.exists():
        print(f"ERROR: {lane_file} already exists; refusing to overwrite.", file=sys.stderr)
        return 1

    opener = build_opener(args.proxy)
    egress_ip = None
    if args.check_egress:
        try:
            st_ip, ip_obj = api_json(opener, "https://api.ipify.org", "GET", "/?format=json", timeout=15)
            if st_ip == 200 and ip_obj.get("ip"):
                egress_ip = str(ip_obj["ip"])
                parts = egress_ip.split(".")
                masked = ".".join(parts[:3] + ["*"]) if len(parts) == 4 else "<ipv6>"
                print(f"EGRESS_IP_CHECK ok=True masked={masked}")
        except Exception as exc:
            print(f"EGRESS_IP_CHECK ok=False err={type(exc).__name__}")

    # 1. Create temp mailbox
    local_part = "node" + secrets.token_hex(4)
    tm_proc = subprocess.run(
        [args.tempmail_bin, "new", "--name", local_part, "--domain", args.domain, "--profile", profile],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if tm_proc.returncode != 0:
        print(f"TEMPMAIL_NEW_FAILED rc={tm_proc.returncode} err={tm_proc.stderr[:300]}", file=sys.stderr)
        return 1

    tm_data = json.loads(tm_proc.stdout)
    email = tm_data.get("address") or (tm_data.get("data") or {}).get("address") or ""
    if not email:
        print("TEMPMAIL_NO_ADDRESS", file=sys.stderr)
        return 1
    domain = email.split("@", 1)[-1]
    print(f"STEP1_MAILBOX_CREATED lane={args.lane_id} domain={domain} profile={profile}")

    # 2. Create URnetwork network
    password = generate_password()
    st_c, data_c = api_json(
        opener,
        args.api_base,
        "POST",
        "/auth/network-create",
        body={
            "user_name": user_name,
            "user_auth": email,
            "password": password,
            "network_name": network_name,
            "terms": True,
        },
        timeout=40,
    )
    print(f"STEP2_CREATE status={st_c} body={json.dumps(redact(data_c), ensure_ascii=False)[:600]}")

    if data_c.get("error"):
        if has_captcha_error(data_c):
            print("BLOCKED_BY_CAPTCHA_STOPPING", file=sys.stderr)
            return 2
        return 1

    jwt = ((data_c.get("network") or {}).get("by_jwt")) or data_c.get("by_jwt")
    need_verify = bool(data_c.get("verification_required"))

    # 3. Wait for email verification code if required
    if not jwt and need_verify:
        wait_proc = subprocess.run(
            [args.tempmail_bin, "wait", "--profile", profile, "--timeout", args.wait_timeout, "--interval", "3s"],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if wait_proc.returncode != 0:
            print(f"TEMPMAIL_WAIT_FAILED rc={wait_proc.returncode}", file=sys.stderr)
            return 1
        mails = json.loads(wait_proc.stdout)
        if not isinstance(mails, list):
            mails = [mails]
        code = extract_verify_code(args.tempmail_bin, profile, mails)
        if not code:
            print("NO_VERIFICATION_CODE_FOUND", file=sys.stderr)
            return 1
        print(f"STEP3_CODE_EXTRACTED len={len(code)}")

        st_v, data_v = api_json(
            opener,
            args.api_base,
            "POST",
            "/auth/verify",
            body={"user_auth": email, "verify_code": code},
            timeout=40,
        )
        print(f"STEP4_VERIFY status={st_v} body={json.dumps(redact(data_v), ensure_ascii=False)[:600]}")
        jwt = ((data_v.get("network") or {}).get("by_jwt")) or data_v.get("by_jwt")

        if not jwt:
            st_l, data_l = api_json(
                opener,
                args.api_base,
                "POST",
                "/auth/login-with-password",
                body={"user_auth": email, "password": password},
                timeout=40,
            )
            print(f"STEP4B_LOGIN status={st_l}")
            jwt = ((data_l.get("network") or {}).get("by_jwt")) or data_l.get("by_jwt")

    if not jwt:
        print("FAILED_TO_OBTAIN_JWT", file=sys.stderr)
        return 1

    # 4. Mint long-lived API key
    st_k, data_k = api_json(
        opener,
        args.api_base,
        "POST",
        "/account/api-key",
        body={"name": key_name},
        token=jwt,
        timeout=40,
    )
    print(f"STEP5_API_KEY status={st_k} body={json.dumps(redact(data_k), ensure_ascii=False)[:600]}")
    api_key = str(data_k.get("api_key") or "")
    if not api_key:
        print("FAILED_TO_OBTAIN_API_KEY", file=sys.stderr)
        return 1

    # 5. Verify read-only GET /network/proxies
    st_p, data_p = api_json(
        opener,
        args.api_base,
        "GET",
        "/network/proxies",
        token=api_key,
        timeout=25,
    )
    active_count = len(data_p.get("clients") or []) if isinstance(data_p, dict) else -1
    print(f"STEP6_VERIFY_PROXIES status={st_p} active_count={active_count}")
    if st_p != 200:
        return 1

    # 6. Persist files with mode 0600
    write_json_0600(
        lane_file,
        {
            "lane_id": args.lane_id,
            "label": network_name,
            "api_key": api_key,
        },
    )
    write_json_0600(
        full_file,
        {
            "lane_id": args.lane_id,
            "email": email,
            "domain": domain,
            "password": password,
            "network_name": network_name,
            "egress_ip": egress_ip,
            "by_jwt": jwt,
            "api_key": api_key,
        },
    )
    print(
        f"STEP7_SAVED lane={args.lane_id} file={lane_file} "
        f"prefix_urn={api_key.startswith('urn_')} key_len={len(api_key)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
