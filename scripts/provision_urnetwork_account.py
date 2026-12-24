#!/usr/bin/env python3
"""Standalone URnetwork account provisioning helper (pure Python stdlib, zero external CLIs).

Supports pluggable anonymous email systems (no local CLI binaries required):
  - `mailtm`   : Mail.tm / Mail.gw-compatible HTTP API (default: https://api.mail.tm)
  - `http_api` : Generic configurable REST anonymous mailbox API (via `--mail-config`)
  - `imap`     : Standard IMAP mailbox / catch-all domain inbox (via `--mail-config` or env)
  - `manual`   : User-supplied email with interactive verification code prompt

Workflow:
  1. Provision or select a mailbox via the configured email provider.
  2. Call `POST /auth/network-create` on URnetwork API (direct by default, optional `--proxy`).
  3. Poll the email provider (or prompt in `manual` mode) for the URnetwork verification code.
  4. Call `POST /auth/verify` (falling back to `/auth/login-with-password` if needed) for `by_jwt`.
  5. Call `POST /account/api-key` to mint a long-lived `urn_...` API key.
  6. Verify read-only `GET /network/proxies` returns HTTP 200.
  7. Persist `<out_dir>/<lane_id>.json` and `<out_dir>/<lane_id>.full.json` with mode `0600`.

Security:
  - Never prints email addresses, passwords, verification codes, JWTs, or API keys.
  - Stops immediately if any CAPTCHA / anti-bot challenge appears in an API response.
"""

from __future__ import annotations

import argparse
import email as email_pkg
import getpass
import imaplib
import json
import os
import pathlib
import re
import secrets
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any

DEFAULT_API_BASE = "https://api.bringyour.com"
DEFAULT_MAILTM_BASE = "https://api.mail.tm"
DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def build_opener(proxy_url: str | None) -> urllib.request.OpenerDirector:
    if not proxy_url:
        return urllib.request.build_opener()
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    return urllib.request.build_opener(handler)


def http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    req_headers: dict[str, str] = {"User-Agent": DEFAULT_UA, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
    if token:
        req_headers.setdefault("Authorization", f"Bearer {token}")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            if not raw.strip():
                return resp.status, {}
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            return err.code, json.loads(raw)
        except Exception:
            return err.code, {"raw": raw[:400]}


def api_json(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    timeout: int = 30,
) -> tuple[int, dict[str, Any]]:
    st, payload = http_json(
        opener,
        base_url.rstrip("/") + path,
        method=method,
        body=body,
        token=token,
        timeout=timeout,
    )
    return st, payload if isinstance(payload, dict) else {"data": payload}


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


def extract_code_from_text(subject: str, body: str) -> str | None:
    haystack = f"{subject}\n{body}"
    patterns = [
        r"\b([A-Za-z0-9]{6,10})\s+is your URnetwork verification code",
        r"URnetwork verification code[:\s]+([A-Za-z0-9]{6,10})",
        r"verification code[:\s]+([A-Za-z0-9]{6,10})",
    ]
    for pat in patterns:
        m = re.search(pat, haystack, re.I)
        if m:
            return m.group(1)
    return None


def get_dot_path(obj: Any, path: str | None) -> Any:
    if not path:
        return obj
    cur = obj
    for part in path.split("."):
        if cur is None:
            return None
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def expand_env_vars(value: str) -> str:
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: os.environ.get(m.group(1), ""), value)


def render_template(obj: Any, ctx: dict[str, str]) -> Any:
    if isinstance(obj, str):
        rendered = expand_env_vars(obj)
        for k, v in ctx.items():
            rendered = rendered.replace("{" + k + "}", v)
        return rendered
    if isinstance(obj, list):
        return [render_template(x, ctx) for x in obj]
    if isinstance(obj, dict):
        return {k: render_template(v, ctx) for k, v in obj.items()}
    return obj


class MailboxProvider(ABC):
    @abstractmethod
    def create_mailbox(self, local_part: str) -> str:
        """Provision or return the email address to register with."""

    @abstractmethod
    def wait_for_verification_code(self, timeout_secs: int, poll_interval_secs: float) -> str:
        """Wait for the URnetwork verification email and return the extracted code."""


class MailTmProvider(MailboxProvider):
    """Pure-HTTP provider for Mail.tm / Mail.gw or any compatible anonymous mail API."""

    def __init__(
        self,
        api_base: str = DEFAULT_MAILTM_BASE,
        domain: str | None = None,
        proxy_url: str | None = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.requested_domain = domain
        self.opener = build_opener(proxy_url)
        self.address = ""
        self.token = ""

    def create_mailbox(self, local_part: str) -> str:
        st, doms = http_json(self.opener, f"{self.api_base}/domains", "GET", timeout=20)
        if st != 200:
            raise RuntimeError(f"mailtm GET /domains failed: HTTP {st}")
        items = doms.get("hydra:member") if isinstance(doms, dict) else doms
        if not isinstance(items, list) or not items:
            raise RuntimeError("mailtm returned no active domains")

        active_domains = [
            str(d.get("domain"))
            for d in items
            if isinstance(d, dict) and d.get("domain") and d.get("isActive", True)
        ]
        if not active_domains:
            raise RuntimeError("mailtm has no active domains available")

        if self.requested_domain:
            if self.requested_domain not in active_domains:
                raise RuntimeError(
                    f"requested domain is not offered by mailtm API (available count={len(active_domains)})"
                )
            chosen_domain = self.requested_domain
        else:
            chosen_domain = active_domains[0]

        address = f"{local_part}@{chosen_domain}"
        mail_pw = generate_password(20)

        st_a, _ = http_json(
            self.opener,
            f"{self.api_base}/accounts",
            "POST",
            body={"address": address, "password": mail_pw},
            timeout=25,
        )
        if st_a not in (200, 201):
            raise RuntimeError(f"mailtm POST /accounts failed: HTTP {st_a}")

        st_t, tok_obj = http_json(
            self.opener,
            f"{self.api_base}/token",
            "POST",
            body={"address": address, "password": mail_pw},
            timeout=25,
        )
        token = tok_obj.get("token") if isinstance(tok_obj, dict) else None
        if st_t != 200 or not token:
            raise RuntimeError(f"mailtm POST /token failed: HTTP {st_t}")

        self.address = address
        self.token = str(token)
        return address

    def wait_for_verification_code(self, timeout_secs: int, poll_interval_secs: float) -> str:
        deadline = time.monotonic() + timeout_secs
        seen_ids: set[str] = set()
        while time.monotonic() < deadline:
            st, listing = http_json(
                self.opener,
                f"{self.api_base}/messages",
                "GET",
                token=self.token,
                timeout=20,
            )
            if st == 200:
                items = listing.get("hydra:member") if isinstance(listing, dict) else listing
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        mid = str(item.get("id") or "")
                        if not mid or mid in seen_ids:
                            continue
                        seen_ids.add(mid)
                        subj = str(item.get("subject") or "")
                        intro = str(item.get("intro") or "")
                        code = extract_code_from_text(subj, intro)
                        if code:
                            return code
                        st_m, full = http_json(
                            self.opener,
                            f"{self.api_base}/messages/{urllib.parse.quote(mid, safe='')}",
                            "GET",
                            token=self.token,
                            timeout=20,
                        )
                        if st_m == 200 and isinstance(full, dict):
                            html_val = full.get("html")
                            html_str = "\n".join(html_val) if isinstance(html_val, list) else str(html_val or "")
                            text_str = str(full.get("text") or "")
                            code = extract_code_from_text(
                                str(full.get("subject") or subj),
                                f"{text_str}\n{html_str}",
                            )
                            if code:
                                return code
            time.sleep(poll_interval_secs)
        raise TimeoutError(f"timed out after {timeout_secs}s waiting for verification email via mailtm")


class GenericHttpMailProvider(MailboxProvider):
    """Configurable REST anonymous mailbox provider driven by a JSON config file."""

    def __init__(self, cfg: dict[str, Any], domain: str | None = None, proxy_url: str | None = None) -> None:
        self.cfg = cfg
        self.domain = domain or str(cfg.get("domain") or "")
        self.opener = build_opener(proxy_url or cfg.get("proxy"))
        self.ctx: dict[str, str] = {"domain": self.domain}

    def create_mailbox(self, local_part: str) -> str:
        self.ctx["local_part"] = local_part
        self.ctx["password"] = generate_password(20)
        create_cfg = self.cfg.get("create")
        if create_cfg:
            method = str(create_cfg.get("method") or "POST").upper()
            url = str(render_template(create_cfg["url"], self.ctx))
            headers = render_template(create_cfg.get("headers") or {}, self.ctx)
            body = render_template(create_cfg.get("body"), self.ctx) if "body" in create_cfg else None
            st, resp = http_json(self.opener, url, method=method, body=body, headers=headers, timeout=25)
            if not (200 <= st < 300):
                raise RuntimeError(f"http_api create mailbox failed: HTTP {st}")
            address = get_dot_path(resp, create_cfg.get("address_path", "address"))
            token = get_dot_path(resp, create_cfg.get("token_path"))
            if not address:
                raise RuntimeError("http_api create response missing mailbox address")
            self.ctx["address"] = str(address)
            if token:
                self.ctx["token"] = str(token)
            return self.ctx["address"]

        if not self.domain:
            raise RuntimeError("http_api provider requires either a `create` block or `domain`")
        self.ctx["address"] = f"{local_part}@{self.domain}"
        return self.ctx["address"]

    def wait_for_verification_code(self, timeout_secs: int, poll_interval_secs: float) -> str:
        list_cfg = self.cfg.get("list")
        if not list_cfg:
            raise RuntimeError("http_api provider requires a `list` block in mail config")
        read_cfg = self.cfg.get("read")

        deadline = time.monotonic() + timeout_secs
        seen_ids: set[str] = set()
        while time.monotonic() < deadline:
            ctx = dict(self.ctx)
            ctx["address_url"] = urllib.parse.quote(ctx.get("address", ""), safe="")
            method = str(list_cfg.get("method") or "GET").upper()
            url = str(render_template(list_cfg["url"], ctx))
            headers = render_template(list_cfg.get("headers") or {}, ctx)
            st, resp = http_json(self.opener, url, method=method, headers=headers, timeout=20)
            if 200 <= st < 300:
                items = get_dot_path(resp, list_cfg.get("items_path"))
                if isinstance(items, dict):
                    items = [items]
                if isinstance(items, list):
                    for idx, item in enumerate(items):
                        if not isinstance(item, dict):
                            continue
                        mid = str(get_dot_path(item, list_cfg.get("id_path", "id")) or idx)
                        if mid in seen_ids:
                            continue
                        seen_ids.add(mid)
                        subj = str(get_dot_path(item, list_cfg.get("subject_path", "subject")) or "")
                        body = str(get_dot_path(item, list_cfg.get("text_path", "text")) or "")
                        code = extract_code_from_text(subj, body)
                        if code:
                            return code
                        if read_cfg:
                            rctx = dict(ctx)
                            rctx["id"] = urllib.parse.quote(mid, safe="")
                            rmethod = str(read_cfg.get("method") or "GET").upper()
                            rurl = str(render_template(read_cfg["url"], rctx))
                            rheaders = render_template(read_cfg.get("headers") or {}, rctx)
                            st_r, rresp = http_json(self.opener, rurl, method=rmethod, headers=rheaders, timeout=20)
                            if 200 <= st_r < 300:
                                rsubj = str(get_dot_path(rresp, read_cfg.get("subject_path", "subject")) or subj)
                                rbody = str(get_dot_path(rresp, read_cfg.get("text_path", "text")) or "")
                                code = extract_code_from_text(rsubj, rbody)
                                if code:
                                    return code
            time.sleep(poll_interval_secs)
        raise TimeoutError(f"timed out after {timeout_secs}s waiting for verification email via http_api")


class ImapMailProvider(MailboxProvider):
    """Standard IMAP mailbox / catch-all inbox provider using Python stdlib imaplib."""

    def __init__(self, cfg: dict[str, Any], email_override: str | None = None, domain: str | None = None) -> None:
        self.host = str(cfg.get("host") or os.environ.get("MAIL_IMAP_HOST") or "")
        self.port = int(cfg.get("port") or os.environ.get("MAIL_IMAP_PORT") or 993)
        self.user = str(cfg.get("user") or os.environ.get("MAIL_IMAP_USER") or "")
        pass_env = str(cfg.get("password_env") or "MAIL_IMAP_PASS")
        self.password = str(cfg.get("password") or os.environ.get(pass_env) or "")
        self.folder = str(cfg.get("folder") or "INBOX")
        self.email_override = email_override or cfg.get("address")
        self.catchall_domain = domain or cfg.get("catchall_domain")
        self.address = ""

        if not self.host or not self.user or not self.password:
            raise RuntimeError("imap provider requires host, user, and password (or MAIL_IMAP_* env vars)")

    def create_mailbox(self, local_part: str) -> str:
        if self.email_override:
            self.address = str(self.email_override)
        elif self.catchall_domain:
            self.address = f"{local_part}@{self.catchall_domain}"
        elif "@" in self.user:
            base_local, base_dom = self.user.split("@", 1)
            self.address = f"{base_local}+{local_part}@{base_dom}"
        else:
            raise RuntimeError("imap provider requires --email, --domain (catch-all), or an email-form IMAP user")
        return self.address

    def wait_for_verification_code(self, timeout_secs: int, poll_interval_secs: float) -> str:
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            with imaplib.IMAP4_SSL(self.host, self.port) as imap:
                imap.login(self.user, self.password)
                imap.select(self.folder, readonly=True)
                status, data = imap.search(None, "ALL")
                if status == "OK" and data and data[0]:
                    msg_ids = data[0].split()[-25:]
                    for msg_id in reversed(msg_ids):
                        st_f, msg_data = imap.fetch(msg_id, "(RFC822)")
                        if st_f != "OK" or not msg_data:
                            continue
                        raw_bytes = b""
                        for part in msg_data:
                            if isinstance(part, tuple) and isinstance(part[1], (bytes, bytearray)):
                                raw_bytes += bytes(part[1])
                        msg = email_pkg.message_from_bytes(raw_bytes)
                        to_hdr = str(msg.get("To") or "").lower()
                        if self.address and self.address.lower() not in to_hdr:
                            continue
                        subj = str(msg.get("Subject") or "")
                        body_chunks: list[str] = []
                        if msg.is_multipart():
                            for sub in msg.walk():
                                if sub.get_content_type() in ("text/plain", "text/html"):
                                    payload = sub.get_payload(decode=True)
                                    if payload:
                                        body_chunks.append(payload.decode("utf-8", "replace"))
                        else:
                            payload = msg.get_payload(decode=True)
                            if payload:
                                body_chunks.append(payload.decode("utf-8", "replace"))
                        code = extract_code_from_text(subj, "\n".join(body_chunks))
                        if code:
                            return code
            time.sleep(poll_interval_secs)
        raise TimeoutError(f"timed out after {timeout_secs}s waiting for verification email via imap")


class ManualMailProvider(MailboxProvider):
    """Zero-dependency fallback: user provides email address and enters verification code interactively."""

    def __init__(self, address: str) -> None:
        if not address or "@" not in address:
            raise RuntimeError("manual provider requires --email <address>")
        self.address = address

    def create_mailbox(self, local_part: str) -> str:
        return self.address

    def wait_for_verification_code(self, timeout_secs: int, poll_interval_secs: float) -> str:
        code = getpass.getpass("Enter URnetwork verification code (input hidden): ").strip()
        if not code:
            raise RuntimeError("empty verification code entered")
        return code


def write_json_0600(path: pathlib.Path, data: dict[str, Any]) -> None:
    old_umask = os.umask(0o077)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    finally:
        os.umask(old_umask)


def build_mail_provider(args: argparse.Namespace) -> MailboxProvider:
    mail_cfg: dict[str, Any] = {}
    if args.mail_config:
        mail_cfg = json.loads(pathlib.Path(args.mail_config).read_text(encoding="utf-8"))

    provider_kind = (args.mail_provider or mail_cfg.get("provider") or "mailtm").lower()
    mail_proxy = args.mail_proxy or (
        os.environ.get(args.mail_proxy_env) if args.mail_proxy_env else None
    )

    if provider_kind == "mailtm":
        api_base = args.mail_api_base or str(mail_cfg.get("api_base") or DEFAULT_MAILTM_BASE)
        return MailTmProvider(api_base=api_base, domain=args.domain or mail_cfg.get("domain"), proxy_url=mail_proxy)
    if provider_kind == "http_api":
        if not mail_cfg:
            raise RuntimeError("--mail-provider http_api requires --mail-config <path.json>")
        return GenericHttpMailProvider(mail_cfg, domain=args.domain, proxy_url=mail_proxy)
    if provider_kind == "imap":
        return ImapMailProvider(mail_cfg, email_override=args.email, domain=args.domain)
    if provider_kind == "manual":
        return ManualMailProvider(args.email or "")
    raise RuntimeError(f"unsupported --mail-provider: {provider_kind}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone URnetwork registration & API-key helper (configurable anonymous email systems)"
    )
    parser.add_argument("--lane-id", required=True, help="Target lane id, e.g. lane-1")
    parser.add_argument("--out-dir", default="./lanes", help="Output directory (default: ./lanes)")
    parser.add_argument(
        "--mail-provider",
        choices=("mailtm", "http_api", "imap", "manual"),
        default=None,
        help="Mailbox provider (default: from --mail-config or 'mailtm')",
    )
    parser.add_argument("--mail-config", default=None, help="JSON config file for http_api/imap/mailtm provider")
    parser.add_argument(
        "--mail-api-base",
        default=None,
        help=f"Base URL for mailtm-compatible API (default: {DEFAULT_MAILTM_BASE})",
    )
    parser.add_argument("--domain", default=None, help="Optional mailbox domain (or catch-all domain for imap)")
    parser.add_argument("--email", default=None, help="Explicit email address (for manual or imap provider)")
    parser.add_argument("--mail-proxy", default=None, help="Optional proxy URL for mail API requests (default: direct)")
    parser.add_argument("--mail-proxy-env", default=None, help="Optional env var holding mail API proxy URL")
    parser.add_argument("--proxy", default=None, help="Optional HTTP/HTTPS proxy URL for URnetwork API (default: direct)")
    parser.add_argument("--proxy-env", default=None, help="Optional env var holding URnetwork API proxy URL")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="URnetwork API base URL")
    parser.add_argument("--user-name", default=None, help="Display name for account creation")
    parser.add_argument("--network-name", default=None, help="Optional network_name override")
    parser.add_argument("--key-name", default=None, help="API key name (default: resipool-<lane-id>)")
    parser.add_argument("--wait-timeout-secs", type=int, default=120, help="Verification email timeout in seconds")
    parser.add_argument("--poll-interval-secs", type=float, default=3.0, help="Polling interval in seconds")
    parser.add_argument("--check-egress", action="store_true", help="Print masked egress IP check before create")
    args = parser.parse_args(argv)

    key_name = args.key_name or f"resipool-{args.lane_id}"
    network_name = args.network_name or f"urn{secrets.token_hex(4)}edge"
    user_name = args.user_name or f"User {secrets.token_hex(2).upper()}"
    out_dir = pathlib.Path(args.out_dir)
    lane_file = out_dir / f"{args.lane_id}.json"
    full_file = out_dir / f"{args.lane_id}.full.json"

    if lane_file.exists():
        print(f"ERROR: {lane_file} already exists; refusing to overwrite.", file=sys.stderr)
        return 1

    proxy_url = args.proxy or (os.environ.get(args.proxy_env) if args.proxy_env else None)
    opener = build_opener(proxy_url)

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

    # 1. Provision mailbox via configured anonymous email provider
    try:
        provider = build_mail_provider(args)
        local_part = "node" + secrets.token_hex(4)
        email_addr = provider.create_mailbox(local_part)
    except Exception as exc:
        print(f"MAILBOX_PROVISION_FAILED err={exc}", file=sys.stderr)
        return 1

    domain = email_addr.split("@", 1)[-1]
    print(f"STEP1_MAILBOX_READY lane={args.lane_id} domain={domain}")

    # 2. Create URnetwork network
    password = generate_password()
    st_c, data_c = api_json(
        opener,
        args.api_base,
        "POST",
        "/auth/network-create",
        body={
            "user_name": user_name,
            "user_auth": email_addr,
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
        try:
            code = provider.wait_for_verification_code(
                timeout_secs=args.wait_timeout_secs,
                poll_interval_secs=args.poll_interval_secs,
            )
        except Exception as exc:
            print(f"VERIFY_CODE_WAIT_FAILED err={exc}", file=sys.stderr)
            return 1
        print(f"STEP3_CODE_EXTRACTED len={len(code)}")

        st_v, data_v = api_json(
            opener,
            args.api_base,
            "POST",
            "/auth/verify",
            body={"user_auth": email_addr, "verify_code": code},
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
                body={"user_auth": email_addr, "password": password},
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
            "email": email_addr,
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
