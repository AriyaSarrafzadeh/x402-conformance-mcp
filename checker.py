#!/usr/bin/env python3
"""x402 endpoint conformance checker (stdlib only).

Route: sell per-call conformance checks to x402 sellers. A seller whose
unpaid endpoint answers 200, or whose 402 challenge is malformed, earns
nothing and cannot tell why from a marketplace listing page. This checker
fetches the unpaid challenge (GET only, never pays, never sends payment
headers) and grades it against the x402 v1 body / v2 PAYMENT-REQUIRED
header shapes this fleet already ships in bounty_feed.py.

Safety: https only, no URL credentials, every resolved IP must be public
(SSRF guard), redirects re-validated hop by hop, response size capped.
DNS is resolved exactly once per hop and the connection is pinned to a
validated IP (TLS SNI and certificate verification still use the
hostname), so a rebinding second resolution cannot redirect the fetch
to a non-public address. Closed 2026-12-21 cycle 1713; previously this
was a named TOCTOU defect.
"""
import argparse
import base64
import http.client
import inspect
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.request
from urllib.parse import urlparse

MAX_BODY = 256 * 1024
MAX_REDIRECTS = 3
TIMEOUT_S = 10
EVM_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")

# network -> (is_mainnet, label). v1 names and v2 CAIP-2 ids.
KNOWN_NETWORKS = {
    "base": (True, "Base mainnet"),
    "eip155:8453": (True, "Base mainnet"),
    "base-sepolia": (False, "Base Sepolia testnet"),
    "eip155:84532": (False, "Base Sepolia testnet"),
    "ethereum": (True, "Ethereum mainnet"),
    "eip155:1": (True, "Ethereum mainnet"),
    "polygon": (True, "Polygon mainnet"),
    "eip155:137": (True, "Polygon mainnet"),
    "arbitrum": (True, "Arbitrum One"),
    "eip155:42161": (True, "Arbitrum One"),
    "optimism": (True, "Optimism"),
    "eip155:10": (True, "Optimism"),
    "solana": (True, "Solana mainnet"),
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": (True, "Solana mainnet"),
    "solana-devnet": (False, "Solana devnet"),
}


class BlockedURL(Exception):
    """URL refused before any fetch (SSRF / scheme / credential guard)."""


def _default_resolver(hostname):
    infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def resolve_validated(url, resolver=_default_resolver,
                      allow_private_hosts=()):
    """Resolve once, validate every address, return (parsed, ips).

    The caller must connect only to one of the returned ips (pinning);
    re-resolving the hostname at connect time would reopen the DNS
    rebinding TOCTOU this function exists to close.

    allow_private_hosts is an operator-only exact-hostname allowlist for
    self-probing an endpoint whose public hostname resolves to a
    non-public address from inside its own network (observed 2026-12-21:
    the fleet funnel hostname resolves to a CGNAT address on citadel, so
    the checker blocked its own endpoint). It is reachable only from the
    CLI flag; handle_request() never passes it, so marketplace callers
    cannot enable it. Exact match only: subdomains are not implied."""
    if not isinstance(url, str) or not url.strip():
        raise BlockedURL("url must be a non-empty string")
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise BlockedURL("only https URLs are checked")
    if parsed.username or parsed.password:
        raise BlockedURL("URLs with embedded credentials are refused")
    if not parsed.hostname:
        raise BlockedURL("url has no hostname")
    if parsed.port not in (None, 443):
        raise BlockedURL("only port 443 is checked")
    try:
        ips = resolver(parsed.hostname)
    except Exception as exc:  # DNS failure is a refusal, not a crash
        raise BlockedURL("DNS resolution failed: %s" % exc)
    if not ips:
        raise BlockedURL("DNS resolution returned no addresses")
    for raw in ips:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise BlockedURL("resolver returned a non-IP address")
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            if parsed.hostname.lower() in {
                    h.lower() for h in allow_private_hosts}:
                continue
            raise BlockedURL(
                "hostname resolves to a non-public address (%s)" % raw)
    return parsed, list(ips)


def validate_url(url, resolver=_default_resolver,
                 allow_private_hosts=()):
    """Return the parsed URL or raise BlockedURL (compat wrapper)."""
    parsed, _ips = resolve_validated(
        url, resolver=resolver, allow_private_hosts=allow_private_hosts)
    return parsed


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that dials only pre-validated IPs.

    The hostname is still used for the Host header, TLS SNI, and
    certificate verification; only the TCP destination is pinned, so
    DNS cannot change its answer between validation and connect.
    """

    def __init__(self, hostname, pinned_ips, timeout=TIMEOUT_S,
                 context=None):
        super().__init__(hostname, port=443, timeout=timeout,
                         context=context or ssl.create_default_context())
        self._pinned_ips = list(pinned_ips)

    def connect(self):
        last_error = None
        for ip in self._pinned_ips:
            raw = None
            try:
                raw = socket.create_connection((ip, 443),
                                               timeout=self.timeout)
                self.sock = self._context.wrap_socket(
                    raw, server_hostname=self.host)
                return
            except Exception as exc:  # try next validated IP
                last_error = exc
                if raw is not None:
                    try:
                        raw.close()
                    except Exception:
                        pass
        raise last_error if last_error else OSError(
            "no validated IP to connect to")


def _default_transport(url, parsed=None, ips=None):
    """GET once, no redirect following, pinned to validated IPs.

    Returns (status, headers, body). When called directly without
    parsed/ips it resolves+validates itself first; fetch_challenge
    passes the hop's single resolution so DNS is queried once per hop.
    """
    if parsed is None or ips is None:
        parsed, ips = resolve_validated(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn = _PinnedHTTPSConnection(parsed.hostname, ips)
    try:
        conn.request("GET", path, headers={
            "User-Agent": "x402-conformance-checker/1.0",
            "Accept": "application/json"})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), \
            resp.read(MAX_BODY + 1)
    finally:
        conn.close()


def _call_transport(transport, url, parsed, ips):
    """New transports take (url, parsed, ips); legacy test fakes take
    (url). Arity is inspected once per call, never guessed by retry."""
    try:
        params = inspect.signature(transport).parameters.values()
        positional = [q for q in params if q.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD)]
        variadic = any(q.kind == inspect.Parameter.VAR_POSITIONAL
                       for q in params)
    except (TypeError, ValueError):
        positional, variadic = [], True
    if variadic or len(positional) >= 3:
        return transport(url, parsed, ips)
    return transport(url)


def fetch_challenge(url, resolver=_default_resolver,
                    transport=_default_transport, allow_private_hosts=()):
    """Validate + GET, following at most MAX_REDIRECTS hops. Each hop
    resolves exactly once and the fetch is pinned to that resolution.
    Returns (final_url, status, headers, body, latency_ms)."""
    current = url
    started = time.monotonic()
    for hop in range(MAX_REDIRECTS + 1):
        parsed, ips = resolve_validated(
            current, resolver=resolver,
            allow_private_hosts=allow_private_hosts)
        status, headers, body = _call_transport(
            transport, current, parsed, ips)
        if status in (301, 302, 303, 307, 308):
            location = _header(headers, "location")
            if not location:
                break
            if hop == MAX_REDIRECTS:
                raise BlockedURL("too many redirects")
            current = urllib.request.urljoin(current, location)
            continue
        latency_ms = int((time.monotonic() - started) * 1000)
        return current, status, headers, body, latency_ms
    latency_ms = int((time.monotonic() - started) * 1000)
    return current, status, headers, body, latency_ms


def _header(headers, name):
    for key, value in (headers or {}).items():
        if key.lower() == name.lower():
            return value
    return None


def _parse_challenge(headers, body):
    """Return (challenge_dict_or_None, source, parse_error_or_None).
    Prefers the v2 PAYMENT-REQUIRED header, falls back to the JSON body."""
    raw_header = _header(headers, "payment-required")
    if raw_header:
        try:
            decoded = base64.b64decode(raw_header, validate=True)
            return json.loads(decoded.decode("utf-8")), "header", None
        except Exception as exc:
            return None, "header", "PAYMENT-REQUIRED header undecodable: %s" % exc
    if body:
        try:
            return json.loads(body.decode("utf-8")), "body", None
        except Exception as exc:
            return None, "body", "response body is not JSON: %s" % exc
    return None, "none", "empty response body and no PAYMENT-REQUIRED header"


def _amount_of(req):
    for field in ("maxAmountRequired", "amount"):
        if field in req:
            return req[field], field
    return None, None


def grade_response(status, headers, body, latency_ms=None,
                   expect_mainnet=True):
    """Grade one unpaid-challenge response. Pure function: no network."""
    defects = []  # (severity, code, message, points)

    def add(severity, code, message, points):
        defects.append({"severity": severity, "code": code,
                        "message": message, "points": points})

    if body is not None and len(body) > MAX_BODY:
        add("warn", "oversized_body",
            "challenge body exceeds %d bytes" % MAX_BODY, 5)
        body = body[:MAX_BODY]

    if status == 200:
        add("critical", "free_endpoint",
            "unpaid request answered 200: endpoint serves free, "
            "payment gate is not enforced", 60)
    elif status != 402:
        add("critical", "wrong_status",
            "unpaid request answered %s, expected 402" % status, 50)

    challenge, source, parse_error = _parse_challenge(headers, body or b"")
    if challenge is None:
        add("critical", "unparseable_challenge", parse_error, 50)
        return _result(defects, status, source, None, latency_ms)
    if not isinstance(challenge, dict):
        add("critical", "challenge_not_object",
            "challenge JSON is not an object", 50)
        return _result(defects, status, source, None, latency_ms)

    version = challenge.get("x402Version")
    if version not in (1, 2):
        add("critical", "bad_version",
            "x402Version is %r, expected 1 or 2" % (version,), 30)

    accepts = challenge.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        add("critical", "empty_accepts",
            "accepts is missing or empty: buyers have nothing to pay with",
            50)
        return _result(defects, status, source, version, latency_ms)

    exact = [r for r in accepts
             if isinstance(r, dict) and r.get("scheme") == "exact"]
    if not exact:
        add("critical", "no_exact_scheme",
            "no accepts entry uses scheme 'exact'", 40)
        return _result(defects, status, source, version, latency_ms)
    req = exact[0]

    network = req.get("network")
    if network not in KNOWN_NETWORKS:
        add("critical", "unknown_network",
            "network %r is not a known x402 network" % (network,), 25)
    else:
        is_mainnet, label = KNOWN_NETWORKS[network]
        if expect_mainnet and not is_mainnet:
            add("warn", "testnet_network",
                "challenge is on %s; real buyers cannot pay mainnet funds"
                % label, 15)

    amount, amount_field = _amount_of(req)
    amount_int = None
    if amount is None:
        add("critical", "missing_amount",
            "neither maxAmountRequired nor amount is present", 40)
    elif isinstance(amount, bool) or not isinstance(amount, (int, str)):
        add("critical", "amount_not_integer",
            "%s must be an integer in atomic units, got %r"
            % (amount_field, amount), 40)
    else:
        try:
            amount_int = int(amount)
            if str(amount).strip() != str(amount_int):
                raise ValueError
        except (ValueError, TypeError):
            add("critical", "amount_not_integer",
                "%s %r is not a plain integer in atomic units"
                % (amount_field, amount), 40)
            amount_int = None
    if amount_int is not None:
        if amount_int <= 0:
            add("critical", "amount_not_positive",
                "amount must be > 0 atomic units, got %d" % amount_int, 40)
        elif amount_int > 10_000_000:
            add("warn", "price_very_high",
                "amount is %d atomic units (over 10.00 at 6 decimals); "
                "verify decimals and price" % amount_int, 10)
        elif amount_int > 1_000_000:
            add("warn", "price_high",
                "amount is %d atomic units (over 1.00 at 6 decimals); "
                "verify decimals and price" % amount_int, 5)

    asset = req.get("asset")
    if not (isinstance(asset, str) and EVM_ADDR.match(asset)):
        # Solana asset ids are base58 mints; only flag shape we can prove.
        if not (isinstance(asset, str) and 32 <= len(asset) <= 44
                and asset.isalnum()):
            add("critical", "bad_asset",
                "asset %r is not a valid token address" % (asset,), 30)

    pay_to = req.get("payTo")
    if not pay_to:
        add("critical", "missing_pay_to",
            "payTo is missing: settled funds have no destination", 40)
    elif not (isinstance(pay_to, str)
              and (EVM_ADDR.match(pay_to)
                   or (32 <= len(pay_to) <= 44 and pay_to.isalnum()))):
        add("critical", "bad_pay_to",
            "payTo %r is not a valid wallet address" % (pay_to,), 40)

    if version == 1:
        for field in ("resource", "description", "mimeType"):
            if not req.get(field):
                add("warn", "missing_" + field.lower(),
                    "v1 requirement has no %s" % field, 5)
    if version == 2:
        extra = req.get("extra") or {}
        if not (isinstance(extra, dict) and extra.get("name")
                and extra.get("version")):
            add("warn", "missing_eip3009_domain",
                "v2 requirement lacks extra.name/extra.version "
                "(EIP-3009 domain); some facilitators reject this", 10)

    timeout = req.get("maxTimeoutSeconds")
    if timeout is None:
        add("warn", "missing_timeout", "maxTimeoutSeconds is missing", 5)
    elif not isinstance(timeout, (int, float)) or timeout <= 0 \
            or timeout > 3600:
        add("warn", "bad_timeout",
            "maxTimeoutSeconds %r is outside 1..3600" % (timeout,), 5)

    content_type = _header(headers, "content-type") or ""
    if source == "body" and "json" not in content_type.lower():
        add("warn", "content_type_not_json",
            "402 body served as %r, expected application/json"
            % (content_type or "missing"), 5)

    if latency_ms is not None:
        if latency_ms > 10_000:
            add("warn", "very_slow",
                "challenge took %d ms" % latency_ms, 10)
        elif latency_ms > 3_000:
            add("warn", "slow", "challenge took %d ms" % latency_ms, 5)

    return _result(defects, status, source, version, latency_ms,
                   network=network, amount_atomic=amount_int)


def _result(defects, status, source, version, latency_ms,
            network=None, amount_atomic=None):
    score = max(0, 100 - sum(d["points"] for d in defects))
    has_critical = any(d["severity"] == "critical" for d in defects)
    if has_critical or score < 60:
        verdict = "FAIL"
    elif score >= 90:
        verdict = "PASS"
    else:
        verdict = "WARN"
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")
    return {
        "verdict": verdict,
        "grade": grade,
        "score": score,
        "http_status": status,
        "challenge_source": source,
        "x402_version": version,
        "network": network,
        "amount_atomic": amount_atomic,
        "latency_ms": latency_ms,
        "defects": defects,
        "checked": "unpaid GET challenge only; no payment was sent",
    }


def check_url(url, expect_mainnet=True, resolver=_default_resolver,
              transport=_default_transport, allow_private_hosts=()):
    final_url, status, headers, body, latency_ms = fetch_challenge(
        url, resolver=resolver, transport=transport,
        allow_private_hosts=allow_private_hosts)
    result = grade_response(status, headers, body, latency_ms=latency_ms,
                            expect_mainnet=expect_mainnet)
    result["url"] = url
    result["final_url"] = final_url
    return result


def handle_request(payload, resolver=_default_resolver,
                   transport=_default_transport):
    """Marketplace invoke core: {op: 'check'|'health', url?, ...}.
    Payment gating belongs to the wrapper that mounts this, exactly as
    the bounty-feed service separates gate from handler."""
    if not isinstance(payload, dict):
        return {"error": "payload must be an object"}
    op = payload.get("op")
    if op == "health":
        return {"ok": True, "service": "x402-conformance-checker"}
    if op != "check":
        return {"error": "unknown op: %s" % (op,)}
    url = payload.get("url")
    try:
        return check_url(
            url,
            expect_mainnet=bool(payload.get("expect_mainnet", True)),
            resolver=resolver, transport=transport)
    except BlockedURL as exc:
        return {"error": "blocked_url", "detail": str(exc),
                "verdict": "FAIL"}
    except Exception as exc:  # network failure is a result, not a crash
        return {"error": "fetch_failed", "detail": str(exc),
                "verdict": "FAIL"}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Grade an x402 endpoint's unpaid 402 challenge.")
    parser.add_argument("url")
    parser.add_argument("--allow-testnet", action="store_true",
                        help="do not warn on testnet networks")
    parser.add_argument(
        "--allow-private-host", action="append", default=[],
        metavar="HOST",
        help="operator self-probe only: exact hostname allowed to "
             "resolve to a non-public address (repeatable). Never "
             "available through the marketplace invoke payload.")
    args = parser.parse_args(argv)
    try:
        result = check_url(
            args.url, expect_mainnet=not args.allow_testnet,
            allow_private_hosts=tuple(args.allow_private_host))
    except BlockedURL as exc:
        result = {"error": "blocked_url", "detail": str(exc),
                  "verdict": "FAIL"}
    except Exception as exc:
        result = {"error": "fetch_failed", "detail": str(exc),
                  "verdict": "FAIL"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("verdict") in ("PASS", "WARN") else 1


if __name__ == "__main__":
    sys.exit(main())
