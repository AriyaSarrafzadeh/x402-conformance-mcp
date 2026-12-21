"""MCP stdio server wrapping the x402 conformance checker.

Second distribution channel for the cycle-1613/1713 checker product:
the minia2a listing packet prices one check at price_cents 5, so this
MCP tool prices the same check at 0.05 USDC on Base. Chassis copied
from the fleet's live MCPize package (listing-audit server.py /
mcpize.yaml shape, read on citadel 2026-12-21).

Preparation only: binds nothing, holds no keys, settles nothing.
Publish on MCPize is a separate Arya CONFIRM SEND step. The checker
core (checker.py, vendored beside this file) sends one unpaid GET to
the caller's URL and never sends payment headers; its SSRF guard
(https only, public IPs only, resolve-once IP pinning, redirect
re-validation) cannot be relaxed through MCP arguments -- there is
no allowlist parameter on this surface, by design.
"""
import json
import os
import sys

from checker import handle_request

PRICE_ATOMIC = "50000"  # 0.05 USDC, matches minia2a price_cents 5
USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
# Olaf publisher wallet from listing-minia2a.json; env override at deploy.
PAY_TO = os.environ.get(
    "X402_CONFORMANCE_PAY_TO",
    "0xf7f7d481ccfb1a70306f7e3837876bcd877ec0c9")


def payment_required(resource_url):
    """x402 v2-style 402 body with bazaar discovery metadata."""
    return {
        "x402Version": 2,
        "error": "payment required",
        "accepts": [{
            "scheme": "exact", "network": "eip155:8453",
            "amount": PRICE_ATOMIC, "asset": USDC_BASE, "payTo": PAY_TO,
            "maxTimeoutSeconds": 60,
            "extra": {"name": "USD Coin", "version": "2"},
        }],
        "extensions": {"bazaar": {"info": {
            "input": {"type": "http", "method": "POST",
                      "example": {"url": "https://example.com/paid-api"}},
            "output": {"type": "json",
                       "example": {"verdict": "PASS", "grade": "A",
                                   "score": 100, "defects": []}},
        }}},
        "resource": resource_url,
    }


TOOLS = [{
    "name": "check_x402_endpoint",
    "description": "Grade any x402 endpoint's unpaid 402 challenge before "
                   "buyers do. Sends one unpaid GET (never pays, never "
                   "sends payment headers) and scores status enforcement "
                   "(200 = free endpoint, critical), x402Version 1 body "
                   "or v2 PAYMENT-REQUIRED header, exact scheme, network "
                   "(testnet flagged), amount, asset/payTo validity, "
                   "EIP-3009 domain, timeout, latency. Returns verdict "
                   "PASS/WARN/FAIL, grade A-F, score 0-100, and every "
                   "defect with severity and point cost. SSRF-guarded: "
                   "https only, public IPs only. Price 0.05 USDC/call.",
    "inputSchema": {"type": "object",
                    "properties": {
                        "url": {"type": "string",
                                "description": "https URL of the paid "
                                               "endpoint to grade"},
                        "expect_mainnet": {"type": "boolean",
                                           "default": True}},
                    "required": ["url"],
                    "additionalProperties": False},
}, {
    "name": "x402_conformance_health",
    "description": "Liveness probe for the x402 conformance checker. "
                   "Returns {ok: true, service: x402-conformance-checker}.",
    "inputSchema": {"type": "object", "properties": {},
                    "additionalProperties": False},
}]


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def handle(req, resolver=None, transport=None):
    """One JSON-RPC request -> one JSON-RPC response.

    resolver/transport are test seams forwarded to checker.handle_request
    only when given; production calls use the checker's pinned defaults.
    """
    if not isinstance(req, dict):
        return _error(None, -32600, "request must be an object")
    req_id = req.get("id")
    method = req.get("method", "")
    # JSON-RPC notifications (no id, e.g. notifications/initialized) must
    # never get a response; replying with an id-null error corrupts the
    # stream for strict MCP clients / stdio bridges during discovery.
    if "id" not in req or (isinstance(method, str)
                           and method.startswith("notifications/")):
        return None
    if method == "initialize":
        params = req.get("params") or {}
        requested = params.get("protocolVersion") \
            if isinstance(params, dict) else None
        supported = {"2024-11-05", "2025-03-26", "2025-06-18"}
        result = {"protocolVersion": requested if requested in supported
                  else "2025-03-26",
                  "serverInfo": {"name": "x402-conformance",
                                 "version": "0.1.0"},
                  "capabilities": {"tools": {"listChanged": False}}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        if name == "x402_conformance_health":
            payload = {"ok": True, "service": "x402-conformance-checker"}
        elif name == "check_x402_endpoint":
            url = args.get("url")
            if not isinstance(url, str) or not url.strip():
                return _error(req_id, -32602,
                              "url is required and must be a string")
            expect_mainnet = args.get("expect_mainnet", True)
            if not isinstance(expect_mainnet, bool):
                return _error(req_id, -32602,
                              "expect_mainnet must be a boolean")
            extra = set(args) - {"url", "expect_mainnet"}
            if extra:
                return _error(req_id, -32602,
                              "unknown arguments: %s"
                              % ", ".join(sorted(extra)))
            kwargs = {}
            if resolver is not None:
                kwargs["resolver"] = resolver
            if transport is not None:
                kwargs["transport"] = transport
            payload = handle_request(
                {"op": "check", "url": url,
                 "expect_mainnet": expect_mainnet}, **kwargs)
        else:
            return _error(req_id, -32602, "unknown tool %s" % (name,))
        result = {"content": [{"type": "text",
                               "text": json.dumps(payload)}],
                  "isError": bool(payload.get("error"))}
    else:
        return _error(req_id, -32601, "unknown method %s" % (method,))
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def main(stdin=None, stdout=None):
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            resp = _error(None, -32700, "parse error")
        else:
            resp = handle(req)
        if resp is None:  # notification: no response on the wire
            continue
        stdout.write(json.dumps(resp) + "\n")
        stdout.flush()
    return 0


def make_http_handler():
    """Streamable HTTP transport (stateless, JSON responses).

    MCPize deployments of the stdio shape failed tool discovery, and
    after the bridge attempt every redeploy failed at the cloud-sdk
    deploy step with the dashboard in HTTP Bridge mode on port 8080
    (2026-12-21 bisect: original yaml + patched server.py failed
    identically). Serving MCP over HTTP on $PORT matches MCPize's
    current template (startCommand.type: http) and removes the bridge.
    POST / or /mcp carries one JSON-RPC message; notifications get
    202 with no body; GET /health is the liveness probe.
    """
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep stdout/stderr clean
            pass

        def _send(self, status, body=b"", content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            if self.path.split("?")[0] in ("/health", "/"):
                self._send(200, json.dumps(
                    {"ok": True,
                     "service": "x402-conformance-checker"}).encode())
            else:
                self._send(405, json.dumps(
                    _error(None, -32601, "method not allowed")).encode())

        def do_POST(self):
            if self.path.split("?")[0] not in ("/", "/mcp"):
                self._send(404, json.dumps(
                    _error(None, -32601, "unknown path")).encode())
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                req = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send(400, json.dumps(
                    _error(None, -32700, "parse error")).encode())
                return
            resp = handle(req)
            if resp is None:  # notification: 202, no body
                self._send(202)
                return
            self._send(200, json.dumps(resp).encode())

    return Handler


def serve_http(port=None):
    from http.server import ThreadingHTTPServer
    if port is None:
        port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_http_handler())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    if "--http" in sys.argv[1:] or os.environ.get("PORT"):
        sys.exit(serve_http())
    sys.exit(main())
