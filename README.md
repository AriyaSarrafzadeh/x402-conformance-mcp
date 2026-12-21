# x402-conformance-mcp

Grade any x402 endpoint's unpaid 402 challenge before buyers do.

One paid tool, `check_x402_endpoint` (0.05 USDC/call on Base via
x402): sends one unpaid GET to the endpoint URL — never pays, never
sends payment headers — and scores the challenge:

- status enforcement (200 = free endpoint, critical defect)
- x402Version 1 body or v2 `PAYMENT-REQUIRED` header
- `exact` scheme, known network (testnet flagged)
- amount as positive integer atomic units
- asset and payTo address validity, EIP-3009 domain on v2
- timeout, content type, latency

Returns verdict `PASS`/`WARN`/`FAIL`, grade A–F, score 0–100, and
every defect with severity and point cost.

SSRF-guarded: https only, public IPs only, each hop resolves once
and pins the connection to a validated IP (Host/SNI/cert keep the
hostname), redirects re-validated. There is no allowlist parameter.

`x402_conformance_health` is a free liveness probe.

## Run locally

```sh
python3 server.py   # MCP stdio JSON-RPC
python3 -m unittest discover -s tests -v
```

Python 3 stdlib only. `checker.py` is the grading core;
`server.py` is the MCP wrapper; `mcpize.yaml` carries the pricing.
