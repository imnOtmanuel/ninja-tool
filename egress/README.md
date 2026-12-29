# egress

Fail-closed proxy transport with trap/redirect heuristics for Termux/Ubuntu proot.

## What it does

- Every outbound request goes through a SOCKS5 proxy chain.
- No healthy proxy and `allow_direct = false` => `NoRouteError`, nothing is opened.
- DNS is resolved by the proxy (SOCKS5 ATYP=DOMAIN), not the local resolver.
- Redirect chains are scored for trap signals: cert CN/SAN mismatch, ASN change,
  low TTL, host change. The verdict is advisory — it never claims to unmask an origin.

## Layout

    egress/          the package
    tests/           stdlib unittest, no pytest needed
    egress.toml.example

## Run

Copy the example config, edit proxies, then:

    python3 -m egress check example.com -v

Run tests:

    python3 -m unittest discover -s tests -v

## Limits (read these)

- This is an application-layer transport, not a kernel firewall. In Termux/Ubuntu
  proot there is no netfilter; the kill switch lives at the socket boundary of
  this module. A tool that opens its own sockets bypasses it.
- The heuristics are signals, not proof. A properly run sinkhole or CDN cannot
  be "defeated" by scoring — origin discovery needs other techniques.
- No autonomous retry/persistence beyond: rotate proxy, circuit-break a dead
  route, retry with the next healthy one.

## Additional modules

- `egress/probe.py` — live HTTPS probe through SOCKS5, collects status,
  peer cert CN/SAN, resolved IP. TTL is left None (cannot read SYN TTL from
  Python sockets; raw sockets need CAP_NET_RAW which proot lacks).
  ASN comes from an offline `asn_map.json` ({"prefix/len": "AS12345"}), never
  a live lookup, so no external leak.
- `egress/hook.py` — `build_opener_with_egress(cfg)` for urllib,
  `patch_requests(session, cfg)` for requests. Both route sends through
  `ProxyTransport` + kill switch.

## Modules added after initial build

- `classify.py` — CDN/edge classification (ASN from asn_map.json, Server banner,
  wildcard-SAN consistency) + IP-change detection between probes. Signals only;
  does not unmask origins.
- `batch.py` — bounded concurrent probing, per-target round-robin across routes.
- `hook.py` — urllib and requests integration. Plain HTTP only; https URLs are
  refused with a clear message (no destination-side TLS). Follows up to 5
  plain-HTTP redirects; stops at an https Location.
- `probe.py` — HTTPS over SOCKS5, collects status, leaf cert CN/SAN, resolved IP,
  ASN from map, Server banner. TTL is None (cannot be read from Python sockets).
- `verify.py` — run `python3 verify.py` for unit tests + live probe + batch.

## asn_map.json

Offline prefix→ASN map. Only the prefixes listed get an ASN; others report None.
Not exhaustive. Add prefixes for hosts you care about.

## Known limits

- TTL: always None in this environment (no raw socket capability in proot).
- Origin unmasking: not implemented and not implementable by scanning; classify.py
  flags CDN edges, it does not find the origin behind a CDN.
- Self-persisting behavior on failure: not built. Retry/rotate/circuit-break only.
