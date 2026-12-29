"""CLI: egress check <host> — route through config, score redirects."""
import argparse
import socket
import sys
from .config import load
from .killswitch import KillSwitch, NoRouteError
from .transport import ProxyTransport
from .heuristics import Hop, Trace, score_trace

def _build_transport(cfg):
    ks = KillSwitch(allow_direct=cfg.allow_direct)
    ks.set_routes(cfg.proxies)
    return ProxyTransport(ks, timeout=cfg.timeout)

def _http_probe(transport, host, port=80, path="/", timeout=None):
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
           f"Connection: close\r\nUser-Agent: egress/0.1\r\n\r\n").encode()
    raw = transport.send(host, port, req, timeout=timeout)
    head, _, _body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    status = None
    if lines and lines[0].startswith("HTTP/"):
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            pass
    location = None
    banner = None
    for ln in lines[1:]:
        low = ln.lower()
        if low.startswith("location:") and location is None:
            location = ln.split(":", 1)[1].strip()
        elif low.startswith("server:") and banner is None:
            banner = ln.split(":", 1)[1].strip()
    return status, location, raw, banner

def cmd_check(args):
    cfg = load(args.config)
    if args.port is None:
        args.port = 443 if args.https else 80
    if args.https:
        return _cmd_check_https(args, cfg)
    transport = _build_transport(cfg)
    hops = []
    host, path = args.host, "/"
    for depth in range(args.max_hops):
        status, location, _raw, banner = _http_probe(transport, host, args.port, path)
        try:
            resolved = socket.gethostbyname(host)
        except OSError:
            resolved = "unresolved"
        hops.append(Hop(url_host=host, resolved_ip=resolved,
                        status=status, banner=banner))
        if args.verbose:
            print(f"  hop{depth}: {host}{path} -> {status} {location or ''}")
        if not location or status not in (301, 302, 303, 307, 308):
            break
        # follow absolute or relative Location
        if location.startswith("http://") or location.startswith("https://"):
            rest = location.split("://", 1)[1]
            host, _, path = rest.partition("/")
            path = "/" + path
            args.port = 443 if location.startswith("https://") else 80
        else:
            path = location if location.startswith("/") else "/" + location
    report = score_trace(Trace(hops=hops))
    print(f"verdict: {report.verdict}  score: {report.score}")
    for reason in report.reasons:
        print(f"  - {reason}")
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(prog="egress")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="probe a host through the configured route")
    c.add_argument("host")
    c.add_argument("--port", type=int, default=None)
    c.add_argument("--max-hops", type=int, default=8)
    c.add_argument("--https", action="store_true",
                   help="fetch over TLS via probe_https (walks https redirects)")
    c.add_argument("--config", default="egress.toml")
    c.add_argument("--asn-map", default="asn_map.json")
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(func=cmd_check)
    pr = sub.add_parser("probe", help="HTTPS probe through route, with cert CN/SAN")
    pr.add_argument("host")
    pr.add_argument("--port", type=int, default=443)
    pr.add_argument("--path", default="/")
    pr.add_argument("--asn-map", default="asn_map.json")
    pr.add_argument("--config", default="egress.toml")
    pr.set_defaults(func=cmd_probe)
    b = sub.add_parser("batch", help="probe many targets concurrently")
    b.add_argument("hosts", nargs="+")
    b.add_argument("--port", type=int, default=443)
    b.add_argument("--path", default="/")
    b.add_argument("--workers", type=int, default=4)
    b.add_argument("--config", default="egress.toml")
    b.set_defaults(func=cmd_batch)
    ns = p.parse_args(argv)
    try:
        return ns.func(ns)
    except NoRouteError as e:
        print(f"kill-switch: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

def cmd_probe(args):
    from .probe import probe_https, _load_asn_map
    cfg = load(args.config)
    if not cfg.proxies:
        print("no proxies configured", file=sys.stderr)
        return 2
    route = cfg.proxies[0]
    asn_map = _load_asn_map(args.asn_map)
    hop = probe_https(route, args.host, args.port, args.path,
                      timeout=cfg.timeout, asn_map=asn_map)
    report = score_trace(Trace(hops=[hop]))
    print(f"host={hop.url_host} ip={hop.resolved_ip} asn={hop.asn} "
          f"status={hop.status} cn={hop.cert_cn} san={hop.cert_san}")
    print(f"verdict: {report.verdict}  score: {report.score}")
    for r in report.reasons:
        print(f"  - {r}")
    return 0

def cmd_batch(args):
    from .batch import run_batch
    cfg = load(args.config)
    results = run_batch(cfg, args.hosts, port=args.port, path=args.path,
                        workers=args.workers)
    for r in results:
        if r.ok:
            print(f"{r.host}: status={r.status} ip={r.ip} cn={r.cn} "
                  f"asn={r.asn} cdn={r.cdn} verdict={r.verdict} score={r.score}")
            for reason in r.reasons:
                print(f"   - {reason}")
        else:
            print(f"{r.host}: FAILED {r.error}")
    return 0


def _cmd_check_https(args, cfg):
    from .probe import probe_https, _load_asn_map
    if not cfg.proxies:
        print("no proxies configured", file=sys.stderr)
        return 2
    route = cfg.proxies[0]
    asn_map = _load_asn_map(args.asn_map)
    host, path, port = args.host, "/", args.port
    hops = []
    for depth in range(args.max_hops):
        hop = probe_https(route, host, port, path, timeout=cfg.timeout,
                          asn_map=asn_map)
        hops.append(hop)
        if args.verbose:
            print(f"  hop{depth}: {host}{path} -> {hop.status}")
        if hop.status not in (301, 302, 303, 307, 308) or not hop.location:
            break
        loc = hop.location
        if loc.startswith("https://"):
            rest = loc.split("://", 1)[1]
            host, _, tail = rest.partition("/")
            path = "/" + tail
            port = 443
        elif loc.startswith("http://"):
            rest = loc.split("://", 1)[1]
            host, _, tail = rest.partition("/")
            path = "/" + tail
            port = 80
        else:
            path = loc if loc.startswith("/") else "/" + loc
    report = score_trace(Trace(hops=hops))
    print(f"verdict: {report.verdict}  score: {report.score}")
    for reason in report.reasons:
        print(f"  - {reason}")
    return 0
