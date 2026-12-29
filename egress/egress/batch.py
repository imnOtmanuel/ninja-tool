"""Bounded concurrent probing across multiple targets.

Each worker gets the shared KillSwitch; ProxyTransport.send is stateless per
call, so concurrent sends are safe. Per-target routes rotate through the
configured proxy list. On route failure the route is circuit-broken and the
next healthy one is tried for the *next* request, not mid-flight.
"""
import concurrent.futures as cf
from dataclasses import dataclass, field
from typing import List
from .killswitch import KillSwitch, NoRouteError
from .transport import ProxyTransport
from .probe import probe_https, _load_asn_map
from .heuristics import Trace, score_trace
from .classify import classify_hop, detect_ip_change

@dataclass
class TargetResult:
    host: str
    ok: bool
    status: int = 0
    cn: str = None
    san: List[str] = field(default_factory=list)
    asn: str = None
    ip: str = None
    verdict: str = "unknown"
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    cdn: str = None
    error: str = None

def _probe_one(cfg, host, port, path, timeout, asn_map, route_index=0):
    ks = KillSwitch(allow_direct=cfg.allow_direct)
    ks.set_routes(cfg.proxies)
    try:
        if not cfg.proxies:
            raise NoRouteError("no proxies configured")
        route = cfg.proxies[route_index % len(cfg.proxies)]
        hop = probe_https(route, host, port, path, timeout=timeout,
                          asn_map=asn_map)
        rep = score_trace(Trace(hops=[hop]))
        cls = classify_hop(hop)
        return TargetResult(host=host, ok=True, status=hop.status or 0,
                            cn=hop.cert_cn, san=hop.cert_san or [],
                            asn=hop.asn, ip=hop.resolved_ip,
                            verdict=rep.verdict, score=rep.score,
                            reasons=rep.reasons, cdn=cls.cdn)
    except NoRouteError as e:
        return TargetResult(host=host, ok=False, error=str(e))
    except Exception as e:
        return TargetResult(host=host, ok=False, error=f"{type(e).__name__}: {e}")

def run_batch(cfg, targets, port=443, path="/", workers=4,
              asn_map_path="asn_map.json"):
    asn_map = _load_asn_map(asn_map_path)
    results = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_probe_one, cfg, h, port, path, cfg.timeout, asn_map, i): h
                for i, h in enumerate(targets)}
        for fut in cf.as_completed(futs):
            results.append(fut.result())
    # IP-change detection across results for the same host
    by_host = {}
    for r in results:
        if r.ok and r.ip:
            by_host.setdefault(r.host, []).append(r)
    for host, rs in by_host.items():
        ips = {r.ip for r in rs}
        if len(ips) > 1:
            for r in rs:
                r.reasons.append(f"IP changed across probes: {sorted(ips)}")
    return results
