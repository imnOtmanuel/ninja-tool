"""Loads egress.toml. tomllib on 3.11+, else tiny TOML subset parser."""
import os
from dataclasses import dataclass, field
from typing import List, Optional

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

@dataclass
class ProxySpec:
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None

@dataclass
class Config:
    allow_direct: bool = False
    timeout: float = 10.0
    proxies: List[ProxySpec] = field(default_factory=list)

def _mini_toml(text):
    out = {}
    section = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            out.setdefault(section, {})
            continue
        if "=" not in line:
            raise ValueError(f"bad line: {raw!r}")
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if v.lower() == "true":
            val = True
        elif v.lower() == "false":
            val = False
        elif v.startswith('"') and v.endswith('"'):
            val = v[1:-1]
        else:
            try:
                val = int(v)
            except ValueError:
                try:
                    val = float(v)
                except ValueError:
                    val = v
        if section:
            out[section][k] = val
        else:
            out[k] = val
    return out

def load(path="egress.toml"):
    if not os.path.exists(path):
        return Config()
    with open(path, "rb") as f:
        data = tomllib.load(f) if tomllib else _mini_toml(f.read().decode())
    cfg = Config()
    core = data.get("egress", {})
    cfg.allow_direct = bool(core.get("allow_direct", False))
    cfg.timeout = float(core.get("timeout", 10.0))
    for p in data.get("proxies", []):
        cfg.proxies.append(ProxySpec(
            host=p["host"], port=int(p["port"]),
            username=p.get("username"), password=p.get("password")))
    return cfg
