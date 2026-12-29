"""Map a Server banner to tech tokens for attack module applicability."""
TOKENS = {
    "nginx": ("nginx",),
    "apache": ("apache", "httpd"),
    "spring": ("spring", "tomcat", "whitelabel"),
    "iis": ("iis", "microsoft-iis"),
    "express": ("express",),
    "php": ("php",),
    "cloudflare": ("cloudflare",),
}


def tokens_from_banner(banner: str) -> set:
    out = set()
    b = (banner or "").lower()
    for key, names in TOKENS.items():
        if any(n in b for n in names):
            out.add(key)
    return out
