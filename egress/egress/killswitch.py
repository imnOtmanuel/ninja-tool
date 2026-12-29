"""Fail-closed gate: no healthy route means no socket is ever opened."""
import threading

class NoRouteError(Exception):
    """Raised when the kill switch has no healthy route to hand out."""

class KillSwitch:
    """Holds healthy routes; refuses when empty unless allow_direct."""

    def __init__(self, allow_direct=False):
        self._lock = threading.Lock()
        self._routes = []
        self._allow_direct = allow_direct
        self._direct_in_use = False

    def set_routes(self, routes):
        with self._lock:
            self._routes = list(routes)

    def mark_route_dead(self, route):
        with self._lock:
            if route in self._routes:
                self._routes.remove(route)

    def has_route(self):
        with self._lock:
            return bool(self._routes) or self._allow_direct

    def acquire(self):
        with self._lock:
            if self._routes:
                return self._routes[0]
            if self._allow_direct:
                if self._direct_in_use:
                    raise NoRouteError("direct transport already in use")
                self._direct_in_use = True
                return None
            raise NoRouteError("no healthy proxy route and direct is disabled")

    def release(self, route):
        with self._lock:
            if route is None:
                self._direct_in_use = False
