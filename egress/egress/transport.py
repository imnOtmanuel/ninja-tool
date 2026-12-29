"""Transport layer: ProxyTransport (fail-closed) and DirectTransport."""
import socket
from abc import ABC, abstractmethod
from .socks5 import socks5_connect, Socks5Error
from .killswitch import KillSwitch, NoRouteError

class Transport(ABC):
    @abstractmethod
    def send(self, host, port, payload, timeout=None):
        """Send payload, return response bytes."""

class DirectTransport(Transport):
    def __init__(self, timeout=10.0):
        self.timeout = timeout
    def send(self, host, port, payload, timeout=None):
        t = timeout or self.timeout
        with socket.create_connection((host, port), timeout=t) as s:
            s.settimeout(t)
            s.sendall(payload)
            chunks = []
            while True:
                b = s.recv(4096)
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks)

class ProxyTransport(Transport):
    def __init__(self, killswitch: KillSwitch, timeout=10.0):
        self.ks = killswitch
        self.timeout = timeout
    def send(self, host, port, payload, timeout=None):
        t = timeout or self.timeout
        route = self.ks.acquire()
        try:
            if route is None:
                return DirectTransport(t).send(host, port, payload, t)
            try:
                sock = socks5_connect(
                    route.host, route.port, host, port,
                    username=route.username, password=route.password, timeout=t)
            except (Socks5Error, OSError):
                self.ks.mark_route_dead(route)
                raise NoRouteError("route failed during connect; circuit-broken")
            try:
                sock.settimeout(t)
                sock.sendall(payload)
                chunks = []
                while True:
                    b = sock.recv(4096)
                    if not b:
                        break
                    chunks.append(b)
                return b"".join(chunks)
            finally:
                sock.close()
        finally:
            self.ks.release(route)
