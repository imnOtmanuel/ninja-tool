"""GraphQL introspection exposed at /graphql (POST {__schema{types{name}}})."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

QUERY = b'{"query":"{__schema{types{name}}}"}'

class HttpGraphqlIntrospection(AttackModule):
    name = "http_graphql_introspection"; cve = None; severity = "medium"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        st, h, body = session.post(base + "/graphql", body=QUERY,
                                   headers={"Content-Type": "application/json"})
        if st == 200 and body and ("types" in body or "__schema" in body):
            return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                          evidence="POST /graphql returned introspection schema")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence=f"introspection not exposed (status {st})")
