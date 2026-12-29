# Contributing

## Adding a module

1. Create `tools/attack/modules/<name>.py` with a subclass of `AttackModule`
   (from `base.py`) setting `name`, `severity`, `applies_to`, `kind`, and
   implementing `check(self, target, session) -> Result`.
2. Modules must be non-destructive by default: GET requests / wrong-credential
   probes only. Anything that writes to the target requires explicit
   authorization and belongs in a flow (`ninja flow`), not a module.
3. Add the module name to `CWE_MAP` in `tools/common/findings.py`.
4. Add unit tests in `tools/attack/tests/test_attack.py` using `FakeSession`
   (no network needed).
5. Run `cd tools && python3 verify.py` — must stay 5/5, and
   `python3 -m unittest discover -s attack/tests -q` must pass.

## Changing core

- `common/` modules have tests in `tools/tests/test_intelligence.py`.
- Egress layer tests: `cd egress && python3 -m unittest discover -s tests -q`.
- Never commit real target data (runs/, reports/, data/, config/scope.json,
  sessions.json).

## PR checklist

- [ ] `python3 verify.py` → 5/5
- [ ] `python3 -m unittest discover -s attack/tests -q` → OK
- [ ] `cd egress && python3 -m unittest discover -s tests -q` → OK
- [ ] no secrets / real targets in the diff
