import pytest


@pytest.fixture(autouse=True)
def _reset_module_flags():
    import mcp_authscan.monolith as _m
    import mcp_authscan.oauth_probes_v2 as _p
    _m.ALLOW_PRIVATE_TARGETS = False
    _p.ALLOW_PRIVATE_TARGETS = False
    yield


@pytest.fixture(autouse=True)
def _isolate_scan_scope_globals():
    """Restore the scan-scope globals main() writes (ALLOWED_HOSTS, ALLOW_PRIVATE_TARGETS) after every test,
    so no test passes on state another test left behind. Modules first imported during a test are reset to
    their declared defaults (monolith.py and oauth_probes_v2.py: set() and False)."""
    import sys as _sys
    names = ("mcp_authscan.monolith", "mcp_authscan.oauth_probes_v2")
    defaults = {"ALLOWED_HOSTS": set, "ALLOW_PRIVATE_TARGETS": lambda: False}

    def _mods():
        out = [_sys.modules[n] for n in names if n in _sys.modules]
        real = getattr(_sys.modules.get(names[0]), "_realmono", None)
        if real is not None and real not in out:
            out.append(real)
        return out

    before = {(id(m), a): (set(getattr(m, a)) if isinstance(getattr(m, a), set) else getattr(m, a))
              for m in _mods() for a in defaults if hasattr(m, a)}
    yield
    for m in _mods():
        for a, make in defaults.items():
            if hasattr(m, a):
                setattr(m, a, before[(id(m), a)] if (id(m), a) in before else make())
