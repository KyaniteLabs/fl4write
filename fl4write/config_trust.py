"""Credential-endpoint trust (Review P1), split from config.py.

A model route names BOTH the credential (key_env) and the destination
(endpoint); these helpers decide whether the host may send an environment
credential to that destination. Re-exported from fl4write.config.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import RepoConfig


# Review P1: a route names BOTH the credential (key_env, read from the host
# environment) and the destination (endpoint). A config that came out of the
# reviewed tree therefore chooses where the operator's secret is sent. Only
# loopback is trusted implicitly (the documented BYO-LLM localhost-router
# case); every other destination must be named by the operator out-of-band.
TRUSTED_MODEL_ENDPOINTS_ENV = "FL4WRITE_TRUSTED_MODEL_ENDPOINTS"
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _endpoint_destination(endpoint: str) -> tuple[str, str, int | None] | None:
    from urllib.parse import urlsplit

    if not isinstance(endpoint, str) or any(ord(c) < 0x20 for c in endpoint):
        return None
    try:
        parts = urlsplit(endpoint)
        scheme = (parts.scheme or "").lower()
        host, port = parts.hostname, parts.port
    except (TypeError, ValueError):
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    return scheme, host.lower(), port if port is not None else _DEFAULT_PORTS[scheme]


def _loopback_host(host: str) -> bool:
    import ipaddress

    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _trust_entry(entry: str) -> tuple[str | None, str, int | None] | None:
    """Parse one FL4WRITE_TRUSTED_MODEL_ENDPOINTS entry: `host` (https:443),
    `host:port`, or `scheme://host[:port]/...`. Malformed entries return None."""
    import ipaddress
    from urllib.parse import urlsplit

    entry = entry.strip().lower()
    if not entry:
        return None
    if "://" in entry:
        try:
            parts = urlsplit(entry)
            scheme = (parts.scheme or "").lower()
            host = parts.hostname
            port = parts.port
        except ValueError:
            return None
        if scheme not in _DEFAULT_PORTS or not host:
            return None
        explicit_port = port if port is not None else _DEFAULT_PORTS[scheme]
        return scheme, host, explicit_port
    if entry.startswith("["):  # bracketed IPv6 literal
        if "]" not in entry:
            return None
        host, _, rest = entry[1:].partition("]")
        if not host:
            return None
        if rest:
            if not rest.startswith(":") or not rest[1:].isdecimal():
                return None
            port = int(rest[1:])
            if not (1 <= port <= 65535):
                return None
            return None, host, port
        return "https", host, 443
    try:
        ipaddress.ip_address(entry)
        return "https", entry, 443
    except ValueError:
        pass
    host, sep, port_str = entry.partition(":")
    if not host:
        return None
    if sep:
        if not port_str.isdecimal():
            return None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
        return None, host, port
    return "https", host, 443


def _matches_trusted_list(scheme: str, host: str, port: int | None, trusted: str | None) -> bool:
    import os

    raw = os.environ.get(TRUSTED_MODEL_ENDPOINTS_ENV) if trusted is None else trusted
    for entry in (raw or "").replace(",", " ").split():
        parsed = _trust_entry(entry)
        if parsed is None:
            continue
        entry_scheme, entry_host, entry_port = parsed
        if entry_scheme is not None and entry_scheme != scheme:
            continue
        if entry_host == host and (entry_port is None or entry_port == port):
            return True
    return False


def credential_endpoint_trusted(endpoint: str, trusted: str | None = None) -> bool:
    """May the host send an environment credential to `endpoint`?

    Fail-closed and destination-keyed (the credential NAME cannot be
    enumerated — any host secret is a valid `key_env`). Loopback is trusted
    implicitly; anything else must appear in FL4WRITE_TRUSTED_MODEL_ENDPOINTS.
    `trusted` overrides the environment list (test seam)."""
    destination = _endpoint_destination(endpoint)
    if destination is None:
        return False
    scheme, host, port = destination
    if _loopback_host(host):
        return True
    return _matches_trusted_list(scheme, host, port, trusted)


def _trusted_forge_origins() -> set[tuple[str, str, int]]:
    import os

    origins: set[tuple[str, str, int]] = {
        ("https", "api.github.com", 443),
        ("https", "git.kyanitelabs.tech", 443),
    }
    raw = os.environ.get("FL4WRITE_FORGEJO_API_BASE", "").strip()
    if raw:
        dest = _endpoint_destination(raw)
        if dest is not None and dest[2] is not None:
            origins.add((dest[0], dest[1], dest[2]))
    return origins


def forge_endpoint_trusted(api_base: str, trusted: str | None = None) -> bool:
    """May the host send a forge token_env credential to ``api_base``?"""
    dest = _endpoint_destination(api_base)
    if dest is None or dest[2] is None:
        return False
    scheme, host, port = dest
    if (scheme, host, port) in _trusted_forge_origins():
        return True
    return _matches_trusted_list(scheme, host, port, trusted)


def assert_credential_endpoints_trusted(config: RepoConfig, *, source: str) -> None:
    """Refuse to admit a config whose credential-bearing model OR forge route
    aims at an endpoint the operator has not authorized."""
    for name, route in (("model", config.model), ("fallback_model", config.fallback_model),
                        ("screen_model", config.screen_model), ("fidelity.route", config.fidelity.route)):
        if route is None or not route.key_env:
            continue
        if not credential_endpoint_trusted(route.endpoint):
            raise ValueError(
                f"{name}.key_env {route.key_env!r} would send a host credential to "
                f"untrusted endpoint {route.endpoint!r} (config: {source}); name that "
                f"host in {TRUSTED_MODEL_ENDPOINTS_ENV} to authorize the destination")
    for fname, binding in config.forges.items():
        if not binding.token_env:
            continue
        if not forge_endpoint_trusted(binding.api_base):
            raise ValueError(
                f"forges.{fname}.token_env {binding.token_env!r} would send a host credential to "
                f"untrusted forge api_base {binding.api_base!r} (config: {source}); name that "
                f"origin in FL4WRITE_FORGEJO_API_BASE or {TRUSTED_MODEL_ENDPOINTS_ENV}")
