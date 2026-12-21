from __future__ import annotations

from taut.configuration.catalog import AccessPath, CatalogEntry, Effect
from taut.domain.ids import SymbolId

# Async transport setup/teardown does not issue an HTTP request. Projects
# using a custom transport can retain an explicit direct classification.
ASYNC_CLIENT_LIFECYCLE = (
    "httpx.AsyncClient.__aenter__",
    "httpx.AsyncClient.__aexit__",
    "httpx.AsyncClient.aclose",
)


def _direct(symbol: str, *effects: Effect) -> CatalogEntry:
    return CatalogEntry(SymbolId(symbol), frozenset(effects), AccessPath.DIRECT)


def builtin_catalog_entries() -> tuple[CatalogEntry, ...]:
    entries = [
        _direct("datetime.datetime.now", Effect.TIME_NOW),
        _direct("datetime.datetime.utcnow", Effect.TIME_NOW),
        _direct("datetime.datetime.today", Effect.TIME_NOW),
        _direct("datetime.date.today", Effect.TIME_NOW),
        _direct("sqlalchemy.ext.asyncio.AsyncSession.commit", Effect.TX_COMMIT),
        _direct("sqlalchemy.ext.asyncio.AsyncSession.rollback", Effect.TX_ROLLBACK),
        _direct(
            "tortoise.backends.base.client.TransactionalDBClient.commit",
            Effect.TX_COMMIT,
        ),
        _direct(
            "tortoise.backends.base.client.TransactionalDBClient.rollback",
            Effect.TX_ROLLBACK,
        ),
        _direct("time.sleep", Effect.IO_BLOCKING),
        _direct("builtins.open", Effect.IO_BLOCKING),
        _direct("os.getenv", Effect.SECURITY_ENVIRONMENT),
        _direct("os.environ.get", Effect.SECURITY_ENVIRONMENT),
        _direct("jwt.encode", Effect.SECURITY_TOKEN),
        _direct("jwt.decode", Effect.SECURITY_TOKEN),
        _direct("jose.jwt.encode", Effect.SECURITY_TOKEN),
        _direct("jose.jwt.decode", Effect.SECURITY_TOKEN),
        # Exact, reviewed local operations. Empty effects distinguish known
        # local value handling from an unclassified potentially risky call.
        _direct("subprocess.CompletedProcess"),
        _direct("subprocess.CompletedProcess.check_returncode"),
        *(_direct(name) for name in ASYNC_CLIENT_LIFECYCLE),
        _direct("httpx.Response.json"),
        _direct("httpx.Response.raise_for_status"),
        _direct("httpx.Cookies.get"),
        _direct("requests.Response.raise_for_status"),
        _direct("requests.cookies.RequestsCookieJar.get"),
    ]
    for name in ("close", "read", "readline", "readlines", "write", "writelines", "flush"):
        entries.append(_direct(f"io.IOBase.{name}", Effect.IO_BLOCKING))
    for name in ("read", "close", "iter_bytes", "iter_text", "iter_lines", "iter_raw"):
        entries.append(_direct(f"httpx.Response.{name}", Effect.IO_BLOCKING))
    # requests JSON decoding consumes an unread streaming response body.
    for name in ("json", "close", "iter_content", "iter_lines"):
        entries.append(_direct(f"requests.Response.{name}", Effect.IO_BLOCKING))
    for name in (
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "Popen.communicate",
        "Popen.wait",
    ):
        entries.append(_direct(f"subprocess.{name}", Effect.IO_BLOCKING))
    for owner in ("pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"):
        for method in ("read_text", "read_bytes", "write_text", "write_bytes", "open", "stat"):
            entries.append(_direct(f"{owner}.{method}", Effect.IO_BLOCKING))
    entries.extend(_http_client_entries())
    entries.extend(_DRIVER_ENTRIES)
    return tuple(sorted(entries, key=lambda entry: entry.symbol))


def _http_client_entries() -> list[CatalogEntry]:
    methods = ("get", "post", "put", "delete", "patch", "head", "options", "request")
    entries = [
        _direct(f"requests.{method}", Effect.IO_BLOCKING, Effect.EXTERNAL_CALL)
        for method in methods
    ]
    for method in (*methods, "send"):
        for client in ("requests.Session", "requests.sessions.Session", "httpx.Client"):
            entries.append(_direct(f"{client}.{method}", Effect.IO_BLOCKING, Effect.EXTERNAL_CALL))
        for client in ("httpx.AsyncClient", "aiohttp.ClientSession"):
            entries.append(_direct(f"{client}.{method}", Effect.EXTERNAL_CALL))
    return entries


def _driver_entries() -> list[CatalogEntry]:
    """Track transaction ownership separately from synchronous driver I/O."""
    entries: list[CatalogEntry] = []
    for prefix in ("psycopg", "psycopg.connection", "psycopg.connection_async"):
        for kind in ("Connection", "AsyncConnection"):
            if prefix != "psycopg" and prefix.endswith("_async") != kind.startswith("Async"):
                continue
            owner = f"{prefix}.{kind}"
            blocking = (Effect.IO_BLOCKING,) if kind == "Connection" else ()
            entries.append(_direct(f"{owner}.commit", Effect.TX_COMMIT, *blocking))
            entries.append(_direct(f"{owner}.rollback", Effect.TX_ROLLBACK, *blocking))
            if blocking:
                entries.append(_direct(f"{owner}.execute", *blocking))
    for method in ("execute", "executemany"):
        entries.append(_direct(f"psycopg.Cursor.{method}", Effect.IO_BLOCKING))
    return entries


_DRIVER_ENTRIES = tuple(_driver_entries())
# Projects could already declare these operations before driver support.
# Preserve their direct effects in addition to every mandatory built-in.
ADDITIVE_DRIVER_SYMBOLS = frozenset(entry.symbol for entry in _DRIVER_ENTRIES)
