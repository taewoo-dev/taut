"""Value contracts keyed by the fully resolved callable and invocation mode."""

from __future__ import annotations

from collections.abc import Iterable

from taut.domain.ids import SymbolId

_PATHS = ("pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath")
_DATES = ("datetime.date", "datetime.datetime")
_CONSTRUCTORS = (
    *_DATES,
    "datetime.time",
    "datetime.timedelta",
    "asyncio.Event",
    "asyncio.Lock",
    "asyncio.Condition",
    "asyncio.TaskGroup",
    "asyncio.Queue",
    "argparse.ArgumentParser",
)
_PATH_TRANSFORMS = (
    "absolute",
    "expanduser",
    "joinpath",
    "rename",
    "replace",
    "resolve",
    "with_name",
    "with_stem",
    "with_suffix",
)
_DATE_FACTORIES = (
    "fromisoformat",
    "fromisocalendar",
    "fromordinal",
    "fromtimestamp",
    "today",
    "replace",
)
_DATETIME_FACTORIES = (
    "astimezone",
    "combine",
    "now",
    "strptime",
    "utcfromtimestamp",
    "utcnow",
)
_RESULTS = {
    **{name: name for name in _CONSTRUCTORS},
    **{f"{path}.{method}": path for path in _PATHS for method in _PATH_TRANSFORMS},
    **{f"{path}.read_text": "builtins.str" for path in _PATHS},
    **{f"{path}.read_bytes": "builtins.bytes" for path in _PATHS},
    **{f"{t}.{method}": t for t in _DATES for method in _DATE_FACTORIES},
    **{f"datetime.datetime.{name}": "datetime.datetime" for name in _DATETIME_FACTORIES},
    **{f"{t}.{method}": "builtins.str" for t in _DATES for method in ("strftime", "isoformat")},
    "datetime.datetime.date": "datetime.date",
    "datetime.datetime.time": "datetime.time",
    "datetime.datetime.timetz": "datetime.time",
    "asyncio.create_task": "asyncio.Task",
    "asyncio.TaskGroup.create_task": "asyncio.Task",
    "asyncio.get_running_loop": "asyncio.AbstractEventLoop",
    "asyncio.AbstractEventLoop.create_task": "asyncio.Task",
    "logging.getLogger": "logging.Logger",
    "logging.Logger.getChild": "logging.Logger",
}
_MEMBERS = {
    **{f"{path}.parent": path for path in _PATHS},
    **{f"{path}.{name}": "builtins.str" for path in _PATHS for name in ("name", "stem", "suffix")},
}


def _methods(names: str, *included: Iterable[str]) -> frozenset[str]:
    """Combine a class's additional public methods with its factory and base APIs."""
    return frozenset(names.split()).union(*included)


# Public methods across supported CPython 3.12-3.14 releases. Keep the
# analyzer independent of the Python version and platform it runs on.
_PATH_METHODS = _methods(
    "as_posix as_uri chmod copy copy_into cwd exists from_uri full_match glob group hardlink_to "
    "home is_absolute is_block_device is_char_device is_dir is_fifo is_file is_junction "
    "is_mount is_relative_to is_reserved is_socket is_symlink iterdir lchmod lstat match "
    "mkdir move move_into open owner read_bytes read_text readlink relative_to rglob rmdir "
    "samefile stat symlink_to touch unlink walk with_segments write_bytes write_text",
    _PATH_TRANSFORMS,
)
_DATE_METHODS = _methods(
    "ctime isocalendar isoformat isoweekday strftime strptime timetuple toordinal weekday",
    _DATE_FACTORIES,
)
LIBRARY_METHODS = {
    **{path: _PATH_METHODS for path in _PATHS},
    "datetime.date": _DATE_METHODS,
    "datetime.datetime": _methods(
        "date dst time timestamp timetz tzname utcoffset utctimetuple",
        _DATE_METHODS,
        _DATETIME_FACTORIES,
    ),
    "datetime.time": _methods(
        "dst fromisoformat isoformat replace strftime strptime tzname utcoffset"
    ),
    "datetime.timedelta": frozenset({"total_seconds"}),
    "asyncio.Event": frozenset({"clear", "is_set", "set", "wait"}),
    "asyncio.Lock": frozenset({"acquire", "locked", "release"}),
    "asyncio.Condition": _methods("acquire locked notify notify_all release wait wait_for"),
    "asyncio.Queue": _methods(
        "empty full get get_nowait join put put_nowait qsize shutdown task_done"
    ),
    "asyncio.TaskGroup": frozenset({"create_task"}),
    "asyncio.Task": _methods(
        "add_done_callback cancel cancelled cancelling done exception get_context get_coro "
        "get_loop get_name get_stack print_stack remove_done_callback result set_exception "
        "set_name set_result uncancel"
    ),
    "asyncio.AbstractEventLoop": _methods(
        "add_reader add_signal_handler add_writer call_at call_exception_handler call_later "
        "call_soon call_soon_threadsafe close connect_accepted_socket connect_read_pipe "
        "connect_write_pipe create_connection create_datagram_endpoint create_future "
        "create_server create_task create_unix_connection create_unix_server "
        "default_exception_handler get_debug get_exception_handler get_task_factory getaddrinfo "
        "getnameinfo is_closed is_running remove_reader remove_signal_handler remove_writer "
        "run_forever run_in_executor run_until_complete sendfile set_debug set_default_executor "
        "set_exception_handler set_task_factory shutdown_asyncgens shutdown_default_executor "
        "sock_accept sock_connect sock_recv sock_recv_into sock_recvfrom sock_recvfrom_into "
        "sock_sendall sock_sendfile sock_sendto start_tls stop subprocess_exec subprocess_shell "
        "time"
    ),
    "logging.Logger": _methods(
        "addFilter addHandler callHandlers critical debug error exception fatal filter findCaller "
        "getChild getChildren getEffectiveLevel handle hasHandlers info isEnabledFor log "
        "makeRecord removeFilter removeHandler setLevel warn warning"
    ),
    "argparse.ArgumentParser": _methods(
        "add_argument add_argument_group add_mutually_exclusive_group add_subparsers "
        "convert_arg_line_to_args error exit format_help format_usage get_default parse_args "
        "parse_intermixed_args parse_known_args parse_known_intermixed_args print_help print_usage "
        "register set_defaults"
    ),
}


def library_result(symbol: SymbolId, *, awaited: bool) -> SymbolId | None:
    if awaited:
        return None
    result = _RESULTS.get(symbol.value)
    return SymbolId(result) if result else None


def library_field(owner: SymbolId, name: str) -> SymbolId | None:
    value = _MEMBERS.get(f"{owner.value}.{name}")
    return SymbolId(value) if value else None
