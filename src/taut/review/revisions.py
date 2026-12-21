"""Read committed Python and policy blobs without checkout or archive filters."""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
import unicodedata
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory
from typing import IO

from taut.loading.errors import PolicyConfigError

_BLOCK_SIZE = 64 * 1024
_OBJECT_ID = re.compile(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_GIT = ("git", "--no-optional-locks", "--no-replace-objects")


@contextmanager
def revision(root: Path, ref: str | None) -> Generator[tuple[Path, str], None, None]:
    """Keep a historical tree alive only while its consumer is reading it."""
    root = root.resolve()
    if ref is None:
        yield root, "WORKTREE"
        return

    with TemporaryDirectory(prefix="taut-revision-") as directory:
        snapshot = Path(directory).resolve()
        try:
            project, commit = _materialize(root, ref, snapshot)
        except FileNotFoundError as exc:
            if exc.filename == "git":
                raise PolicyConfigError("Git is required to compare revisions.") from exc
            raise PolicyConfigError(f"Missing Git project path {exc.filename!r}.") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise PolicyConfigError(f"Could not read Git revision {ref!r} in {root}.") from exc
        yield project, commit


def _git_environment() -> dict[str, str]:
    # A missing object in a partial clone must not trigger a fetch or modify the repository.
    env = os.environ.copy()
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def monthly_commits(root: Path, months: int) -> list[tuple[str, str]]:
    """First commit encountered per UTC month on HEAD's first-parent walk."""
    if months < 1:
        raise PolicyConfigError("--months must be positive")
    env = _git_environment()
    months_seen: dict[str, str] = {}
    try:
        if _rev_parse(root, env, "--is-shallow-repository") == b"true":
            raise PolicyConfigError(
                "Monthly history requires a full clone. Use --ref for local commits."
            )
        history = subprocess.run(
            [*_GIT, "rev-list", "--first-parent", "--timestamp", "HEAD", "--"],
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        for record in history.stdout.splitlines():
            timestamp, oid = record.split()
            month = datetime.fromtimestamp(int(timestamp), UTC).strftime("%Y-%m")
            months_seen.setdefault(month, oid.decode("ascii"))
            if len(months_seen) == months:
                break
    except (OSError, subprocess.SubprocessError, OverflowError) as exc:
        raise PolicyConfigError("Cannot read first-parent history for HEAD.") from exc
    if not months_seen:
        raise PolicyConfigError("No commits found.")
    return list(reversed(months_seen.items()))


def _materialize(root: Path, ref: str, snapshot: Path) -> tuple[Path, str]:
    env = _git_environment()
    prefix = _rev_parse(root, env, "--show-prefix")
    if not ref or "\0" in ref:
        raise PolicyConfigError(f"Invalid Git revision {ref!r}.")
    try:
        oid = _rev_parse(root, env, "--verify", "--end-of-options", f"{ref}^{{commit}}")
    except subprocess.CalledProcessError as exc:
        raise PolicyConfigError(f"Cannot resolve Git revision {ref!r} to a commit.") from exc
    if not _OBJECT_ID.fullmatch(oid):
        raise PolicyConfigError(f"Invalid commit ID for Git revision {ref!r}.")
    commit = oid.decode("ascii")
    # Configurations can inherit a repository-level policy outside this subtree.
    # Keep the original directory structure, but skip sibling Python projects.
    project = snapshot / _safe_path(prefix.removesuffix(b"/")) if prefix else snapshot
    with (
        subprocess.Popen(
            [*_GIT, "ls-tree", "-r", "-z", "--full-tree", commit],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as listing,
        subprocess.Popen(
            [*_GIT, "cat-file", "--batch"],
            cwd=root,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as blobs,
    ):
        assert listing.stdout is not None and blobs.stdin is not None and blobs.stdout is not None
        for path, blob in _sources(listing.stdout, prefix):
            _copy_blob(blobs.stdin, blobs.stdout, blob, snapshot / path)
        blobs.stdin.close()
        if listing.wait() or blobs.wait():
            raise PolicyConfigError(f"Cannot read project directory {root} in revision {ref!r}.")
    project.mkdir(parents=True, exist_ok=True)
    _check_inheritance(snapshot, project)
    return project, commit


def _check_inheritance(snapshot: Path, project: Path) -> None:
    """Prevent tracked policies from inheriting files on the reviewer's machine."""
    pending = list(project.rglob("*.toml"))
    visited: set[Path] = set()
    while pending:
        path = pending.pop()
        if path in visited or not path.is_file():
            continue
        visited.add(path)
        try:
            document: object = tomllib.loads(path.read_text())
        except (UnicodeError, tomllib.TOMLDecodeError, RecursionError):
            # Only the configuration loader knows which documents must be valid.
            continue
        match document:
            case {"tool": {"taut": {"extend": str(base)}}}:
                # The snapshot contains regular files only. Resolve ".." lexically
                # before reading anything, even if the requested base is missing.
                parent = Path(base)
                target = Path(os.path.abspath(path.parent / parent))
                if parent.is_absolute() or not target.is_relative_to(snapshot):
                    relative = path.relative_to(snapshot)
                    raise PolicyConfigError(f"Policy extends beyond the Git tree in {relative}.")
                pending.append(target)
            case _:
                continue


def _rev_parse(root: Path, env: dict[str, str], *args: str) -> bytes:
    result = subprocess.run(
        [*_GIT, "rev-parse", *args],
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    return result.stdout.removesuffix(b"\n")


def _records(stream: IO[bytes]) -> Iterator[bytes]:
    """Split ls-tree -z across block boundaries, preserving tabs and newlines in names."""
    tail = b""
    while chunk := stream.read(_BLOCK_SIZE):
        records = (tail + chunk).split(b"\0")
        tail = records.pop()
        if len(tail) > _BLOCK_SIZE:
            raise PolicyConfigError("Git tree entry exceeds the supported path length.")
        yield from records
    if tail:
        raise PolicyConfigError("Incomplete Git tree listing.")


def _safe_path(name: bytes) -> str:
    path = os.fsdecode(name)
    if (
        "\\" in path
        or PureWindowsPath(path).drive
        or any(part.casefold() in {"", ".", "..", ".git"} for part in path.split("/"))
        or (os.name == "nt" and ":" in path)
    ):
        raise PolicyConfigError(f"Unsafe path in Git tree {path!r}.")
    return path


def _sources(stream: IO[bytes], prefix: bytes) -> Iterator[tuple[str, bytes]]:
    seen: set[str] = set()
    found = not prefix
    for record in _records(stream):
        metadata, separator, name = record.partition(b"\t")
        if not separator:
            raise PolicyConfigError("Malformed Git tree listing.")
        in_project = name.startswith(prefix)
        found |= in_project
        if not name.endswith(b".toml") and not (in_project and name.endswith((b".py", b".pyi"))):
            continue
        if not in_project and not metadata.startswith((b"100644 ", b"100755 ")):
            # A link in a sibling project cannot supply an inherited configuration.
            continue
        path = _safe_path(name)
        folded = unicodedata.normalize("NFC", path).casefold()
        if folded in seen:
            raise PolicyConfigError(f"Conflicting path in Git tree {path!r}.")
        seen.add(folded)
        fields = metadata.split()
        if (
            len(fields) != 3
            or fields[0] not in {b"100644", b"100755"}
            or fields[1] != b"blob"
            or not _OBJECT_ID.fullmatch(fields[2])
        ):
            raise PolicyConfigError(f"Expected a regular Git file at {path!r}.")
        yield path, fields[2]
    if not found:
        raise PolicyConfigError(f"No project directory {os.fsdecode(prefix)!r} in Git revision.")


def _copy_blob(requests: IO[bytes], responses: IO[bytes], oid: bytes, target: Path) -> None:
    # One outstanding request keeps both pipes bounded even for a large source tree.
    requests.write(oid + b"\n")
    requests.flush()
    header = responses.readline(128).split()
    if len(header) != 3 or header[:2] != [oid, b"blob"] or not header[2].isdigit():
        raise PolicyConfigError(f"Missing or invalid Git blob {oid.decode('ascii')}.")
    remaining = int(header[2])
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as output:
        while remaining:
            data = responses.read(min(_BLOCK_SIZE, remaining))
            if not data:
                raise PolicyConfigError("Incomplete Git blob.")
            output.write(data)
            remaining -= len(data)
    if responses.read(1) != b"\n":
        raise PolicyConfigError("Invalid Git blob delimiter.")
