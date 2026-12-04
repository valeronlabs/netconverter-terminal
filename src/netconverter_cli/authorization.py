"""Scoped workflow authorization for the local MCP bridge (aws#2194).

A grant lets the bridge skip its per-call confirmation for submit_file of the
listed files for analysis job types only (prescan, validate, optimize), within a
scope confirmed in a terminal (``netconverter authorize``): this workspace, this
server, this credential, this exposure level, the listed files at their exact
sha256, one source and one target vendor, a set of job types, a short expiry and
a use budget.

A grant never covers a conversion (owner decision 2026-12-03): submit_conversion
and a one-shot submit_file convert are always asked, showing the revision and the
decisions marked skipped (or the file, its sha256 and the vendor pair). It never
records, answers or skips a decision either. A grant file that lists ``convert``
is not a grant.

Grants live in ``.netconverter/authorizations.json`` (owner-only, atomic
replace, never through a symbolic link, size-capped). Every create, use and
revoke is appended to ``.netconverter/authorization-audit.jsonl``: ids, paths,
hashes, vendors and counts, never file content or credentials.

Create, spend and revoke run one at a time per state folder, across processes
(#125): each holds ``.netconverter/authorizations.lock`` (flock, never unlinked)
from its read to its last write, so a spend cannot write back a revoked grant
and N spends of a grant with k uses succeed at most k times. A lock that cannot
be taken is no grant for a spend and a refusal (nothing changed) for create and
revoke.

A grant records which exposure setting it was typed under (the identity of
``privacy.json``, which every ``privacy level`` change replaces, and the size of
``privacy-audit.jsonl``, which every change grows). Any later
change ends it, used or not, even when the level is changed back (#125).

The bridge only reads grants and spends their uses; nothing a model can call
creates, extends or reads one. A malformed, oversized, symlinked, foreign-owned
or group/world-accessible grant file counts as no grant.

Residual risk: the file carries no MAC. A model with its own shell and write
access to the workspace could forge one, the same exposure ``privacy.json``
has. Keyring-bound signing is the follow-up.

This module is never exposed as a model tool.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

GRANT_FILE = "authorizations.json"
AUDIT_FILE = "authorization-audit.jsonl"
MAX_FILE_BYTES = 64_000
MAX_GRANTS = 16
MAX_FILES = 32
DEFAULT_MINUTES = 30
MAX_MINUTES = 120
DEFAULT_USES = 20
MAX_USES = 100  # a file claiming more is not a grant
LOCK_FILE = "authorizations.lock"
SPEND_LOCK_SECONDS = 2.0  # a bridge upload waits this long, then it is asked as without a grant
CHANGE_LOCK_SECONDS = 5.0  # create and revoke wait this long, then refuse
DEFAULT_JOB_TYPES = ("prescan",)
# Analysis only: a conversion is always asked, never covered (aws#2194, owner decision 2026-12-03).
GRANTABLE_JOB_TYPES = ("prescan", "validate", "optimize")
JOB_TYPE_ALIASES = {"analyze": "validate"}  # as the bridge's submit_file maps it
_SHA256_CHARS = frozenset("0123456789abcdef")


class AuthorizationError(ValueError):
    """A refused grant change; the message is safe to print."""


def supported() -> bool:
    """Grants need POSIX no-follow opens and owner/permission checks; elsewhere none apply."""
    return os.name == "posix" and hasattr(os, "O_NOFOLLOW")


@dataclass(frozen=True)
class Grant:
    grant_id: str
    workspace: str
    server: str
    credential: str
    exposure: str
    exposure_sections: tuple
    files: tuple  # ((relative path, sha256), ...)
    source_vendor: str
    target_vendor: str
    job_types: tuple
    created_at: float
    expires_at: float
    max_uses: int
    uses_left: int
    user: str = field(default="", compare=False)
    exposure_stamp: str = ""  # the exposure setting it was typed under; "" matches none (#125)

    def active(self, now: float) -> bool:
        return self.uses_left > 0 and self.created_at <= now < self.expires_at

    def context(self) -> tuple:
        return (self.workspace, self.server, self.credential, self.exposure, tuple(self.exposure_sections))

    def covers_file(self, path: str, sha256: str, job_type: str) -> bool:
        return (job_type in GRANTABLE_JOB_TYPES and job_type in self.job_types
                and (path, sha256) in self.files)

    def to_json(self) -> dict:
        data = asdict(self)
        data["files"] = [{"path": p, "sha256": h} for p, h in self.files]
        data["exposure_sections"] = list(self.exposure_sections)
        data["job_types"] = list(self.job_types)
        return data

    @classmethod
    def from_json(cls, data) -> "Grant":
        if not isinstance(data, dict) or not set(data) <= _GRANT_KEYS:  # strict: no unknown field
            raise ValueError("grant")
        text = ("grant_id", "workspace", "server", "credential", "exposure", "source_vendor", "target_vendor")
        if any(not isinstance(data.get(k), str) or not data[k] for k in text):
            raise ValueError("grant text")
        files = data.get("files")
        if not isinstance(files, list) or not 0 < len(files) <= MAX_FILES:
            raise ValueError("grant files")
        pairs = []
        for item in files:
            if (not isinstance(item, dict) or not isinstance(item.get("path"), str) or not item["path"]
                    or not isinstance(item.get("sha256"), str) or len(item["sha256"]) != 64
                    or not set(item["sha256"]) <= _SHA256_CHARS):
                raise ValueError("grant file")
            pairs.append((item["path"], item["sha256"]))
        job_types = data.get("job_types")
        sections = data.get("exposure_sections", [])
        if (not isinstance(job_types, list) or not job_types
                or any(j not in GRANTABLE_JOB_TYPES for j in job_types)  # "convert" is never a grant
                or len(set(job_types)) != len(job_types)
                or not isinstance(sections, list) or any(not isinstance(s, str) for s in sections)):
            raise ValueError("grant lists")
        numbers = ("created_at", "expires_at")
        if any(type(data.get(k)) not in (int, float) for k in numbers):
            raise ValueError("grant times")
        if any(type(data.get(k)) is not int for k in ("max_uses", "uses_left")):
            raise ValueError("grant uses")
        stamp = data.get("exposure_stamp", "")
        if not isinstance(stamp, str) or not (stamp in ("", "none") or (len(stamp) == 32
                                                                     and set(stamp) <= _SHA256_CHARS)):
            raise ValueError("grant stamp")
        if not (0 <= data["uses_left"] <= data["max_uses"] <= MAX_USES
                and data["created_at"] < data["expires_at"] <= data["created_at"] + MAX_MINUTES * 60):
            raise ValueError("grant bounds")  # a hand-widened file is not a grant
        return cls(data["grant_id"], data["workspace"], data["server"], data["credential"], data["exposure"],
                   tuple(sections), tuple(pairs), data["source_vendor"], data["target_vendor"],
                   tuple(job_types), float(data["created_at"]), float(data["expires_at"]),
                   data["max_uses"], data["uses_left"], str(data.get("user") or ""), stamp)


_GRANT_KEYS = frozenset(Grant.__dataclass_fields__)


def _state_dir(root) -> Path:
    return Path(root).resolve() / ".netconverter"


def grant_path(root) -> Path:
    return _state_dir(root) / GRANT_FILE


def audit_path(root) -> Path:
    return _state_dir(root) / AUDIT_FILE


_warned: set = set()


def _warn_once(key, message: str) -> None:
    if key not in _warned:
        _warned.add(key)
        print(f"netconverter: {message}", file=sys.stderr)


@contextmanager
def _state(root, *, create: bool):
    """The state folder as a descriptor, opened component by component without following links.

    Refused when any component is a symbolic link or not a directory, or when the
    folder is not owned by this user or is writable by others. Every open, replace
    and unlink below is relative to this descriptor (dir_fd).
    """
    from . import _journal_directory as journal_io
    from .workspace import WorkspaceError

    if not supported():
        raise AuthorizationError("Scoped authorization needs a POSIX system (macOS or Linux) for now")
    root = Path(root).resolve()
    try:
        with journal_io.open_directory(root, create=create, components=(".netconverter",)) as directory:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise _Unsafe(f"{root / '.netconverter'} is not owned by you or is writable by others")
            yield directory
    except WorkspaceError:
        raise AuthorizationError(f"{root / '.netconverter'} cannot be opened safely (a symbolic link, "
                                 "or not a folder); nothing was changed") from None
    except _Unsafe as exc:
        raise AuthorizationError(f"{exc}; nothing was changed") from None


class _Unsafe(Exception):
    """Raised inside the descriptor scope; not an OSError, so the journal helper does not rewrap it."""


def _read_in(directory) -> list[Grant]:
    try:
        fd = os.open(GRANT_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return []
    except OSError:
        raise _Unsafe("the authorization file is a symbolic link or cannot be opened") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE_BYTES
                or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise _Unsafe("the authorization file is not an owner-only regular file within the size cap")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            raw = stream.read(MAX_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError("oversized")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or set(data) != {"version", "grants"} or data.get("version") != 1 \
                or not isinstance(data.get("grants"), list) \
                or len(data["grants"]) > MAX_GRANTS:
            raise ValueError("shape")
        return [Grant.from_json(item) for item in data["grants"]]
    except (ValueError, UnicodeError, TypeError, KeyError):
        raise _Unsafe("the authorization file is not valid") from None


def _exposure_stamp(directory) -> str:
    """The identity of the folder's exposure setting, read by dir_fd without following a link.

    ``privacy level`` appends a line to ``privacy-audit.jsonl`` and replaces
    ``privacy.json`` atomically on every change, and writes neither when the level
    stays the same. The file's identity alone can repeat after a change and its
    reversal (ext4 reuses the freed inode; coarse file times can match), so the
    stamp also covers the audit log's size, which grows on every change.
    "none": no setting and no change yet.
    """
    from .exposure import AUDIT_FILE as exposure_audit
    from .exposure import STATE_FILE as exposure_file

    parts = []
    for name in (exposure_file, exposure_audit):
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            parts.append("-")
            continue
        except OSError:
            raise _Unsafe("the exposure setting cannot be checked") from None
        parts.append(f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}")
    if parts == ["-", "-"]:
        return "none"
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def _live(directory, grants: list[Grant], now: float) -> list[Grant]:
    """Unexpired, with uses left, and typed under the exposure setting in force now."""
    stamp = _exposure_stamp(directory)
    return [g for g in grants if g.active(now) and g.exposure_stamp == stamp]


@contextmanager
def _exclusive(directory, seconds: float):
    """Hold the folder's grant lock (#125); _Unsafe when it is busy past ``seconds`` or not safe.

    The lock is a flock on ``authorizations.lock``, opened relative to the state
    folder descriptor with O_NOFOLLOW (a regular file with one link, owned by you,
    owner-only) and never unlinked, so every process waits on the same inode. It
    is released when its descriptor closes, after the last write.
    """
    from . import _journal_directory as journal_io
    from .workspace import WorkspaceError

    acquired = False
    try:
        with journal_io.lock(directory, LOCK_FILE, timeout=seconds) as descriptor:
            acquired = True
            info = os.fstat(descriptor)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise _Unsafe("the authorization lock is not an owner-only file")
            yield
    except WorkspaceError:
        if acquired:
            raise
        raise _Unsafe("the authorization lock is held by another `netconverter authorize` or bridge "
                      "upload, or is not a regular file") from None


def _read_raw(root, live_at: float | None = None) -> list[Grant]:
    """Every well-formed grant (only the live ones with ``live_at``), or [] for anything missing,
    unsafe or malformed (the bridge: no grant)."""
    if not supported():
        return []
    path = grant_path(root)
    if not os.path.lexists(_state_dir(root)):
        return []
    try:
        with _state(root, create=False) as directory:
            try:
                grants = _read_in(directory)
                return grants if live_at is None else _live(directory, grants, live_at)
            except _Unsafe as exc:
                _warn_once(("invalid", str(path)), f"{path}: {exc}; ignoring it")
                return []
    except AuthorizationError as exc:
        _warn_once(("unsafe", str(path)), f"{exc}; no authorization applies")
        return []


def active_grants(root, now: float | None = None) -> list[Grant]:
    now = time.time() if now is None else now
    return _read_raw(root, live_at=now)


def _write_in(directory, grants: list[Grant]) -> None:
    from . import _journal_directory as journal_io

    body = json.dumps({"version": 1, "grants": [g.to_json() for g in grants]}, indent=2, sort_keys=True).encode()
    if len(body) > MAX_FILE_BYTES:
        raise AuthorizationError("Too many authorizations; revoke some first")
    try:
        existing = os.stat(GRANT_FILE, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise _Unsafe("the authorization file is a symbolic link or not a regular file")
    journal_io.replace(directory, GRANT_FILE, body)  # O_EXCL temporary (0600), rename by dir_fd


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name on this platform
        return "unknown"


def _audit_in(directory, event: str, **fields) -> None:
    """Append one line: ids, paths, hashes, vendors, counts. Never content or credentials."""
    from . import __version__
    from . import _journal_directory as journal_io
    from .workspace import WorkspaceError

    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event,
             "user": _user(), "client_version": __version__, **fields}
    try:
        fd = journal_io.open_regular(directory, AUDIT_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    except (OSError, WorkspaceError):
        raise _Unsafe("the authorization audit log is a symbolic link or not a regular file") from None
    with os.fdopen(fd, "a", encoding="utf-8") as stream:  # append-only: earlier lines never change
        stream.write(json.dumps(entry, sort_keys=True) + "\n")


def audit(root, event: str, **fields) -> None:
    with _state(root, create=True) as directory:
        _audit_in(directory, event, **fields)


def audit_entries(root, limit: int = 20) -> list[dict]:
    try:
        with _state(root, create=False) as directory:
            try:
                fd = os.open(AUDIT_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except OSError:
                return []
            with os.fdopen(fd, "rb") as stream:
                lines = stream.read(4_000_000).decode("utf-8", "replace").splitlines()
    except AuthorizationError:
        return []
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def create(root, *, server: str, credential: str, exposure: str, exposure_sections=(), files,
           source_vendor: str, target_vendor: str, job_types=DEFAULT_JOB_TYPES, minutes: int = DEFAULT_MINUTES,
           max_uses: int = DEFAULT_USES, now: float | None = None) -> Grant:
    """Write a new grant. Callers are terminal-only (authorize_cli after its typed phrase)."""
    if not supported():
        raise AuthorizationError("Scoped authorization needs a POSIX system (macOS or Linux) for now")
    if type(minutes) is not int or not 1 <= minutes <= MAX_MINUTES:
        raise AuthorizationError(f"--minutes must be between 1 and {MAX_MINUTES}")
    now = time.time() if now is None else now
    grant = Grant(
        grant_id="auth_" + secrets.token_hex(12), workspace=str(Path(root).resolve()), server=server,
        credential=credential, exposure=exposure, exposure_sections=tuple(sorted(exposure_sections)),
        files=tuple((p, h) for p, h in files), source_vendor=source_vendor, target_vendor=target_vendor,
        job_types=tuple(job_types), created_at=now, expires_at=now + minutes * 60, max_uses=max_uses,
        uses_left=max_uses, user=_user())
    Grant.from_json(grant.to_json())  # the same checks the bridge applies
    with _state(root, create=True) as directory:  # the folder is checked before any write
        try:
            with _exclusive(directory, CHANGE_LOCK_SECONDS):  # #125: no spend or revoke in between
                try:
                    kept = _live(directory, _read_in(directory), now)[-(MAX_GRANTS - 1):]
                except _Unsafe as exc:
                    if "symbolic link" in str(exc):
                        raise
                    kept = []  # an invalid file is replaced by a valid one
                grant = replace(grant, exposure_stamp=_exposure_stamp(directory))
                # Audited first: a grant never exists without its line.
                _audit_in(directory, "create", grant_id=grant.grant_id,
                          files=[{"path": p, "sha256": h} for p, h in grant.files],
                          source_vendor=source_vendor, target_vendor=target_vendor,
                          job_types=list(grant.job_types), expires_at=_iso(grant.expires_at),
                          max_uses=max_uses, exposure=exposure, confirmed="tty")
                _write_in(directory, [*kept, grant])
        except _Unsafe as exc:
            raise AuthorizationError(f"{exc}; no authorization was created") from None
    return grant


def revoke(root, now: float | None = None) -> int:
    """Remove every grant; returns how many were active. Unlinks by dir_fd, never through a link."""
    from . import _journal_directory as journal_io

    now = time.time() if now is None else now
    with _state(root, create=True) as directory:
        try:
            # #125: a spend that already read the file finishes first; none starts until the unlink.
            with _exclusive(directory, CHANGE_LOCK_SECONDS):
                try:
                    active = _live(directory, _read_in(directory), now)
                except _Unsafe:
                    active = []
                journal_io.remove(directory, GRANT_FILE)  # unlink(name, dir_fd=...) removes a link itself
                try:
                    for g in active or [None]:
                        _audit_in(directory, "revoke", grant_id=g.grant_id if g else None)
                except _Unsafe:
                    pass  # the grants are gone; an unsafe audit log is not followed
        except _Unsafe as exc:
            raise AuthorizationError(f"{exc}; nothing was revoked") from None
    return len(active)


def spend(root, grant_id: str, now: float, **fields) -> bool:
    """Spend one use of a live grant (re-read under the lock); False when it is gone, expired, used up,
    typed under another exposure setting, or the lock cannot be taken (#125)."""
    try:
        with _state(root, create=False) as directory, _exclusive(directory, SPEND_LOCK_SECONDS):
            grants = _read_in(directory)
            live = {g.grant_id for g in _live(directory, grants, now)}
            for index, g in enumerate(grants):
                if g.grant_id == grant_id and g.grant_id in live:
                    grants[index] = replace(g, uses_left=g.uses_left - 1)
                    _write_in(directory, grants)
                    _audit_in(directory, "use", grant_id=grant_id, uses_left=g.uses_left - 1, **fields)
                    return True
    except (_Unsafe, AuthorizationError, OSError):
        return False
    return False


def _iso(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
