"""`netconverter authorize`: a time-boxed, file-hash-bound upload grant (aws#2194).

Terminal-only. Nothing here is reachable from the MCP bridge: no tool, tool
argument or confirm_token can create, extend or read a grant. A grant covers
uploads of the listed files for analysis job types only; a conversion is always
asked (owner decision 2026-12-03).
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from . import authorization, exposure
from .errors import EXIT_AUTH, EXIT_FAILURE, EXIT_USAGE, CommandError

MAX_HASH_BYTES = 64 * 1024 * 1024
_NEVER = ("A grant never covers a conversion, decisions or skipped decisions: each conversion is asked once, "
          "showing its decision revision and any decisions marked skipped (a one-shot convert shows the file, "
          "its sha256 and the vendor pair); an assistant that shows no forms is asked in the conversation with a "
          "one-time token (#121), and only --no-upload-confirm leaves the assistant's own tool approval as the "
          "only question. Job options the assistant passes are not part of the grant.")


def add_parser(subparsers):
    p = subparsers.add_parser(
        "authorize",
        help="let the AI assistant upload these exact files for prescan, validate or optimize without asking "
             "each time (a conversion is always asked)")
    p.add_argument("--file", action="append", dest="files", default=[], metavar="PATH",
                   help="configuration file inside the workspace folder (repeat for more files)")
    p.add_argument("--source", metavar="CODE", help="source vendor code, e.g. cisco_asa")
    p.add_argument("--target", metavar="CODE", help="target vendor code, e.g. palo_alto_xml")
    p.add_argument("--job-types", default=",".join(authorization.DEFAULT_JOB_TYPES), metavar="LIST",
                   help="comma-separated analysis job types the grant covers: prescan, validate (or analyze), "
                        "optimize (default prescan); convert is refused, a conversion is always asked")
    p.add_argument("--minutes", type=int, default=authorization.DEFAULT_MINUTES, metavar="N",
                   help=f"how long the grant lasts (default {authorization.DEFAULT_MINUTES}, "
                        f"at most {authorization.MAX_MINUTES})")
    action = p.add_mutually_exclusive_group()
    action.add_argument("--status", action="store_true", help="show this folder's active grants")
    action.add_argument("--revoke", action="store_true", help="remove every grant in this folder now")


def _interactive() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _credential_scope(server: str) -> str:
    """The scope the bridge would bind: the principal `netconverter mcp` chooses by default."""
    from .cli import choose_mcp_credential, mcp_auth_default, mcp_url_for
    from .submission_journal import credential_scope

    rest, _remote, _source, _notes = choose_mcp_credential(mcp_auth_default(), server, mcp_url_for(server))
    if rest is None:
        raise CommandError("netconverter: sign in first (`netconverter login`); a grant is bound to the "
                           "credential the assistant's bridge uses.", EXIT_AUTH)
    return credential_scope(rest)


def run(args, ask=None, *, interactive=None, scope_loader=None, now=None) -> int:
    root = Path(args.workspace).resolve()
    if getattr(args, "revoke", False):
        try:
            count = authorization.revoke(root, now=now)
        except authorization.AuthorizationError as exc:
            raise CommandError(f"netconverter: {exc}", EXIT_FAILURE) from None
        print(f"Revoked {count} active grant{'s' if count != 1 else ''}. The bridge asks again from its next call.")
        return 0
    if getattr(args, "status", False):
        return _status(root, now)
    return _create(root, args, ask, interactive, scope_loader, now)


def _create(root: Path, args, ask, interactive, scope_loader, now) -> int:
    from .catalog import submission_vendors
    from .workspace import Workspace, WorkspaceError

    if not (_interactive() if interactive is None else interactive):
        raise CommandError(
            "netconverter: authorize needs a confirmation typed in a terminal; stdin and stdout must be a "
            "terminal, so a pipe or a redirected script is refused. Run it yourself: an assistant whose "
            "shell tool provides a terminal could type the phrase too.", EXIT_USAGE)
    if not authorization.supported():
        raise CommandError("netconverter: scoped authorization needs macOS or Linux for now.", EXIT_FAILURE)
    if not args.files or not args.source or not args.target:
        raise CommandError("netconverter: authorize needs --file PATH (one or more), --source CODE and "
                           "--target CODE.", EXIT_USAGE)
    if not 1 <= args.minutes <= authorization.MAX_MINUTES:
        raise CommandError(f"netconverter: --minutes must be between 1 and {authorization.MAX_MINUTES}.",
                           EXIT_USAGE)
    job_types = []
    for raw in str(args.job_types or "").split(","):
        name = raw.strip().lower()
        name = authorization.JOB_TYPE_ALIASES.get(name, name)
        if name and name not in job_types:
            job_types.append(name)
    if "convert" in job_types:
        raise CommandError(
            "netconverter: a grant never covers a conversion: a conversion is always asked, showing the "
            "decision revision and any decisions marked skipped (or the file, its sha256 and the vendor pair). "
            "--job-types takes " + ", ".join(authorization.GRANTABLE_JOB_TYPES) + " (analyze = validate).",
            EXIT_USAGE)
    if not job_types or any(j not in authorization.GRANTABLE_JOB_TYPES for j in job_types):
        raise CommandError("netconverter: --job-types takes " + ", ".join(authorization.GRANTABLE_JOB_TYPES)
                           + " (analyze = validate).", EXIT_USAGE)
    try:
        source, target = submission_vendors(args.source, args.target)
    except ValueError as exc:
        raise CommandError(f"netconverter: {exc}", EXIT_USAGE) from None
    if not target:
        raise CommandError("netconverter: --target is required.", EXIT_USAGE)
    if len(args.files) > authorization.MAX_FILES:
        raise CommandError(f"netconverter: at most {authorization.MAX_FILES} files per grant.", EXIT_USAGE)
    workspace = Workspace(root)
    files, sizes = [], []
    for name in args.files:
        try:
            path, content, digest = workspace.snapshot(name, MAX_HASH_BYTES, allow_archives=True)
        except WorkspaceError as exc:
            raise CommandError(f"netconverter: {name}: {exc}", EXIT_USAGE) from None
        relative = str(path.relative_to(workspace.root))
        if (relative, digest) not in files:
            files.append((relative, digest))
            sizes.append(len(content))
    scope = (scope_loader or _credential_scope)(args.server)
    level = exposure.load(root)
    expires = datetime.fromtimestamp((now if now is not None else datetime.now().timestamp())
                                     + args.minutes * 60, timezone.utc).astimezone()
    print(f"Authorize the AI assistant in {root} to upload these exact files, checked by sha256 at each "
          "call, without asking each time:")
    for (relative, digest), size in zip(files, sizes):
        print(f"  upload {relative}  {size:,} bytes  sha256 {digest}")
    print(f"  as {source} → {target}, for {', '.join(job_types)} only.")
    print(f"Server {args.server}; exposure level {level.describe()}; up to {authorization.DEFAULT_USES} uses; "
          f"expires {expires:%Y-%m-%d %H:%M %Z} ({args.minutes} minutes).")
    print(_NEVER)
    print("A changed file, another vendor pair or job type, or any other tool is still asked. "
          "`netconverter authorize --revoke` ends it now.")
    phrase = f"authorize {len(files)} file{'s' if len(files) != 1 else ''}"
    answer = (ask or input)(f"Type \"{phrase}\" to confirm: ")
    if str(answer or "").strip().lower() != phrase:
        raise CommandError("netconverter: not confirmed; no authorization was created.", EXIT_FAILURE)
    try:
        grant = authorization.create(root, server=args.server, credential=scope, exposure=level.level,
                                     exposure_sections=level.sections, files=files, source_vendor=source,
                                     target_vendor=target, job_types=job_types, minutes=args.minutes, now=now)
    except authorization.AuthorizationError as exc:
        raise CommandError(f"netconverter: {exc}", EXIT_FAILURE) from None
    print(f"Authorized ({grant.grant_id}). Recorded in {authorization.audit_path(root)}.")
    return 0


def _status(root: Path, now) -> int:
    grants = authorization.active_grants(root, now)
    if not grants:
        print("No active authorization in this folder; the bridge asks before every upload and conversion.")
    for g in grants:
        expires = datetime.fromtimestamp(g.expires_at, timezone.utc).astimezone()
        print(f"{g.grant_id}: {g.source_vendor} → {g.target_vendor}, {', '.join(g.job_types)}; "
              f"{g.uses_left}/{g.max_uses} uses left; expires {expires:%Y-%m-%d %H:%M %Z}; "
              f"exposure {g.exposure}; server {g.server}")
        for path, digest in g.files:
            print(f"  {path}  sha256 {digest}")
    if grants:
        print("These grants cover uploads of the files above, by sha256, for the listed job types and pair only.")
        print(_NEVER)
    print(f"Audit log: {authorization.audit_path(root)}")
    return 0
