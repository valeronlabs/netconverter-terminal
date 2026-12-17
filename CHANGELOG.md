# Changelog

## 0.8.12 — 2026-12-17

- Proxy and private certificate authority support for enterprise networks (#156). Two new
  settings, `NETCONVERTER_HTTPS_PROXY` (an `http://` or `https://` proxy, with an optional
  user name and password) and `NETCONVERTER_CA_BUNDLE` (a PEM file of extra CA certificates),
  apply to every connection the client makes: the API, sign-in, the MCP bridge, the in-app
  model provider, the update check and download, and, on macOS and Linux, the `uv` step of
  `netconverter update`. See [Enterprise networks](docs/ENTERPRISE-NETWORK.md).
  - With neither set, nothing changes: a direct connection with the bundled public roots.
  - The general-purpose `HTTPS_PROXY`, `SSL_CERT_FILE` and similar variables stay ignored
    for the client's own connections, as before.
  - The CA bundle adds to the bundled public roots and never replaces them. No setting turns
    TLS verification off.
  - An invalid value stops any command that connects, and `netconverter mcp` at start, with
    exit code 4 and one line that names the variable, never its value. Nothing is sent and
    nothing falls back to a direct connection. `netconverter whoami` reports it instead.
  - `localhost`, `127.0.0.0/8` and `::1` are always reached directly.
  - `netconverter whoami` has a new `egress` object: the proxy's scheme, host and port,
    whether it has a user name and password, and the bundle path with its certificate count.
    The proxy user name and password themselves are never printed or logged.
  - `netconverter connect codex` forwards both variables to the bridge by name; run it again
    to add them to an existing Codex entry. Gemini CLI drops a proxy URL that holds a user
    name and password, and AI clients started outside your shell do not see its variables:
    the guide shows where to set them for those.
  - Limits: SOCKS proxies are refused; proxy authentication is Basic only (no NTLM or
    Kerberos); a symbolic link to the bundle is refused. On Windows, `netconverter update`
    prints a PowerShell block for you to run, and its `uv` step does not get these settings:
    set `HTTPS_PROXY` and `SSL_CERT_FILE` in that session (see the guide). Not yet checked on
    a real corporate proxy, a real TLS-inspection CA, an `https://` proxy or a Windows host.
- Release tooling (#150): the release workflow now refuses a changelog whose text would be
  left out of the release notes, and its GitHub Release step retries and completes a release
  that an earlier failed attempt left as a draft. Nothing changes in the installed client.
- Commands, MCP bridge tools and conversion results are otherwise unchanged from 0.8.11.

## 0.8.11 — 2026-12-17

- Dependencies: `httpx` 0.29.0 (was 0.28.1) and `pydantic` 2.14.4 (was 2.13.5). The pydantic
  update closes four medium-severity advisories: GHSA-gj4f-r7mf-jjxh, GHSA-955g-x97g-8mcp,
  GHSA-qpmf-fgh3-ff25 and GHSA-3r8g-cqwr-jr29. The client uses pydantic only to check
  diagram requests, and a review found none of the four reachable there. Update so that a
  dependency scan of your install reports none of them (#145, #146).
- [Verification status](docs/VERIFICATION.md) now has a section for 0.8.10: what was checked
  on that release, with the numbers, and what was not (#153). It had stopped at 0.7.3.
- Commands, MCP bridge tools and conversion results are unchanged from 0.8.10.

## 0.8.10 — 2026-12-16

- The MCP bridge now asks before `propose_operations` (stores a new decision revision) and
  `request_submission_review` (opens a portal review), as it already did for an upload and a
  queued conversion (#81). It asks with your assistant's form or, where the app cannot show
  forms, with the single-use `confirm_token` in the conversation. The question names the
  prescan, the base SHA-256 or the revision, and a preview of the changes with credential
  values removed. The preview lists the first 10 entries and says how many more there are.
  A `netconverter authorize` grant never covers these two tools. `--no-upload-confirm` still
  skips the question, and its help text now says so for guided writes.
- `apply_mapping_answers`, `propose_operations`, `request_submission_review` and an ordinary
  `submit_conversion` through the bridge now need an explicit `job_id` (#123). A call without
  one is refused before anything is asked or sent, also with `--no-upload-confirm`. The
  question shows that job id and, for mapping answers, a preview of the answers; it no longer
  says "the selected job" with a count. This closes a gap where selecting another job between
  the question and your yes could move the yes to that job. An assistant that relied on
  `select_job` for these four calls now gets `invalid_arguments` and must pass the id.
- The bridge's secret filter closes three shapes that could let a credential in a server
  result reach your assistant (#110). None needs a change on your side:
  - a header name followed by a fullwidth or other look-alike separator
    (`Authorization： Basic …`) now loses the whole credential, for `Authorization`,
    `Proxy-Authorization`, `Cookie` and `Set-Cookie`;
  - an invisible format character or a `\uXXXX` escape inside or before a credential name no
    longer hides its value;
  - JSON text the bridge cannot filter safely (a key repeated at any depth, nesting too deep
    to parse, a number the parser refuses) is replaced by a fixed "withheld" notice and is no
    longer returned as served.

  Text is matched as written and on a folded copy, and is otherwise returned unchanged. The
  0.8.9 text rules are kept as a floor beside the new ones, so text never shows a credential
  that 0.8.9 removed. Text the filter cannot settle in a few passes is replaced by a
  "withheld" notice. Checked over the NetConverter knowledge base and documentation text, no
  additional ordinary text is cut. Large results take longer to filter: about three times as
  long, at most about 12 seconds for one result at the 8 MiB limit. Not covered, as before:
  a credential after a bare word and a space with no `=` or `:` (`token VALUE`).
- The bridge and the license notice server no longer stop when an assistant sends a very
  deeply nested JSON line; they answer with a parse error and read the next message (#110).
- The locked development and release environment uses certifi 2026.11.20 (#135). A fresh
  `uv tool install` already resolved a current certifi.
- This file listed the NetConverter Terminal rename under "Unreleased" although it shipped in
  0.8.9; it is now under 0.8.9, and the release check refuses entries above the top version
  heading (#136).
- Qualification is unchanged from 0.8.9.

## 0.8.9 — 2026-12-10

- Setup, installers and updates now identify the client as NetConverter Terminal.
  The `netconverter` command and `netconverter-cli` package name stay the same (#2815).
- On Windows, the updater prints PowerShell commands to finish an upgrade after
  you close the CLI and its MCP bridges. The installer checks for busy executables
  before replacing an existing installation (#129).

## 0.8.8 — 2026-12-04

- The MCP bridge no longer starts a conversion, a job or an upload unasked when your AI
  assistant's app cannot show forms (#121). It sends nothing and returns
  `confirmation_required` (reason `client_has_no_forms`) with a single-use `confirm_token`,
  valid for 10 minutes, and the facts the form would show: the prescan, the decision
  revision, any decisions marked skipped and a target override for a conversion, or the
  file, its SHA-256 and the vendor pair for a one-shot convert. The assistant asks you in
  the conversation and repeats the call with the token only after your yes; one yes sends
  once. A form request that the app answers with an error is treated the same way. This
  guards against a silent or accidental start; it cannot stop an assistant that answers
  for you, because the bridge does not see the conversation.
- New `netconverter authorize`, typed by you in a terminal: a time-limited grant (30
  minutes by default, at most 120; 20 uses) that lets the bridge upload the files you list
  for a prescan (the default), validate or optimize without asking each time. A grant is
  bound to each file's SHA-256, the vendor pair, the job types, the workspace folder, the
  server, the credential and the exposure level; `--status` shows it and `--revoke` ends
  it. Every grant, use and revoke is recorded in `.netconverter/authorization-audit.jsonl`.
  A grant never covers a conversion: `submit_conversion` and a one-shot convert are asked
  every time, and the assistant cannot create or read a grant.
  Creating, using and revoking a grant take turns through a lock in `.netconverter`, so
  an upload in progress cannot bring back a revoked grant and two bridges never spend
  more uses than it has; changing the exposure level ends every grant made before the
  change, even if you change it back (#125).
- `submit_conversion` through the bridge now requires an explicit integer `revision`
  (0 to 10000; 0 is the generated decision document), and its question shows that
  revision and every decision marked skipped. An `acknowledge` list outside the server's
  bounds is refused before you are asked.
- `--no-upload-confirm` (`NETCONVERTER_MCP_UPLOAD_CONFIRM=0`) keeps its meaning: your
  assistant's own tool approval is the only question for uploads and queued conversions.
  A confirmation token for a remote tool or a terminal-key upload is now void after the
  exposure level changes, as full-API upload tokens already were.
- Workspace confinement and the exposure levels and their defaults are unchanged.
  Qualification is unchanged from 0.8.7.

## 0.8.7 — 2026-12-03

- A downloaded translated configuration is now saved with the extension of its format
  (#115): `<job_id>.translated.xml` for Palo Alto XML and Panorama, `<job_id>.translated.json`
  for Cisco FMC and other JSON output, and `<job_id>.translated.cfg` for other targets. This
  applies to `netconverter convert` and `download`, the full-screen terminal's `/download`
  and `/target`, and the MCP bridge's `download` tool.
- The extension comes from the file name the NetConverter service sends with the download,
  and only `xml`, `json`, `cfg`, `txt` or `set` is accepted. The service's file name is never
  used as a path. Against an older service, or for any answer that is not in exactly the
  expected form, the file is saved as `<job_id>.translated.txt`, as before. A file saved
  earlier as `.translated.txt` stays where it is; a new download is written next to it.
- Upload confirmation, workspace confinement and exposure levels and their defaults are
  unchanged. Qualification is unchanged from 0.8.6.

## 0.8.6 — 2026-12-02

- An upload through the MCP bridge no longer ends as "declined" when your assistant's app
  answers the confirmation form without showing it to you (#111). An accept that carries
  no confirmation box is now treated like a client that cannot show forms: nothing is
  sent, and the assistant asks you in the conversation, with a one-time token bound to
  that exact upload. An accept with the box unticked is still a decline. A declined or
  dismissed confirmation now says what to do if no dialog appeared: run the matching
  `netconverter convert`, `validate` or `optimize` command it gives in a terminal (every
  name in it is quoted for the shell), or start the bridge with `--no-upload-confirm`,
  which is your choice, not the assistant's.
- A file outside the workspace folder is refused with the reason `outside_workspace` and
  how to choose another folder. The folder's full path is given to the assistant only at
  exposure level `full`, as with file names. Each declined or refused upload adds one
  metadata line to `.netconverter/bridge.jsonl` (relative path, size, SHA-256 and the
  reason; never the file's text, and never a path outside the workspace).
- `netconverter connect` prints the workspace folder it binds your AI assistant to, and
  warns, without stopping, when that folder looks like a source checkout (#113). Below
  exposure level `full`, the bridge's instructions tell the assistant to ask you for a
  file's path instead of suggesting a file listing it cannot use.
- README: the manual setup creates and connects the same `~/migrations` folder the
  installer uses, explains that only the local bridge (not the hosted connector) uploads
  files from your disk, and says where downloaded results land.
- Upload confirmation, workspace confinement and exposure levels and their defaults are
  unchanged. Qualification is unchanged from 0.8.5.

## 0.8.5 — 2026-12-01

- Plain commands, the full-screen terminal and the MCP bridge now choose their
  credential by one rule (#99). With `NETCONVERTER_AUTH` unset the order is: an exported
  `NETCONVERTER_API_KEY`, then your sign-in on a trusted host, then the key in the
  credential store. Before this release plain commands used a stored key before the
  sign-in while the bridge preferred the sign-in, so a job submitted from the terminal
  could belong to a different account than the one an assistant read through the bridge.
  `NETCONVERTER_AUTH=key` keeps the old command behaviour. When a second credential is
  present but unused, the command prints one line on stderr naming the one in use, and
  `netconverter whoami` reports `credential.commands`, `credential.bridge` and
  `credential.unused`; it never prints a key, a key prefix or a token.
- `submit_conversion` through the bridge no longer treats an empty or `null` `draft_id` or
  `approval_ref` as a portal approval receipt (#82). Assistants that fill optional fields
  with `null` now reach the ordinary confirmed submission path. A real handle sent
  without the rest of its receipt is still refused.
- The bridge redacts more credential shapes in tool results before they reach the
  assistant, without relying on the server having redacted them first (#51): generic
  field names such as `key`, `token`, `credential`, `authorization` and `cookie`; names
  ending in `token` other than paging and confirmation handles; a value labelled with a
  credential name in a name/value pair; look-alike spellings of those names; the rest of
  an `Authorization` or `Cookie` header line; `name=value` and quoted `"name": "value"`
  text under a credential name; JSON carried inside a string; and upstream error text.
  Every top-level result field is filtered, not only the content. Identifier text such
  as `Missing key: ike-gw-1` or `password_policy: strict` stays readable.
- The bridge `download` tool refuses the workspace state folder (`.netconverter`) under
  any letter case and through `..` or a symbolic link. On a case-insensitive file system
  (macOS, Windows) another spelling was accepted before.
- The full-screen terminal no longer polls a remembered job that the signed-in account
  cannot see (#89). A job submitted under another account, for example from a synced
  folder, is shown once with a next step and is not checked again; a not-found answer on
  a remembered job stops after the first reply and keeps the entry. Remembered jobs now
  record an opaque account digest; older session files still load.
- `netconverter connect` for Claude Code, Codex and OpenClaw updates an existing
  NetConverter entry instead of failing with "already exists"; other servers and
  settings are kept. It writes through a symbolic link to the real configuration file
  and refuses a read-only one with a clear message (#84).
- The terminal accepts the vendor codes and roles the server lists in its capabilities,
  so a newly supported vendor works without a terminal upgrade (#78).
- Qualification is unchanged from 0.8.4.

## 0.8.4 — 2026-11-30

- Stop naming internal server paths in the job-options and job-summary documentation
  that ships in the wheel (#96). The packaged docstrings now refer to the NetConverter
  server's public job API and CI output rules. The release also adds a wheel check so
  those internal paths cannot return.
- Public documentation no longer carries maintainer-only release steps or private
  repository names; those stay in the private source. Qualification is unchanged
  from 0.8.3.

## 0.8.3 — 2026-11-24

- Restore Terminal MCP access to the hosted MOP, artifact list, run diff, flow proof,
  rule explanation and uploaded-source list when the authenticated server offers them
  (#80, #86). MOP, artifact lists and run diffs also follow the server's strict view;
  flow proofs, rule explanations and uploaded-source names require full exposure.
- Confirm `start_job`, `start_prescan` and `rerun_job` with the existing queue approval
  flow, preserving exact-argument single-use tokens and server idempotency keys. These
  tools require full exposure and server advertisement. A rerun requires an explicit
  job ID and retry key so approval cannot follow a changed session selection or
  accidentally duplicate an ambiguous retry. Sign-in or workspace privacy changes
  while a confirmation is open cancel that approval. Server admission and prescan
  approval requirements remain authoritative.
- Send an ordinary `submit_conversion` retry key down the confirmed submission path
  instead of mistaking it for a portal approval receipt (#82). A draft ID or approval
  reference still requires a complete receipt, and a server approval requirement
  remains authoritative.
- `netconverter connect claude-code` updates an existing user-scoped entry in place,
  keeps unrelated servers and settings, and leaves a backup of the previous file (#84).
- Qualification: installed macOS bridge workflows were exercised against the live
  service; on Windows 11 the installed bridge start, sign-in and tool catalog were
  checked. Native Windows end-to-end and each assistant's own workflow keep their
  separate acceptance scopes.

## 0.8.1 — 2026-11-23

- Accept `cisco_nxos_switch` as a conversion target, so the Juniper switch → Cisco NX-OS preview paths (`juniper_junos_switch` and `juniper_set_switch`) the server lists in `netconverter capabilities` submit from the CLI and the local MCP bridge instead of being refused before upload (#78). NX-OS is a target only: it is refused as a source before any file is read or sent, and `--vendor` names the valid source codes when given a target-only code. Ambiguous codes without a router or switch identity stay refused; upload confirmation and workspace confinement are unchanged. The path is a server preview; this release adds no platform qualification.
- `netconverter update` checks the installed version after `uv tool upgrade` and no longer reports success when the old version is still installed; when uv kept an exact version pin it prints the pinned install command to run (#77).

## 0.8.0 — 2026-11-20

- Report the guided mapping tools actually advertised in masked sessions instead of claiming that none exist. Preserve strict filtering and tenant write permissions (#73).
- Explain credential-store recovery for the running operating system; macOS guidance no longer prescribes Linux D-Bus settings. No credential access or privacy policy changes.
- Document arbitrary customer folders and the distinct interactive Terminal, local stdio bridge and hosted MCP workflows.

- Prepare evidence workbooks through bounded resumable exports. Full API conversion downloads preserve verified primary-file receipts when a workbook is pending or fails, and resume only the named workbook. Verify its server hash, type and size (maximum 50 MiB); never fall back to an expensive synchronous export or replace existing files. Requires matching server support. Installed macOS stdio qualification verified configuration/report downloads and resumable workbook completion.

- Discover local configuration paths with the metadata-only `list_workspace_files` MCP tool on POSIX at the human-selected full exposure level. Pages stay within the selected workspace, exclude hidden state and unsafe links, and refuse stale or changing listings. Windows enumeration remains unavailable; known-path submission is unchanged. Clarify hosted versus local ChatGPT/Codex connections.
- Explain typed account-storage quota refusals with safe byte counts and storage-management guidance. Unknown server errors remain scrubbed; no automatic retry or file removal occurs. Requires the matching server error contract; live qualification remains pending.
- Negotiate configurable direct-file upload limits and upload file references without sending source content through the assistant. Scoped manager ZIP bundles remain standard conversion-only; guided bundles are not supported yet.
- Preserve ambiguous submissions in a confined journal; retry only the identical request through the server idempotency contract.
- Forward an exact server-approved guided submission receipt without a second bridge queue prompt. Initial upload authorization and human server review remain separate.
- Download explicitly requested YAML/NCIR as verified files; keep bodies out of model responses and preserve existing output files during races and failures.
- Confine source snapshots and artifact writes on POSIX and Windows; reject private state, unsafe links and changing source paths.
- Extend secret filtering to nested credential values and mapping keys while retaining opaque workflow identifiers.
- Serialize login/refresh/logout updates across processes and preserve newer login generations. Restart older terminal/MCP processes after upgrading; they do not participate in the new credential transaction protocol.
- Use the canonical public download repository `valeronlabs/netconverter-terminal`.
- Qualified with installed macOS stdio transport, saved live artifact receipts, Linux client CI and Windows boundary CI. Native Windows end-to-end and every hosted assistant workflow remain separate acceptance scopes; this release does not claim device or traffic validation.

## Unreleased

- Proxy the hosted `why_needs_review` tool: the ranked
  readiness checks that hold a job, each with a count, up to five scrubbed items, the remediation
  and the evidence section. Listed at every exposure level (strict view, like `get_evidence`) when
  the server offers it; on an older server a call says it needs a newer NetConverter server
  (`server_upgrade_required`) instead of `unknown_tool`.

## 0.7.3 — 2026-11-03

- Recover an expired Clerk sign-in in the running MCP bridge after a separate `netconverter login --clerk`, without restarting the assistant.
- Keep REST and remote MCP on the same credential, clear previous-login session/view/confirmation caches, and preserve a newer login when an older refresh or logout finishes.
- Refuse rejected credentials left behind by a failed store deletion; preserve bounded refresh and trusted-host restrictions.

## 0.7.2 — 2026-11-02

- Validation downloads include canonical NCIR, receipt JSON, TXT, PDF and XLSX from the governed export API, alongside the summary JSON.
- Verify server content hashes before atomic workspace writes. Authorization and integrity failures remain explicit; only missing artifacts use the historical fallback.
- Preserve the existing governed diagram discovery, downloads and native previews.

## 0.7.1 — 2026-11-02

- Proxy governed `get_diagram` discovery for selected jobs in full and strict views.
- `download` accepts an artifact request recipe for SVG, PNG, PDF, draw.io or JSON.
  It uses a fixed authenticated endpoint, checks the expected SHA-256 before an
  atomic write, preserves earlier document revisions, and respects strict view.
- Explicit `preview_diagram` returns a verified PNG as native MCP image content for
  IDE chat. Streaming, byte and canvas bounds apply; masked/selected force strict
  view and none refuses previews. Automatic summaries and downloads remain metadata only.
- Availability requires the matching server release; live two-client and public
  package qualification remain separate from synthetic bridge tests.

## 0.7.0 — 2026-11-02

- New: guided migration from your AI assistant.
  `submit_file(..., job_type="prescan")` uploads the file and stops at a `psc_` prescan
  (`target_vendor` optional); the result names the next steps. The bridge now proxies
  `list_operations`, `get_decision_document`, `validate_decision_document`,
  `propose_operations` and `submit_conversion` (the one remote `submit_*` it allows: a prescan
  id and a revision, no configuration text). They need exposure level `full`; the two write
  tools appear only where the server enables them for the tenant, and the server gates and
  audits each call. `submit_conversion` asks for confirmation like an upload. Also proxied at
  `full`: `set_view_level` (it can only lower the server's view for the session).
- New: `account` reports `guided_migration` (the guided tools this session lists, or the fix
  when the level hides them), and the remote `get_account` carries the same note below `full`.
- Fix (#37): assistants that advertise forms but decline without showing them (ChatGPT, Claude
  Code) no longer block every upload. A decline within 1.5 s returns `confirmation_required`
  with a single-use `confirm_token` for that exact call: the assistant asks you in the
  conversation and retries with it; no more forms are sent in that session. Declines now carry
  `reason` (`user_declined`, `form_dismissed`, `client_declined_form`). New
  `netconverter mcp --no-upload-confirm` / `NETCONVERTER_MCP_UPLOAD_CONFIRM=0` turns the forms
  off and relies on the assistant's own tool approval.

## 0.6.0 — 2026-10-30

- Guided drafts retain the server-advertised ASA target format (Palo Alto SET,
  standalone XML, or Panorama). Preparation refuses targets absent from the
  credential's current capabilities before reading a source file, and rejects a
  response that substitutes another target. Server rollout qualification still
  controls availability.

## 0.5.0 — 2026-10-29

**Upgrade note.** Each folder now has an exposure level for AI assistants, default
`masked`, and it is the ceiling: `--full` / `NETCONVERTER_MCP_VIEW=full` widen the view
only after `netconverter privacy level full` (confirmed in a terminal); `--strict` means
masked. `connect` no longer writes `--strict`; run `netconverter connect <client>` again
to drop it.

- New: guided mapping from your AI assistant. The bridge offers the server's
  `get_mapping_questions`, `validate_mapping` and `apply_mapping_answers`: decision-only
  questions (zones, interfaces, conversion options) where every configuration name is a
  token, answers checked before anything changes, and a new conversion queued only after
  you confirm it in the assistant's own dialog. Not available at level `none`.
- New: `netconverter privacy level none|masked|selected|full` and `privacy status`.
  Raising a level needs a confirmation typed in a terminal; every change is audited in
  `.netconverter/privacy-audit.jsonl`; no MCP tool can change it. The bridge sends the
  level on every request and filters every result to it; secrets (PSKs, SNMP communities,
  hashes, passwords) are removed at every level.
- New: `netconverter privacy apply --client claude-code|cursor|gemini|codex|openclaw`
  keeps an assistant's own file tools out of the folder (diff, yes, `.bak`, idempotent;
  codex and openclaw print the settings).
- New: headless sign-in survives a reboot. Where no OS keyring is reachable (SSH,
  containers), the sign-in and stored keys go to a passphrase-encrypted file (AES-256-GCM,
  scrypt, mode 0600). Choose it with `login --store file` or
  `NETCONVERTER_CREDENTIAL_STORE`; the passphrase comes from
  `NETCONVERTER_CREDENTIAL_PASSPHRASE` or `…_PASSPHRASE_FILE`. `login` and `whoami` name
  the store; the threat model is in docs/PRIVACY.md. Adds the `cryptography` dependency.
- App: on the full API, `/convert` offers the Advanced and Zone mapping screens after the
  target, sent as a YAML v2 document.
- Bridge: `outputSchema` for every local tool; MCP prompts `guided-migration` and
  `mapping-review`; `submit_file` asks for upload confirmation in the assistant's own
  dialog when it supports elicitation (a decline sends nothing).
- `connect gemini` writes an `env` block so Gemini no longer strips the NetConverter
  variables, and says to trust the folder; `connect codex` forwards them with `env_vars`.
  New `connect devin` (Devin Desktop, formerly Windsurf; `windsurf` is kept for the legacy
  Cascade agent). Claude Desktop on Linux gets the manual Edit Config step.
- docs/connect/compatibility.md: each client's config path and format, checked against
  vendor docs on 2026-10-29.

## 0.4.4 — 2026-10-29

**License change.** From 0.4.4 the client is licensed by ValeronLabs LLC for use with
your NetConverter account only; it may not be redistributed or modified (see LICENSE).
Versions up to 0.4.3 were MIT licensed. On first run the client shows the license and
asks you to type `accept`; scripts and containers use `netconverter license accept --yes`
or `NETCONVERTER_ACCEPT_LICENSE=1`. Until it is accepted, `netconverter mcp` answers every
tool call with how to accept it.

**Upgrade note.** `netconverter mcp` now serves the strict view by default; add `--full`
(or set `NETCONVERTER_MCP_VIEW=full`) if you relied on the wider view. `connect` writes
`--strict` for every assistant. Errors now go to stderr with distinct exit codes.

- New: `netconverter walkthrough` and `/walkthrough`, a short guided tour of jobs, privacy
  and AI integrations.
- New: `netconverter license` (`show`, `accept`, `status`).
- `connect` leaves one NetConverter server per assistant: it removes older bridge entries
  and direct `api.netconverter.ai` entries (which NetConverter now refuses) from Cursor,
  Claude Desktop, Gemini CLI, Windsurf and LM Studio, keeping every other server.
- New: `netconverter connect openclaw` (with `--remove`).
- convert / validate / optimize / resume print a short plain summary (verdict ready /
  needs review / blocked, counts, first findings, next command); `--json` gives the raw
  response and `--all` lists every finding. The app's job card shows a scorecard.
- `netconverter query unparsed_lines` (app: `/unparsed_lines`) lists unparsed lines.
- Job options are checked against a typed allowlist before upload; unknown keys and
  request fields are refused by name. Guided conversion settings reach the full API as a
  YAML v2 document instead of being silently ignored.
- `job_status` and `wait_for_job` report the job stage.
- Ctrl-C prints "Cancelled. Nothing was saved." and exits 130. Errors give the specific
  reason (file, `--options`, the server's reason); exit codes 2 usage, 3 sign-in, 4 input,
  5 server (docs/COMMANDS.md). A 403 says what your credential is missing.
- A locked system keyring is reported after 5 s instead of hanging
  (`NETCONVERTER_KEYRING_TIMEOUT_S`); one signed-out message everywhere.
- Help text for every command and option, "Did you mean …?" for typos, valid vendor
  codes when `--vendor` is missing, `--to` only on `convert`.
- App: `/refresh` (`/allowance` still works), the /help footer, `/ls` titles use `~/`.
- `update --check` prints a plain line (`--json` for JSON); one-shot JSON keeps "→".
- Auto-detect: Cisco switches no longer read as ArubaOS; IOS-XE switch vs router from the
  content; NX-OS and SRX reported as unsupported.
- Bridge: clearer options-size refusal, `account` reports a signed-out status, and
  signing in works without restarting the bridge.

- **Candidate multi-device project adapters (development preview).** New `project`
  commands and capability-gated guided MCP tools use generated server schemas,
  explicit frozen device revisions and complete link proposals. Bounded evidence
  preserves missing decisions and staleness, verifies snapshot/evidence hashes,
  and never grants project approval or execution. Server opt-in and deployment,
  target/runtime qualification and real desktop acceptance remain required.

- **Typed migration proposals (development preview).** A generated server catalog
  describes interface/zone mappings, source scope and explicit policy options.
  CLI and guided MCP validate complete batches and require a matching server
  catalog before submission. Bounded, paginated interface context separates observed
  source fields from desired mappings and reports incomplete decision requirements.
  Routing redesign remains planned; these additions
  do not establish production, Windows or desktop-client qualification.

- **Guided draft client foundation (development preview).** `draft` commands and
  `mcp --guided` use explicit revisions, direct local YAML transfer and independent
  human approval references. Every operation requires a fresh versioned server
  capability; unsupported servers refuse before upload. Guided mode refuses legacy
  submission. This is not production/server qualification; Windows secure file IO
  remains pending. Guided job status/wait and generated-artifact downloads bind the
  job, draft revision and manifest; bounded streams verify length and SHA-256 before
  saving without overwriting. See [contract](docs/guided-workflows.md).

- **`whoami` never shows an organization's raw id (#685).** An organization with no name
  and no slug is listed as `(unnamed organization)` instead of its `org_…` id. The active
  organization and its membership entry are the same organization and show once, with the
  name if either entry carries one.

## 0.4.3 — 2026-10-23

- **Move between folders in the terminal app.** `/ls [FOLDER]` (or `/dir`) lists files and
  folders with sizes, folders first, hidden files left out; it never reads file contents.
  `/cd FOLDER` makes another folder the workspace (`~`, `..`, relative or absolute) and
  loads that folder's own remembered jobs; a missing or read-only folder is refused and
  nothing changes. `/pwd` shows the current folder. These are typed commands only: the
  model cannot choose them, and the MCP bridge keeps the `--workspace` it was started with.

## 0.4.2 — 2026-10-23

- **Running from a read-only folder no longer crashes.** Started from `/` (or any folder
  you can't write) without `--workspace`, the CLI uses `~/migrations`, the folder the
  installer creates, and says so on stderr. Before, first-run setup tried to create
  `/.netconverter` and stopped with `OSError: Read-only file system`. An explicit
  `--workspace` that can't be written is a one-line error. `login --key` from such a
  folder still stores the key and skips remembering the server there.
- **`mcp --strict` requests and verifies the server's strict view (#15).** The bridge sends
  `X-NetConverter-View: strict` on every remote request (the server may only lower the
  grant's view) and reads the view in force from `get_account`; `account` now reports
  `view_mode` and `strict_enforced_by` (`server`/`client`) next to the `strict_mode` flag.
  Until the server applies the strict view for the account, the bridge enforces it locally:
  `get_evidence section=unparsed_lines`, `get_job_brief focus=target` and any `fetch` that is
  not `kb:<doc_id>` are refused before any network call, every IPv4/IPv6 address or prefix in
  a remote result is masked as `<ip>`/`<cidr>`, and one stderr line says so. Names inside
  summaries are tokenised only by the server's strict view.
- **Linux: the bridge finds the keyring when the assistant hides the D-Bus bus (#17).**
  Codex, Cursor CLI and OpenClaw start MCP servers without `DBUS_SESSION_BUS_ADDRESS`, so
  the Clerk sign-in in the Secret Service was invisible and every tool said "not signed
  in". The client now points at `$XDG_RUNTIME_DIR/bus`, then `/run/user/<uid>/bus`, before
  keyring picks its backend. When no OS keyring is reachable, tool errors and the
  `netconverter mcp` startup line say `keyring_unreachable` and name the fix (set the bus
  address or `NETCONVERTER_API_KEY` in the assistant's MCP env) instead of "sign in".
- **One credential per `netconverter mcp` process (#16).** The bridge honours
  `NETCONVERTER_AUTH` (`NETCONVERTER_MCP_AUTH` still overrides it for `mcp` alone). In
  `auto` mode a Clerk sign-in is preferred and used for both the REST API and the remote
  tools; an API key from `NETCONVERTER_API_KEY` or the credential store is used only when
  chosen (`--auth key`) or when there is no sign-in, never for one surface while the
  sign-in serves the other. A startup line on stderr names the credential in use and the
  one left unused; `account` reports it as `credential_source`.
- **Refused requests show the server's reason (#22).** `APIError` now reads the External
  API's `error.message` (an older server's string `detail` too) and prints it, so
  `validate --vendor auto` says `unknown source_vendor 'auto'; valid: [...]` instead of a
  bare HTTP 422; MCP tool errors carry the same reason. `validate`/`analyze`/`optimize`/
  `convert` also check `--vendor` against the server's capabilities before uploading and
  list the valid source codes (there is no `auto`; detection lives in the guided flow).
- **`wait_for_job` fits a 60 s client tool timeout (#18).** The default `timeout_s` is 45
  (was 300; max still 600). A job still running when the wait ends comes back with
  `timed_out: true` and `next: "still running; call wait_for_job again …"` instead of the
  call being cut off by Codex or OpenClaw mid-job. Pass a larger `timeout_s` explicitly when
  the client allows a longer wait.

## 0.4.1 — 2026-10-22

- **First-run setup honours the Clerk sign-in (#6).** `NETCONVERTER_API_KEY` in the
  environment no longer skips the sign-in choice and is never copied into the OS keyring.
  `whoami` reports `api_key_stored` for the keyring only and adds `api_key_in_environment`.
- **Sign-in errors show Clerk's full reason.** The OAuth error description was cut at
  200 characters, hiding the cause sentence (e.g. a missing `device_code` grant, #684).
- **`whoami` shows one label per organization** (name, else slug) instead of the raw `org_...` id.

## 0.4.0 — 2026-10-21

- **On PyPI as `netconverter-cli`.** `uv tool install --python 3.12 netconverter-cli`
  installs the CLI; each tagged release is published from GitHub Actions with PyPI
  trusted publishing, and the wheel plus `SHA256SUMS` stay on the GitHub Release.
- **One-line installers.** `curl -LsSf https://netconverter.ai/install.sh | sh`
  (macOS/Linux) and `irm https://netconverter.ai/install.ps1 | iex` (Windows) install uv
  if needed and the CLI from PyPI (or the latest release wheel after its SHA-256 check
  when PyPI is unreachable), sign you in, create `~/migrations` and run
  `connect --all`. `--yes` for IT/MDM, `--no-connect`, `--workspace PATH`. Safe to run
  again. Sources: `scripts/install.sh`, `scripts/install.ps1`.
- **`netconverter update` follows the install.** A copy uv installed from PyPI is
  upgraded with `uv tool upgrade netconverter-cli`; a copy installed from a wheel keeps
  the verified-wheel path.
- **`netconverter --version`.**

## 0.3.2 — 2026-10-21

- **Safer Claude Code read rule.** `connect claude-code` no longer offers the
  `Read(//<folder>/**)` deny rule when the workspace is your home folder (or contains
  it): there it would stop Claude Code reading every project. Use a dedicated folder
  such as `~/migrations`.
- **`connect --all` skips optional extras** such as that rule; run
  `netconverter connect claude-code` on its own to review it.
- **Getting access guide** for new users and administrators: `docs/connect/getting-access.md`.

## 0.3.1 — 2026-10-21

- **More assistants.** `netconverter connect gemini` (Gemini CLI), `windsurf` and
  `lmstudio` merge the bridge into each client's MCP config, keeping every other key
  and a `.bak`, like `claude-desktop`.
- **ChatGPT and claude.ai.** `netconverter connect chatgpt` / `claude-ai` print the
  steps to add NetConverter's hosted MCP as a custom connector. Those apps cannot start
  a local program, so they read jobs, results and the knowledge base but do not submit
  files; nothing on the computer is changed.
- **`netconverter connect --all`** connects every local assistant found on this
  computer that is not connected yet, one prompt each (`--yes` for all). The list view
  now marks connected (●), found (○ found on this computer) and remote (↗) clients.

## 0.3.0 — 2026-10-20

- **Remote tool allowlist.** The bridge proxies a NetConverter MCP tool only when it
  is on the client's allowlist: the read tools the server advertises today plus the
  new `get_account`. A tool the server adds later, or any `submit_*` tool, is not
  offered to your AI until a client release lists it.
- **Strict mode.** `netconverter mcp --strict` (or `NETCONVERTER_MCP_STRICT=1`)
  proxies only the strict-view set: `list_jobs`, `select_job`, `get_account`, `search`,
  `fetch`, `kb_search`, `kb_explain`, `vendor_capability_lookup`, `get_job_brief`,
  `get_evidence`, `get_report`, whatever the server advertises. When your account is
  in the server's strict view mode, names in results arrive as `<name:…>` tokens.
- **New bridge tools.** `account` (tier, job types, rate limit, daily quota, auth kind,
  client version, `update_available`; no tokens or e-mail addresses) and
  `wait_for_job(job_id, timeout_s ≤ 600)`, which polls with backoff and returns the
  `job_status` summary plus `waited_s` and `timed_out`. It sends MCP progress
  notifications when the assistant asks for them. `job_status` also reports the job's
  stage and percentage when the server sends them. `submit_file` accepts
  `job_type: "analyze"` as an alias of validate.
- **`netconverter connect claude-desktop`** merges the bridge into Claude Desktop's
  `claude_desktop_config.json` (macOS and Windows), after showing a diff, with a `.bak`.
- **Claude Code read rule.** After `connect claude-code`, the CLI and the app offer
  (default yes) to add `Read(//<folder>/**)` to `permissions.deny` in
  `~/.claude/settings.json`, so Claude Code works on the folder's configurations
  through the bridge instead of reading them itself. See [privacy](docs/PRIVACY.md).
- **`netconverter update`** installs the latest GitHub release after verifying its
  SHA-256 against the release's `SHA256SUMS` (`--check` only reports, `--yes` skips
  the prompt). Interactive commands show a one-line notice at most once a day when
  a newer release exists; `NETCONVERTER_NO_UPDATE_CHECK=1` turns it off.

## 0.2.2 — 2026-10-19

- **Validate and optimize downloads keep the result.** `download` (bridge and app)
  saved only an empty `report.json` for these jobs; it now saves
  `<job>.validation.json` or `<job>.optimization.json` from the job's result, plus the
  evidence workbook when the server has one. An unfinished job answers
  `job_not_completed` instead of writing an empty file. Conversion downloads are unchanged.

## 0.2.1 — 2026-10-19

- **Your sign-in just works.** After `netconverter login --clerk`, plain commands
  (`capabilities`, `jobs`, `validate`, `convert`, …) and the app use it with no
  `NETCONVERTER_AUTH` variable; 0.2.0 prompted for an API key. A stored key is
  still used first, the sign-in only ever goes to a trusted NetConverter host, and
  `NETCONVERTER_AUTH=key|clerk` forces one. With neither, the command says how to
  connect instead of prompting.
- **First-run setup offers sign-in.** Plain `netconverter` in a new folder uses an
  existing sign-in, or asks: sign in with your NetConverter account (browser) or
  paste an API key. A workspace's `connection.json` still never chooses the credential.

## 0.2.0 — 2026-10-19

**NetConverter CLI.** The package is now `netconverter-cli` (the command is still
`netconverter`). Run `uv tool uninstall netconverter-terminal` before installing;
saved keys, sign-ins and workspace state carry over.

- **Every vendor the server supports.** Full-API keys and Clerk sign-ins use the
  External API: menus come from `GET /capabilities` (vendors, source → target paths,
  job types, limits), so firewalls, routers and switches all work and new server
  vendors need no client release. Terminal Quick pilot keys keep ASA → Palo Alto
  and are labelled as such.
- **`/validate` and `/optimize`** alongside `/convert`; the file's vendor is
  suggested from a local look at its first lines.
- **Redesigned app.** One-row header (server, bridge, model, allowance), cards with
  verdict badges, a bordered choice panel with a `▸` cursor and 1–9 jump keys, a
  bordered prompt, one status line with a spinner and progress bar, a contextual
  footer, readable labels instead of raw codes, and no wrapped review tables at 80 columns.
- **Your AI, visible.** `netconverter connect claude-code|cursor|vscode|codex` (or
  `/connect`) wires the bridge after showing the change. The bridge records metadata-only
  activity, shown live in the app and in `/activity`.
- **Bridge fixes.** Submissions send `technology` from the vendor code (router and
  switch jobs were labelled firewall). Validate/optimize work as soon as the server
  advertises them in `/me` (server change shipped alongside). Downloads add the
  evidence workbook.
- `netconverter capabilities`; `validate`/`convert --vendor … --to …` in plain mode.
  `login` and `setup` accept full-API keys (0.1.x checked only the pilot profile).

## 0.1.6 — 2026-10-18

- `netconverter login --clerk`: sign in with your NetConverter account (OAuth 2.1
  PKCE through clerk.netconverter.ai). `--device` for machines without a browser.
  Tokens live only in the OS credential store and refresh automatically.
  `netconverter whoami` and `netconverter logout` added. Key login is unchanged.
- `netconverter mcp`: a local MCP server for Claude Code, Cursor, VS Code and Codex.
  Your AI passes file paths; the client uploads the configuration directly to
  NetConverter, so the configuration never goes through the model. Tools:
  `submit_file`, `job_status`, `download`, plus the remote read-only NetConverter
  tools (evidence, NAT, flows, knowledge base).
- Your sign-in is only ever sent to api.netconverter.ai (or hosts you trust with
  `NETCONVERTER_TRUSTED_HOSTS`); a workspace file cannot redirect it.

## 0.1.5 — 2026-10-01

- Display server-authorized unlimited allowances as Unlimited in the status line
  and `/allowance`. This client update does not grant or change server entitlements.

## 0.1.4 — 2026-10-01

- Skip `evidence.json` and `pipeline-evidence.json` in automatic downloads and
  `/download`. Keep converted configs, YAML, reports and TXT/XLSX evidence.
- Existing local artifacts are not deleted. Follow-up query JSON/TXT is unchanged.

## 0.1.3 — 2026-10-01

- Replace modal forms, dropdowns and oversized buttons with compact inline
  keyboard questions: arrow keys choose, Enter continues, Esc cancels a choice.
- Disable mouse capture so normal terminal text selection works.
- `/convert` starts with an ASA source, then asks separately for Palo Alto output,
  server-supported options, cleanup and optional advanced overrides. Show the
  review before explicit job submission; uploads are separately confirmed.
- `/open`, `/analyze` and `/model` use the same inline flow. Keep keys masked and
  out of conversation history, preserve model connections on failed retries.
- A selected Palo Alto source now leads `/convert` to ASA file selection instead
  of leaving the user at a source-format validation error.
- Preserve server job status, warnings, downloads, privacy and no-clobber behavior.

## 0.1.2 — 2026-10-01

- Implement the approved NETCONVERTER.ai terminal design: compact welcome commands,
  persistent prompt/status, workspace file browser, readable jobs and local artifacts.
- File browser actions upload the selected config and open explicit conversion
  choices or submit analysis. ASA-only migration and the 50,000-byte limit remain.
- Replace raw JSON help and generic errors with readable commands and next steps.
- Add `/model` with hidden key entry, a synthetic compatibility probe, and retry
  without replacing a working model on failure. Setup distinguishes provider
  authentication, permissions, model access, quota, rate limits, and connectivity.
- Detect keys accidentally entered in the server URL field and reprompt.
- Display server progress/verdicts and hash-verified local downloads. Failed
  downloads remain retryable; existing outputs and source configurations survive.
- Responsive interaction coverage at 126×41 and 80×24; expanded negative tests.

Model protocol tests use mocks. The reported customer OpenAI connection failure
still needs live retesting with the customer's chosen API model. This release
does not add archive encryption, job cancellation, or a runtime guarantee.

## 0.1.1 — 2026-10-01

First public pilot client release under the MIT license.

- NetConverter branding and guided ASA → Palo Alto SET/XML/Panorama conversion.
- Production HTTPS setup, separate server/model credentials, and OS credential storage.
- Optional Anthropic, OpenAI, Gemini, and Ollama operation adapters.
- Analysis, optimization findings, structured policy questions, and revision selection.
- Server job IDs, resumable sessions, and verified artifacts beside the source.
- Customer installation, settings, privacy, troubleshooting, and uninstall guides.

This public repository begins with a reviewed client snapshot. Private development
history and server implementation are not included. See verification notes for
remaining acceptance work.
