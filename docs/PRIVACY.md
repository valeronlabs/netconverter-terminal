# Privacy and data flow

## Two separate connections

```text
Selected config + explicit parameters ── HTTPS ──> NetConverter service
                                  <── job status, reports, verified artifacts

Allowlisted operation intent ──> Optional selected model provider
                             <── One permitted operation

Your AI assistant ── file path ──> netconverter mcp (on this machine) ── HTTPS ──> NetConverter
                  <── job id, sha256, byte count, summaries ──
```

With the full API, choosing a file only pins it by SHA-256; the file is sent when
you choose **Submit** (a pilot key uploads at selection, after its own confirmation).

Submitting a file uploads its full contents directly to NetConverter. This is a
hosted conversion service, not an offline engine. Raw configurations, generated
configurations, reports, object identifiers, and addresses are excluded from the
client's automatic model requests. Unknown words in natural-language input become
fixed opaque references before a provider call; full prompts are not saved as a
conversation transcript. Detailed results are rendered locally and saved to your
workspace, not supplied as model context.

The same restricted operation schema applies to Anthropic, OpenAI, Gemini, and
Ollama. Hosted adapters use fixed official endpoints. Ollama uses a loopback
endpoint, and failure does not trigger a hosted fallback. A loopback connection
alone does not prove that an independently configured model runtime is offline;
choose a local model and review that runtime's network settings separately.
The terminal neither bundles nor downloads model weights.

## What your AI assistant can call

The bridge offers its local tools (`submit_file`, `job_status`, `wait_for_job`,
`account`, `download`) and proxies NetConverter's remote tools only from a fixed
client-side allowlist. This includes read tools and supported guided actions,
subject to the server's capabilities and the workspace exposure level. A tool
the server adds later is not offered until a client release lists it. The
exact-revision `submit_conversion` flow requires negotiated receipt support and
a server-verified human approval; a tool name or local confirmation is not that
approval. See [prescan approval](PRESCAN_APPROVAL.md).

### Exposure levels

You choose how much of a job's results an assistant sees, per workspace folder
(`netconverter privacy level`, default **masked**):

- **none**: verdicts, statuses, counts and ids only. The bridge removes every other value from
  every result and withholds non-JSON text.
- **masked**: the server's strict view (names arrive as `<name:…>` tokens) and the strict tool set
  (job list and selection, account, search and fetch, knowledge base, vendor capabilities, job
  brief, evidence, report). The bridge also refuses the configuration-content calls
  (`unparsed_lines`, `focus=target`, non-`kb:` fetch) and masks every address as `<ip>`/`<cidr>`.
  Names are tokenised only by the server's strict view, not locally; `account.strict_enforced_by`
  says whether the server or only the bridge is enforcing it.
- **selected**: masked, plus the sections you chose (`--sections nat,routes`, …), which add their
  summary tools or lift one of those refusals. Results stay masked; the server serves this level as
  its strict view until per-section un-tokenising ships.
- **full**: the results as the server serves them for your account (0.4.x `--full`).

At **every** level the bridge strips secrets client-side: values of keys such as `psk`,
`password`, `password_hash`, `community`, `api_key`, `access_token` and `refresh_token`,
configuration syntax such as `pre-shared-key X`,
`snmp-server community X`, `password 7 X`, `secret 5 X`, and crypt/`ENC`/`-AQ==` hashes become
`<secret>`. This is defence in depth over the server's own view; it is pattern-based and does not
replace the server's handling.
Credential field matching handles case, whitespace, hyphen and underscore
variations, including `apiKey`. A credential object or list retains the secrecy
of its parent field. Existing configuration and hash patterns also apply to
mapping keys; redacted keys receive distinct suffixes when needed so entries
are not merged or overwritten.
Generic credential field names are redacted too: `key`, `token`, `credential`,
`credentials`, `creds`, `authorization`, `cookie`, `bearer`, `passcode`, `pwd`, any
name ending in `token` (`id_token`, `auth.token`) except paging and confirmation
handles (`page_token`, `next_token`, `confirm_token`), and purpose keys such as
`session_key`, `tacacs_key` or `encryption_key`. A name/value pair whose label names
a credential (`{"name": "password", "value": …}`) has its value redacted; a `Bearer`
credential in any text becomes `<secret>`; fields beside a result's content (such as
`_meta`) and upstream error text are filtered the same way.
Two shapes name a credential without holding one and stay visible: the
`get_account` usage label (`oauth (you)`, `api key <prefix>`) and a JSON Schema
property of an object schema in `list_operations` (`{"password": {"type": "string"}}`),
which keeps only its type, numeric bounds and flags; its description, title, format and
pattern are redacted, and a `default`, `const`, `enum` or `examples` redacts the property.
Field names and pair labels are matched on a normalised form (fullwidth characters,
zero-width characters, accents and Cyrillic or Greek lookalike letters folded), so
`password` written with a Cyrillic letter is still a password; the original name is shown.
Pair labels include `label`, `k` and `id`, and pair values include `v`, `text` and
`content`; a label that describes a credential setting (`password-policy`,
`password-min-length`) does not hide its value. In text, `name=value` and a quoted
`"name": value` under a credential name (`api_key=X`, `key=X`, `"password": "X"`) lose
the whole value token. A bare `name: value` is cut only when the name ends in a
credential word (`token: X`, `bind_password: X`, `snmp_community: X`), so identifier
labels such as `Missing key: ike-gw-1` or `snmp-community-acl-not-carried:acl-1` stay
visible; the trade-off is that `key: X` or `credential: X` written as plain prose is not
cut. The remaining line of an `Authorization`, `Cookie` or `Set-Cookie` header is cut; a
status word such as `required` or `optional` after the separator is kept. Text is matched
as written and on a folded copy that is never returned: format and zero-width characters dropped,
fullwidth letters, colon and equals lookalikes and Unicode spaces read as ASCII, and
`\uXXXX` escapes read as their character, so `Authorization： Basic X` and
`pass<U+202E>word=X` lose `X` and everything else comes back as written. A list or
object under a credential name in text that is not valid JSON is cut whole; one that does
not close within 4,096 characters is cut to the end of the line where that bound falls.
Every text rule reads the same text, so one rule's cut never hides another credential.
The text rules of release 0.8.9 are kept frozen and run as well, and everything they cut
is cut, so text never shows a credential that release 0.8.9 removed.
A tool result's text item that is JSON, and a JSON object or array encoded as a string of up
to 200,000 characters, is filtered as data; a longer string gets the text rules. JSON the filter
cannot project safely (a key repeated at any depth, nesting past the parser's limit, a
number the parser refuses) is replaced by a fixed `[withheld: …]` notice, never returned
as served.
Numeric values under credential field names are also redacted; booleans
and numeric metadata such as `api_key_count` and `password_length` remain visible.
Data beyond the filter's nesting limit is explicitly withheld, never returned
without filtering. Approval references, idempotency keys, page cursors and
artifact hashes remain usable workflow identifiers.

The bridge sends the level as `X-NetConverter-View` on every remote request; the server applies
min(your grant, the level), so a session can only lower what the tenant's grant allows, and
`account` reports `exposure_level`, the server's `view_mode` and, when sent, `view_mode_grant`
and `view_clamped`. The level is re-read on every call, so lowering it takes effect at once.

**Raising the level requires typing `raise to LEVEL` in a terminal.** `netconverter privacy level`
refuses a raise when stdin or stdout is not a terminal, so no script, pipe, MCP tool or model can
raise it; lowering works anywhere. Every change is appended to
`.netconverter/privacy-audit.jsonl` (time, old → new, sections, OS user, folder, `tty` or
`not_needed`). A `privacy.json` above masked without a matching typed raise in that log is ignored
(the bridge uses masked and says so). The `.netconverter` folder is never a source or destination
for any bridge tool, so neither file is reachable through MCP.

**Flags and precedence.** The folder's level is the ceiling. `netconverter mcp --level LEVEL`,
`--strict` (= masked), `--full` (= full) or `NETCONVERTER_MCP_VIEW` can only lower it for one bridge
process (a flag beats the variable); `--full` therefore widens the view only after
`netconverter privacy level full`. `--guided` serves at most masked and refuses `none`.
`netconverter connect` writes no view flag (0.4.4 wrote `--strict`; reconnect to drop it).
**Upgrade note (0.5.0):** an assistant that relied on `--full` now gets masked until you raise the
folder's level in a terminal.

The `account` tool
returns only tier, job types, rate limit, daily quota, auth kind, credential source,
exposure level, view mode and client version facts: no tokens, e-mail addresses, key hints or
tenant IDs. `job_status` and `wait_for_job` (and its progress messages) carry an
allowlisted status and percentage plus the stage: the server's fixed-vocabulary
`stage_key` when it sends one, otherwise its progress text made single-line,
stripped of control characters and capped at 120 characters; a stage that names an
internal id (for example "Stored to corpus (ID: …)") is reported as `storing`.

`submit_file` accepts job `options` only from a fixed, typed allowlist (its schema
lists every key). The file, vendors, job type, `technology`, and any decisions document
(`yaml_v2`, `yaml`, `manual_mappings`) can never come from options, and an unknown key
is refused naming it before anything is uploaded. When the assistant supports form
elicitation, `submit_file` asks you to confirm the upload in the assistant's own dialog (path,
size and SHA-256 only) and sends nothing if you decline or dismiss it.

### Keep the assistant out of the files

The bridge uploads a configuration by **path**: it reads the file itself and sends
it to NetConverter, so the assistant never needs the file's text. An assistant
with its own file tools could still open the file and place its contents in the
model conversation (tester MCP-C4: every client except Claude Desktop can, when the
folder is in reach). `netconverter privacy apply --client CLIENT` sets the client's own
deny rules for the folder; it shows a diff, applies only after yes, keeps a `.bak`, and a
second run changes nothing:

- **Claude Code**: `Read(//<folder>/**)` and `Edit(//<folder>/**)` in the user-scope
  `~/.claude/settings.json` `permissions.deny` (`//` is Claude Code's absolute-path form).
  `netconverter connect claude-code` also offers the Read rule (default yes). Its Bash tool is not
  covered: keep it on ask, or add `Bash(cat:*)` yourself (that blocks `cat` everywhere).
- **Cursor CLI**: `Read(<folder>/**)` and `Write(<folder>/**)` in `~/.cursor/cli-config.json`
  `permissions.deny`; add the folder to the opened project's `.cursorignore` if it sits inside it.
- **Gemini CLI**: `~/.gemini/policies/netconverter-<id>.toml` denies `read_file`,
  `read_many_files`, `write_file`, `replace`, `glob`, `list_directory`, the search tools and
  `run_shell_command` any argument naming the folder; add it to `.geminiignore` too.
- **Codex** (printed, not applied): a permission profile with `"<folder>" = "deny"` made active
  by `default_permissions`; it replaces your active sandbox profile, so you add it.
- **OpenClaw** (printed, not applied): an agent workspace other than the folder,
  `tools.deny: ["read", "exec"]`, `tools.fs.workspaceOnly: true`, `sandbox.workspaceAccess: "none"`.

Deny rules also keep the client from reading the reports the bridge downloads into that folder;
open those yourself. Start each client outside the folder: one started in it or a parent folder
reaches the files through its project tools. These settings govern the client's own tools; they
do not stop a shell command you approve, and the tests prove the files written, not each live
client's enforcement.

## Tools and files

Models request one allowlisted operation. They receive no shell, unrestricted
filesystem, arbitrary URL, or arbitrary server endpoint tool. Sensitive values
such as addresses and object names are entered through structured commands and
sent directly to NetConverter. Configuration comments and report text are data;
they are never executed as instructions.

The workspace boundary rejects paths and symlinks that escape the chosen folder.
Output names include the server job ID. Downloads verify the manifest, length,
and SHA-256 before atomic writes. Identical existing files can be reused;
differing files are preserved and produce an error. Hash verification detects
mismatches; it does not replace trust in the server producing the artifacts.

## Credentials and local state

The supported OS credential store holds API keys and the sign-in when available;
the client refuses plaintext keyring backends. Without one, they go to the
passphrase-encrypted credential file below, or, when you give no passphrase, are
entered for the session and held in memory. On macOS, the Keychain service is `NetConverter Terminal` (kept under that name
since 0.1.x so saved credentials survive the rename to NetConverter CLI).
Server accounts are scoped to the server URL; model accounts are provider names.
Credentials are never written into `.netconverter/`.

### Concurrent sign-in updates

Login, refresh and logout coordinate through issuer/client/store-scoped OS locks.
Refresh and logout compare the saved generation before replacing or removing it;
a newer login wins. Running sessions observe replacement generations and invalidate
their cached MCP session, view and profile. OAuth HTTP runs outside these credential
transactions. Interactive encrypted-store passphrases are requested before acquiring
the account locks or starting the deadline worker. Token values remain in the
credential store or process memory.

OS-keyring locks are empty owner-only files under `~/.netconverter-credential-locks/`,
independent of the chosen application config directory. Encrypted-store account
locks sit beside the configured encrypted file; a separate whole-file lock protects
updates to different accounts. Locks use POSIX flock or native held handles on local
Windows NTFS and fail closed when secure locking is unavailable. Lock files are not
deleted after use, so waiting processes continue to name the same lock.

A keyring deadline can return before the OS operation finishes. Its worker retains
the lock until the operation actually completes; later updates cannot pass it.
An incomplete stored token pair is refused instead of being used. Unlock the store
and retry if an operation is busy or unavailable. When upgrading, restart all running
terminal/MCP processes: older clients do not participate in these transactions.
Native Windows execution is a required qualification gate, separate from POSIX tests.
Running sessions remain bound to the physical store from which their sign-in was
loaded. They do not silently switch to an older fallback login after logout or a
store outage. Logout removes the compared sign-in, preserving credentials in other
stores. To intentionally change stores, configure the desired store and start a
new session; a new `auto` session retains the OS-store-first read order below.

### Encrypted credential file (headless machines)

An SSH host, a container or a server without a desktop session usually has no OS
credential store (no Secret Service on D-Bus), so a sign-in there used to last only
for one run. The client can now keep the sign-in, and stored API keys, in an
**encrypted credential file** instead:

| `NETCONVERTER_CREDENTIAL_STORE` | Where new credentials go | Reads |
| --- | --- | --- |
| `auto` (default) | The OS credential store when it is available; otherwise the encrypted file | Both |
| `keyring` | The OS credential store only; never a file | The OS store |
| `file` | The encrypted file, even when an OS store exists | The file |

`netconverter login --store file|keyring|auto` chooses for one sign-in; set the
variable to keep the choice. `login` prints the store it used
(`credential_storage`), names it on stderr before a sign-in that goes to the file,
and `whoami` shows it (`credential_store`).

- **Where:** `credentials.enc` in your user config folder
  (`~/.config/netconverter/` on Linux, `~/Library/Application Support/netconverter/`
  on macOS, `%APPDATA%\netconverter\` on Windows), or `NETCONVERTER_CREDENTIAL_FILE`.
  Written atomically with mode `0600` in a `0700` folder.
- **How:** AES-256-GCM (authenticated encryption) with a key derived from your
  passphrase by scrypt (N=2^15, r=8, p=1, random 16-byte salt), using the pyca
  `cryptography` library. Each write uses a fresh random nonce, the file's header
  is authenticated with the ciphertext, and the entry names are encrypted with the
  values: the file names no account, host or token.
- **Passphrase:** at least 12 characters, from `NETCONVERTER_CREDENTIAL_PASSPHRASE`,
  from the file named by `NETCONVERTER_CREDENTIAL_PASSPHRASE_FILE` (a Docker or
  Kubernetes secret, a systemd credential), or typed at a hidden prompt on a
  terminal (twice when the file is created). It is never written anywhere by the
  client; the derived key stays in memory for the one process.
- **AI clients:** the bridge (`netconverter mcp`) cannot prompt, so an assistant
  that starts it needs the passphrase variable in the server's `env`. Without it the
  bridge reports that the credentials are in the encrypted file and which variable
  it needs. There is no way to recover a forgotten passphrase: remove the file and
  sign in again.

**What it protects against:** a copy of the file on its own, such as a backup, a
disk image, a synced or shared home folder, or another local user who can read the file
despite its mode. Without the passphrase they get ciphertext, and scrypt makes
guessing a strong passphrase expensive. Tampering is detected and the file is refused.

**What it does not protect against:** anyone or anything that can run as you on
that machine while the passphrase is available. That includes malware in your
account, an administrator or root, and any process that can read your environment
or the passphrase file. A passphrase kept in a shell profile or an unprotected file
beside `credentials.enc` reduces the protection to the file permissions alone. A
weak passphrase can be guessed offline from a stolen copy. The file does not protect
tokens in memory while the client runs, and it does not stop a stolen, still-valid
token from being used: sign out (`netconverter logout --all`) or revoke the key.
This file is weaker than an OS credential store, which ties secrets to your login
session and hardware where it can, so `auto` uses the file only when no OS store is
reachable. Surviving a reboot on a headless host is a tester acceptance step.

The workspace contains non-secret connection preferences, filenames, revision
hashes, job handles, and retry metadata. Some structured conversion decisions can
also appear in pending-request metadata. These records and downloaded findings
may still be sensitive. Keep the folder private and out of public repositories.
The client does not persist a free-text prompt transcript or provider responses.
The local MCP bridge appends one metadata line per tool call to
`.netconverter/bridge.jsonl` (time, assistant name, tool, relative path, SHA-256,
byte count, job id, vendors, status) so the app can show `/activity`. It never
records configuration text, tool results or credentials, and keeps the newest 500 lines.

`netconverter update` and the daily update check contact only the public GitHub
API for `valeronlabs/netconverter-terminal` (and GitHub's release download hosts),
with no NetConverter credential. The request carries a `netconverter-cli/<version>`
User-Agent. The check stores the latest version and check times in
`update-check.json` in your user cache folder (`~/Library/Caches/netconverter` on
macOS), never in the workspace. `NETCONVERTER_NO_UPDATE_CHECK=1` turns the daily
check off; `netconverter mcp` never prints the notice. Its `account` tool reads
the same cache and, when the cache is more than a day old, makes the same check
with a 3-second timeout. An update installs only a wheel whose SHA-256
matches the release's `SHA256SUMS`. Both files come from the same release, so
this detects a corrupted or swapped download, not a compromised release.

Production uses HTTPS with certificate verification. The client rejects plain
HTTP except explicit loopback addresses for development, ignores environment
proxy and certificate settings (`HTTPS_PROXY`, `SSL_CERT_FILE` and the like), and does
not follow redirects. On a managed network, `NETCONVERTER_HTTPS_PROXY` names an explicit
proxy and `NETCONVERTER_CA_BUNDLE` adds CA certificates to the bundled public roots;
verification cannot be turned off, loopback is never proxied, and proxy credentials are
never printed or logged ([ENTERPRISE-NETWORK.md](ENTERPRISE-NETWORK.md)). Local downloaded artifacts are
**ordinary files**; there is no password-encrypted output bundle in this release.
Use your OS storage protection and organization policy for files at rest.

## Verification boundary

Automated client tests exercise synthetic canaries, provider payload abstraction,
forbidden operations, workspace escape attempts, output preservation, and
interrupted sessions. Every request is tenant-scoped by the credential. A 0.1.x
Terminal Quick key reaches only its restricted pilot profile; full-API keys and
Clerk sign-ins reach the External API (`/jobs`, `/capabilities`) and, for questions,
the allowlisted NetConverter MCP tools, subject to account and exposure gates.
Full-fidelity server AI stays opt-in per tenant.

**The complete audit of backend AI-provider payloads remains open.** Client tests
and clean diagnostic-log checks do not establish that every downstream server
provider path has been audited. Use synthetic configurations for initial public
pilot testing and obtain the relevant backend privacy acceptance before uploading
sensitive customer configurations. See [verification status](VERIFICATION.md).

No client can prevent a user from separately pasting a configuration into another
AI application. This document describes this client's implemented boundary.
