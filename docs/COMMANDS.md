# Command and settings reference

Run `netconverter` in a configuration folder for the app.
`netconverter --help` lists plain CLI commands. Global options go **before** the
subcommand:

```sh
netconverter --workspace /path/to/configs run
netconverter --server https://api.netconverter.ai/external/v1 login
netconverter --provider ollama --model YOUR_INSTALLED_MODEL model-test
```

## App and plain mode

`netconverter` (or `netconverter run`) opens the app in the current folder.
`netconverter plain` opens a line prompt without the full-screen interface; give
commands their arguments there (`/open "edge.cfg" fortinet`).

| Command | Purpose |
| --- | --- |
| `/convert` | File → vendor → target → review → submit |
| `/validate` (`/analyze`) | Readiness, findings and parse gaps for a configuration |
| `/optimize` | Cleanup and optimization findings |
| `/open` | Choose a configuration without submitting |
| `/ls [FOLDER]` · `/dir` · `/cd FOLDER` · `/pwd` | List files (names and sizes) · work in another folder (`~`, `..`, relative or absolute; each folder keeps its own jobs) · show the current folder |
| `/jobs` · `/resume JOB_ID` · `/status` | List jobs · follow one · refresh the active job |
| `/download` | Save the active job's outputs beside its source, hash-verified |
| `/target` | Save the generated configuration and select it for `/validate` |
| `/nat` `/policy` `/routes` `/interfaces` `/unused_objects` | Summaries from the active job |
| `/dependencies {"object_name":"NAME"}` | Object dependency chain |
| `/flow {"source_ip":…,"destination_ip":…,"protocol":"tcp","destination_port":80}` | Which rule decides a flow |
| `/activity` · `/connect` | What your AI did through the bridge · wire an assistant |
| `/model` | Optional in-app model for plain-language questions |
| `/refresh` (`/allowance`) | Reconnect and reload capabilities and limits |
| `/help` · `/clear` · `/home` | Commands · clear · start card |

Questions need a completed job: use `/resume` first. Selecting another file or
`/target` clears the active job. Results are saved as JSON and TXT beside the source.

## Credentials and profiles

| Credential | Reaches | Vendors |
| --- | --- | --- |
| `netconverter login --clerk` (NetConverter account) | External API + NetConverter MCP | Everything `netconverter capabilities` lists |
| `netconverter login` with an `nck_…` API or trial key | External API (+ MCP when the key has `mcp:tools`) | Same; trial keys have trial limits |
| A 0.1.x Terminal Quick key | The pilot profile only | ASA → Palo Alto SET/XML/Panorama, 50,000 bytes |

The app shows the profile in the header and in `/refresh`.

Where a sign-in or key is kept: the OS credential store when one is available, otherwise
an encrypted credential file (headless machines, containers). `netconverter login --store
file` (or `keyring`, `auto`) chooses for that sign-in, for example `netconverter login
--device --store file` on an SSH host; `NETCONVERTER_CREDENTIAL_STORE=auto|keyring|file`
keeps the choice. The file needs a passphrase of at least 12 characters:
`NETCONVERTER_CREDENTIAL_PASSPHRASE`, `NETCONVERTER_CREDENTIAL_PASSPHRASE_FILE` (a path to a
file holding it), or a hidden prompt on a terminal. `NETCONVERTER_CREDENTIAL_FILE` moves the
file. `login` and `whoami` print the store in use. An AI client that starts `netconverter
mcp` must pass the passphrase variable in the server's `env`. Encryption details and the
threat model: [PRIVACY.md](PRIVACY.md#encrypted-credential-file-headless-machines).

### Which credential is used

Plain commands, the app and `netconverter mcp` follow one order (#99), so a job submitted
with `netconverter convert` is visible to your AI client and the other way round:

| `NETCONVERTER_AUTH` | Credential used |
| --- | --- |
| `clerk` | Your sign-in (`login --clerk`), only on a trusted NetConverter host |
| `key` | The API key: `NETCONVERTER_API_KEY` if exported, else the key in the credential store |
| unset (auto) | 1. `NETCONVERTER_API_KEY` exported in this environment; 2. your sign-in, on a trusted host; 3. the key in the credential store |

An exported `NETCONVERTER_API_KEY` counts as your choice: a script or CI job that exports
a key keeps that key's account even on a machine that is also signed in. When the other
kind of credential is present but not used, the command prints one line on stderr naming
the one in use (stdout and `--json` output are unchanged). `netconverter whoami` reports
`credential.commands` and `credential.bridge` (the same unless `NETCONVERTER_MCP_AUTH` or
an untrusted MCP URL differs), and `credential.unused` names a stored key or sign-in that
is present but ignored; it never prints a key, a key prefix or a token. `egress` shows the
effective network path: `{"mode": "direct"}`, or the proxy as scheme, host and port with
`proxy_source` (`NETCONVERTER_HTTPS_PROXY`) and `proxy_auth` (true/false, never the user name
or password), and an extra CA bundle as `ca_bundle` with `ca_certificates`; an invalid setting
shows `{"mode": "invalid", "error": ...}` and every networked command refuses until it is fixed
([ENTERPRISE-NETWORK.md](ENTERPRISE-NETWORK.md)). Until 0.8.4, plain
commands used a stored key before the sign-in; `NETCONVERTER_AUTH=key` keeps that.

## Conversion settings

Full API: choose the target; the server applies its defaults for everything else.
Pilot keys must also answer the Palo Alto settings the pilot API requires:

| Field | Meaning |
| --- | --- |
| `target_vendor` | A target from `netconverter capabilities` (e.g. `palo_alto_xml`, `fortinet`, `juniper_junos_router`) |
| `panos_target_version`, `routing_engine`, `pipeline_mode` | Pilot keys: PAN-OS version, `vr`/`lr`, `like_for_like`/`ai_recommended` |
| `panorama_device_group`, `panorama_template` | Pilot keys, Panorama target |
| `remove_unused_objects`, `enable_appid`, `app_id_implementation`, `add_security_profiles`, `log_all_rules`, `implicit_deny`, `default_profile_group`, `zone_mapping` | Pilot keys: optional overrides of the mode preset |

On the full API (`convert --options '{…}'`) the same settings are honoured too: the client
sends them as a YAML v2 decisions document (`zone_mapping`, `options`, `pa_target`,
`output_platform`), because the server ignores unknown body keys. `panos_target_version`,
`routing_engine` and `default_profile_group` apply to Palo Alto targets, the Panorama scope to
`palo_alto_panorama`, and `pipeline_mode` to pilot keys only; such a setting elsewhere, any
unknown key, or a request field (`source_config`, vendors, `technology`, `job_type`,
`manual_mappings`) is refused before anything is uploaded, naming it. The full API also accepts
`selected_device_groups`, `file_name`, `optimization_options` (optimize) and a whole `yaml_v2`.

In the app, `/convert` on the full API asks **Conversion settings** after the target: *Use
NetConverter's defaults* sends no decisions; *Customize* walks the same screens a pilot key
gets (Panorama scope for a Panorama target, unused-object cleanup, App-ID, profiles, logging,
explicit deny, a profile group for Palo Alto targets, and the zone mapping), each with a
server-default choice, and the review's Submit sends them as the YAML v2 document above.

### YAML v2 decisions (`yaml_v2`)

A conversion can carry a YAML v2 decisions document (zone mappings, interface
mappings and the other sections `GET /capabilities` lists under `schemas.yaml_v2`).
Pass it in `--options` as `"yaml_v2"`, either as YAML text or as a JSON object;
it applies to `convert` only, and the server checks it strictly (a typo'd section or
broken YAML is refused with its line and column, exit code 4). The limit is 1 MiB.

```sh
# YAML text from a file (jq builds the JSON string safely)
netconverter convert edge.cfg --vendor fortinet --to palo_alto_xml \
  --options "$(jq -Rs '{yaml_v2: .}' decisions.yaml)"
# or inline, as an object
netconverter convert edge.cfg --vendor fortinet --to palo_alto_xml \
  --options '{"yaml_v2": {"zone_mappings": {"inside": "Trust"}}}'
```

The MCP bridge's `submit_file` does not take `yaml_v2`: a decisions document is yours to
author and review, so it goes in through the terminal command above, never through the AI
conversation. Bridge `options` are the typed settings listed earlier, up to 16,000
characters of JSON.

## Plain CLI

These exit without polling. `convert`, `validate` / `analyze`, `optimize` and `resume` print a
short plain summary (verdict ready / needs review / blocked and why, counts, the first findings,
the next command); `--json` prints the raw API response instead and `--all` lists every finding.
The other commands print JSON.

```sh
netconverter capabilities
netconverter validate edge-fw.conf --vendor fortinet
netconverter convert edge-fw.conf --vendor fortinet --to palo_alto_xml
netconverter convert core.cfg --vendor cisco_ios_xe_router --to juniper_junos_router
netconverter jobs
netconverter resume JOB_ID
netconverter download
netconverter query nat
netconverter query unparsed_lines         # the configuration lines NetConverter could not parse
netconverter query flow --arguments '{"source_ip":"192.0.2.10","destination_ip":"198.51.100.10","protocol":"tcp","destination_port":80}'
netconverter connect                     # list assistants and whether they are connected
netconverter connect cursor --print      # show the change only
netconverter connect claude-desktop      # merge into claude_desktop_config.json (macOS, Windows)
netconverter connect --all               # every assistant found on this computer, one prompt each
netconverter connect chatgpt             # ChatGPT / claude.ai: prints remote-connector setup steps
netconverter mcp --workspace ~/migrations   # what an assistant runs; not for interactive use
netconverter mcp --level none --workspace ~/migrations   # lower this folder's level for one bridge
netconverter mcp --no-upload-confirm --workspace ~/migrations   # no confirmation forms (ChatGPT, Claude Code)
netconverter privacy status              # this folder's exposure level, what each level shows, recent changes
netconverter privacy level none          # verdicts and counts only (lowering needs no confirmation)
netconverter privacy level full          # raising asks you to type "raise to full" in a terminal
netconverter privacy level selected --sections nat,routes   # masked plus chosen sections
netconverter privacy apply --client claude-code   # deny the client's own file tools this folder (diff, then yes)
netconverter authorize --file edge.cfg --source cisco_asa --target palo_alto_xml   # skip the upload ask for a prescan of this exact file (type "authorize 1 file"); a conversion is always asked
netconverter authorize --status          # this folder's active grants: files, sha256, pair, uses left, expiry
netconverter authorize --revoke          # end every grant now; the bridge asks again from its next call
netconverter update --check              # is a newer release published? (--json for JSON)
netconverter update                      # verify and install it with uv, after a prompt
netconverter update --yes                # same, without the prompt
```

`netconverter update` leaves the installation in place on Windows and returns 1
when an upgrade is available. Close NetConverter terminals and assistants using
the MCP bridge, then run the printed PowerShell commands to upgrade and verify the
installed version. This also applies to `--yes`. For a release-wheel install, keep
the verified wheel in the cache while uv's receipt refers to it.

`connect` writes `netconverter mcp --workspace <folder>` with no view flag (0.4.4 wrote `--strict`): the
folder's exposure level decides what the assistant sees. Run `connect` again to drop an old `--strict`,
which would hold the assistant at masked after you raise the level.

The example `~/migrations` is an installer default, not a required folder.
`netconverter --workspace "/absolute/customer folder" run` opens the interactive
app; `netconverter mcp --workspace "/absolute/customer folder"` is the separate
stdio bridge an assistant launches. The latter does not create a public HTTP
endpoint or let hosted ChatGPT read your disk. `connect` pins the selected folder;
reconfigure and reconnect the assistant when intentionally changing that folder.
See [the three working modes](../QUICK_START.md#choose-how-you-want-to-work).

### Exposure levels (`privacy`)

`netconverter privacy level LEVEL` sets what assistants connected to this folder may see; the
setting lives in `.netconverter/privacy.json` and every change is appended to
`.netconverter/privacy-audit.jsonl` (time, old → new, sections, user, folder, how it was confirmed).

| Level | The assistant gets |
| --- | --- |
| `none` | Verdicts, statuses, counts and ids only; every other value is removed and non-JSON text is withheld |
| `masked` (default) | The server's strict view (names as `<name:…>` tokens); addresses masked as `<ip>`/`<cidr>` by the bridge too; the strict tool set |
| `selected` | `masked`, plus the sections chosen with `--sections`: `interfaces`, `routes`, `policy`, `nat`, `vpn`, `objects`, `management`, `translation` (their summary tools), `unparsed_lines` (`get_evidence section=unparsed_lines`), `target` (`get_job_brief focus=target`, `get_target_config`), `reports` (`fetch` of job ids). Results stay masked; the server serves this level as strict until per-section un-tokenising ships |
| `full` | Results as the server serves them for your account (the 0.4.x `--full` view) |

Secrets (pre-shared keys, SNMP communities, password hashes, passwords) are removed from every
result at every level. Lowering works from scripts. Raising (a higher level, or adding a section)
needs the phrase `raise to LEVEL` typed in a terminal; from a pipe, a script or the MCP bridge it is
refused (exit 1). No MCP tool can read or change the level or its audit log.

**Precedence.** (1) The folder's level is the most any bridge for the folder serves. (2) `mcp --level
LEVEL` (alias `--view`), `--strict` (= masked) or `--full` (= full), else `NETCONVERTER_MCP_VIEW`, can
only lower it for that process; a flag beats the variable, and asking for more prints how to raise
the folder's level. (3) `--guided` serves at most masked and refuses `none`. (4) The bridge sends the
result as `X-NetConverter-View` on every request and the server applies min(your grant, level):
`none`/`masked`/`selected` as its strict view, `full` as its default view. Lowering the folder's
level takes effect on a running bridge's next call; a raise needs the assistant to list tools again.

### Scoped upload authorization (`authorize`)

`netconverter authorize --file PATH [--file PATH ...] --source CODE --target CODE [--job-types
prescan,validate,optimize] [--minutes N]` lets the assistant connected to this folder upload exactly
those files for the listed analysis job types without a confirmation form or a `confirm_token` for
each upload (aws#2194). It shows each file's path, size and sha256, the vendor pair, the job types
(default `prescan`; `analyze` means `validate`), the exposure level, the server and the expiry
(default 30 minutes, at most 120; at most 20 uses), and needs the phrase `authorize N file(s)`
typed in a terminal; from a pipe, a script or an assistant's shell without a terminal it is
refused (exit 2). The check is that stdin and stdout are a terminal, not proof that a person typed:
a shell tool that provides a pseudo-terminal (an editor's agent terminal, `script`, `expect`)
passes it, and the phrase is shown in the prompt, so an assistant with such a shell could create a
grant itself, exactly as it could raise `privacy level`. Such an assistant can already run
`netconverter` itself, so the grant adds nothing to it; keep assistants' own shell tools out of the
folder. The grant is bound to this folder, the server, the credential the bridge uses by default
(`netconverter mcp` with no `--auth`) and the folder's exposure setting at that moment.

**What a grant covers.** `submit_file` of a listed file when its current sha256 (recomputed from the
bytes the bridge uploads), its path, the vendor pair and the job type (`prescan`, `validate` or
`optimize`) all match. Each covered upload spends one use and appends a `use` line to the audit log.
That holds whether the assistant shows forms or has none (#121). With `--no-upload-confirm` nothing is
asked, so no use is spent.

**What a grant never covers.** A conversion, decisions and skipped decisions (owner decision
2026-12-03). `--job-types convert` is refused, and a grant file that lists `convert` is not a grant.
Every conversion is asked once, grant or no grant, by the bridge's form or by the in-conversation
`confirm_token` (see [Confirmation by client](#confirmation-by-client)). Only with
`--no-upload-confirm` is the assistant's own tool approval the only question, as for uploads:

- `submit_conversion` shows the job id, the target vendor when the call overrides it, the decision
  revision and the decisions marked skipped: the `acknowledge` keys and their count, or that none
  are skipped. The revision must be given: a call without an explicit integer `revision` (0-10000;
  0 is the generated document) is refused with `invalid_arguments` before anything is asked or
  sent, and the refusal tells the assistant to read the current revision with
  `get_decision_document`. The prescan job id must be given too, letters, digits, `_` and `-`
  only, or the call is refused the same way (#123). The bridge refuses an `acknowledge` outside the server's bounds (a list of at most 50 keys
  of 1-120 characters) before asking, so every key can be shown.
- `submit_file` with job type `convert` shows the file, its full sha256 and the vendor pair.

The single-use `confirm_token` handed out when the client cannot show the form is bound to every
argument of that call: a token issued for one revision, one `acknowledge` list, one file content or
one pair is refused for another. `propose_operations` and `request_submission_review` are asked
too (terminal #81), grant or no grant; the conversion question still shows the revision and the
skipped decisions. Job options the assistant passes to a covered upload are not part of the grant.

Everything else is asked exactly as before: another file, changed bytes, another pair or job type,
`rerun_job`, `apply_mapping_answers`, `start_job`, `start_prescan`, `propose_operations`,
`request_submission_review`, and every upload after the grant
expires, runs out of uses or is revoked. An exposure change (`privacy level` to another level or
other sections) ends every grant typed before it, used or not, in every bridge and after a restart,
even when the level is later changed back; `privacy level` naming the level already in force changes
nothing (#125). A sign-in change that a running bridge sees (another account, a sign-out, a sign-in
again, or a refreshed browser sign-in) ends the grants that bridge has already used, until it
restarts; a grant is only honoured under the credential it was typed under (#126). A server
`approval_required` refusal, the server approval-receipt path and a form you decline are never
overridden. `--no-upload-confirm` and the `confirm_token` path are unchanged; neither creates a
grant, and no MCP tool or argument can create, extend or read one.

Grants live in `.netconverter/authorizations.json` (owner-only, replaced atomically, at most 64 kB).
Create, each use and revoke run one at a time per folder, also across bridge processes: each holds
`.netconverter/authorizations.lock` from its read to its last write (#125), so a use in progress
cannot bring back a revoked grant and concurrent uploads never spend more uses than the grant has.
A use that cannot take the lock within 2 seconds is asked as without a grant; `authorize` and
`--revoke` wait up to 5 seconds, then refuse and change nothing.
Every read, write and unlink is anchored to the state folder opened without following links: a
symbolic link anywhere on the way, a folder not owned by you or writable by others, or a grant or
audit file that is a link refuses the command and counts as no grant in the bridge; create, each use and
revoke are appended to `.netconverter/authorization-audit.jsonl` (ids, paths, sha256, vendors,
counts; never file content or credentials). `--status` lists active grants; `--revoke` removes them
and works from scripts. macOS and Linux only for now; on Windows the bridge asks as before.

**Residual risk.** The grant file has no MAC: an assistant that has its own shell with write access
to the folder could forge one, the same exposure `privacy.json` has. Keep assistants' own file and
shell tools out of the folder (`privacy apply`). Keyring-bound signing is the planned follow-up.

`privacy apply --client CLIENT` keeps the client's own file tools out of the folder, so a
configuration reaches the model only through the bridge: `claude-code` (`Read(//<folder>/**)` and
`Edit(//<folder>/**)` in `~/.claude/settings.json`), `cursor` (`Read(<folder>/**)` and
`Write(<folder>/**)` in `~/.cursor/cli-config.json`), `gemini` (a deny policy for its file and shell
tools in `~/.gemini/policies/netconverter-<id>.toml`). Each shows a diff, applies after `y` (or
`--yes`), keeps a `.bak` and changes nothing on a second run; `--print` only shows it. `codex`
(a permission profile with `"<folder>" = "deny"`) and `openclaw` (`tools.deny`,
`tools.fs.workspaceOnly`, `sandbox.workspaceAccess`) print the settings to add yourself, because
they change the client's active profile or policy. Start every client outside the folder: one started
in it or a parent can reach the files through its project tools.

`connect` targets: `claude-code` (through `claude mcp add`, user scope; then offers
a `Read(//<folder>/**)` deny rule in `~/.claude/settings.json`, default yes),
`claude-desktop`, `cursor`, `vscode` (this folder's `.vscode/mcp.json`), `codex` (with
`env_vars` forwarding the NetConverter variables), `gemini` (Gemini CLI,
`~/.gemini/settings.json`, with an `env` block of `$NAME` references because Gemini strips
variables named like KEY/AUTH/CREDENTIAL; trust the folder in Gemini or no MCP server
starts), `devin` (Devin Desktop, formerly Windsurf, and Devin CLI:
`~/.config/devin/mcp_config.json`), `windsurf` (legacy Cascade,
`~/.codeium/windsurf/mcp_config.json`) and `lmstudio` (`~/.lmstudio/mcp.json`). Paths and
formats per vendor docs: [connect/compatibility.md](connect/compatibility.md).
`chatgpt` and `claude-ai` only reach remote MCP servers, so `connect` prints the steps
to add NetConverter's hosted MCP (`https://api.netconverter.ai/mcp/v1`) in that app and
changes nothing locally; those apps read jobs, results and the knowledge base but cannot
submit files. `--all` connects every local assistant whose config folder exists and that
is not connected yet. `--print` shows every change without writing; `--yes` applies all of them.

`update` reads the latest release of `valeronlabs/netconverter-terminal` from the
public GitHub API, downloads the wheel and `SHA256SUMS` to a temporary folder,
installs only when the SHA-256 matches, and runs `uv tool install --force <wheel>`.
Without `uv` on PATH it prints the steps instead and exits 1.
Interactive commands (not `mcp`, and only when stderr is a terminal) check at most
once a day in the background, with a 3-second timeout, and print a one-line notice
on stderr on a later run when a newer release exists. The check never fails or
delays a command; its result is cached in your user cache folder.

## MCP bridge tools

| Tool | Returns |
| --- | --- |
| `submit_file(path, source_vendor, target_vendor?, job_type?, options?, confirm_token?)` | `job_id`, `status`, `sha256`, `bytes`. `job_type`: `convert`, `validate`, `optimize`, `prescan`, or `analyze` (= validate). `prescan` starts a guided migration: the job stops at a `psc_` prescan for your decisions (`target_vendor` optional; only `file_name` as an option) and the result adds `job_type`, `next_steps` and `guided_tools` (see Guided migration below). `confirm_token` only after a `confirmation_required` error. `options` keys (typed; anything else is refused naming it): `selected_device_groups`, `file_name`, `optimization_options` (optimize), and for convert `zone_mapping`, `remove_unused_objects`, `enable_appid`, `app_id_implementation`, `add_security_profiles`, `log_all_rules`, `implicit_deny`, `panos_target_version` / `routing_engine` / `default_profile_group` (Palo Alto targets), `panorama_device_group` / `panorama_template` (Panorama), `pipeline_mode` (pilot keys). On the full API the convert settings travel as a `yaml_v2` decisions document |
| `job_status(job_id)` | Status, verdict, review flag, progress and stage when sent, reason counts, vendors |
| `wait_for_job(job_id, timeout_s=45)` | The `job_status` summary plus `waited_s` and `timed_out` (plus `next` when still running: call it again); polls 2 s, ×1.5, up to 15 s apart, at most 600 s. The default stays under the 60 s tool timeout of Codex and OpenClaw; pass a larger `timeout_s` only when the client allows it. Sends MCP progress notifications when the call has a progress token |
| `account()` | Signed out: `status` (`signed_out`, `keyring_unreachable`), `signed_in: false`, `message`, `client_version`, `update_available`, `latest_version` (not an error). Signed in: `tier`, `job_types`, `rate_limit_per_min`, `daily_quota`, `auth_kind`, `profile`, `client_version`, `update_available`, `latest_version`, `strict_mode` (true below `full`), `exposure_level` and `exposure_sections` (the level in force, see Exposure levels), `view_mode_grant` and `view_clamped` when the server reports them, `view_mode` (the view the server applies to this session, from `get_account`), `strict_enforced_by` (`server` when that view is strict, `client` while the bridge enforces it locally), `guided_migration` (full API: `tools` the session lists, and `hidden_by_level` with the `fix` when the level hides them, or a `note` naming the write tools the server does not list for this account), `credential_source` (`clerk_session`, `api_key_environment`, `api_key_stored` or `none`; the one credential REST and the remote tools share) |
| `download(job_id, dest_dir=".")` | Saved file names, sizes and SHA-256. The translated configuration is saved as `<job_id>.translated.<ext>` with the extension the server names (`xml`, `json`, `cfg`; `txt` when it names none) |

Every local tool declares an `outputSchema` for its `structuredContent` (error results carry
none).

### Confirmation by client

The bridge asks you before `submit_file` uploads a file, before `submit_conversion`,
`apply_mapping_answers`, `rerun_job`, `start_job` or `start_prescan` queue work, and before the
guided writes `propose_operations` (stores a new decision revision) and `request_submission_review`
(opens a portal review of one revision) are sent (#81). How it asks depends on your assistant.

**It shows the form.** When the assistant advertises form elicitation in `initialize` (Claude Code,
Codex, Cursor CLI), the bridge asks in the assistant's own dialog, for example "Upload <path>
(<bytes>, SHA-256 …) to NetConverter for <job type>?". Accept sends; Decline or a dismissed dialog
sends nothing and the tool returns `upload_declined` or `apply_declined` (`reason`: `user_declined`
or `form_dismissed`); an accept with the box unticked is a decline too. The dialog shows the path,
size and hash only, never the file's text.

**It answers the form without showing it.** Some assistants (ChatGPT, Claude Code) advertise form
elicitation but decline without showing the form. A decline or dismissal that comes back within 1.5
seconds is treated as the client's, not yours, and so is an accept that carries no `upload` box at
all (the client showed an approve button but not the form, #111): nothing is sent, the tool returns
`confirmation_required` (`reason: client_declined_form`) with a single-use `confirm_token` bound to
that exact call (10 minutes), and the bridge sends no more forms in that session. The assistant asks
you in the conversation; only on your yes does it repeat the call with `confirm_token`.

**It has no forms.** The assistant does not advertise form elicitation (or only URL mode), or answers
the form request with an error (#121). Nothing is sent: the tool returns `confirmation_required`
(`reason: client_has_no_forms`) with a single-use `confirm_token` and a message naming what would be
sent, the same facts the form shows: for `submit_conversion` the prescan id, the decision revision,
the decisions marked skipped and any target override; for a one-shot convert the file, its sha256
and the vendor pair; for an analysis upload the file, its sha256, the job type and the vendors; for
`rerun_job`, `start_job` and `start_prescan` the job or uploaded file and the route; for
`apply_mapping_answers` the job id, how many answers and a preview of them; for `propose_operations`
the prescan id, the `base_sha256` (or that none was given), how many changes and a preview of them;
for `request_submission_review` the prescan id, the decision revision, the decisions marked skipped
and any target override. A preview lists at most 10 entries as `name = value` (each cut at 60
characters, odd characters escaped, credential values replaced by `<secret>`) and says how many more
there are. The assistant asks you in the conversation and repeats the call with `confirm_token` only
after your yes. Earlier releases sent the call unasked here, leaving the assistant's own tool
approval as the only question.

The token is the same in both conversation cases: single use, valid 10 minutes, bound to every
argument of the call and to the exposure level in force (for an upload: the file's path, sha256, job
type, vendors and options; on the full API also the server and the credential), void after a
sign-in or exposure change, and refused together with an approval receipt. One yes sends once: when a
token is used, any other token handed out for the same call is void. A call that returns a token has sent nothing. **What the token guards against, and what it
does not:** it depends on the assistant asking you. It stops a silent or accidental start, because
the assistant has to make a second call carrying the token; it does not stop an assistant that will
not ask or that answers for you, because the bridge cannot see the conversation. Your assistant's own
tool-approval prompt, where it has one, is the other check.

**An explicit job (#81, #123).** `submit_conversion`, `apply_mapping_answers`, `propose_operations`,
`request_submission_review` and `rerun_job` need an explicit `job_id`: a call without one (or with
one other than letters, digits, `_` and `-`) is refused with `invalid_arguments` before anything is
asked or sent, also under `--no-upload-confirm`. Earlier releases asked `apply_mapping_answers`
for "the selected job", and a `select_job` between the question and the confirmed call could move
the yes to another job, and an ordinary `submit_conversion` without one was asked the same way; a
client that relied on `select_job` for either now gets the refusal and passes the job id. The token binds the tool, every argument and so that job: a
token issued for one job is refused for another. Before asking, the bridge also refuses what it
could not show in full: `request_submission_review` without an integer `revision` (0-10000) or a
stable `idempotency_key` (8-128 letters, digits, `_`, `-`), `propose_operations` with more than 50
changes or a `base_sha256` that is not 64 lowercase hex characters, `apply_mapping_answers` with
more than 200 answers, and an `acknowledge` list outside the server's bounds.

What the bridge still sends without asking:

| Case | `submit_file` (any job type) | `submit_conversion`, `apply_mapping_answers`, `rerun_job`, `start_job`, `start_prescan`, `propose_operations`, `request_submission_review` |
| --- | --- | --- |
| `--no-upload-confirm` / `NETCONVERTER_MCP_UPLOAD_CONFIRM=0` | sent; the assistant's own tool approval is the only question | sent; the assistant's own tool approval is the only question (the flag covers "an upload, a queued job or a guided write") |
| A `netconverter authorize` grant covers the file | sent for `prescan`, `validate`, `optimize`, one use spent; `convert` is asked | never covered: asked |
| `submit_conversion` with a server approval receipt (`draft_id`, `approval_ref`) | — | sent; the portal review is the approval |

Every `upload_declined` result carries a `fix` (#111): if you never saw a dialog, run the matching
`netconverter convert|validate|optimize <file>` command it gives in a terminal (also in `command`; every name is quoted for the shell, a name starting with `-` gets `./`,
and no command is given for a name with a control character, or on Windows a name with shell
characters), or start the bridge with `--no-upload-confirm`; that choice is yours, and the
assistant is told not to change its MCP configuration itself.

`netconverter mcp --no-upload-confirm` (or `NETCONVERTER_MCP_UPLOAD_CONFIRM=0` in the assistant's MCP
server environment) is the operator's explicit choice to rely on the assistant's own tool approval
for everything the bridge would otherwise ask, including conversions: with it the bridge sends no form
and no `confirm_token` in any of the three client cases, for uploads, `submit_conversion`,
`apply_mapping_answers`, `rerun_job`, `start_job`, `start_prescan`, `propose_operations` and
`request_submission_review` alike. It is the one case in
which the bridge itself does not ask before a conversion. Without the flag, every client case is
asked: by the form, or by the in-conversation token.

A declined, dismissed or refused `submit_file` writes one metadata line to
`.netconverter/bridge.jsonl` (tool, relative path, size, SHA-256, `status` = the error code,
`error` = the reason; never the file's text). A path outside the workspace folder returns
`invalid_path` with `reason: outside_workspace` and how to change it; at exposure level `full` it
also names the bridge's `workspace` folder (below `full`, as with file names, the absolute folder
is never given to the assistant, and the `fix` command then runs from the workspace folder). To
change it: `--workspace <folder>` in the assistant's MCP server entry, or
`netconverter --workspace <folder> connect <client>`. The outside path itself is not logged.

The bridge also offers two MCP prompts: `guided-migration` (from a file path to a verdict and
artifacts) and `mapping-review` (optional `job_id`: what was mapped, what needs review, what is
blocked). Both tell the assistant it will not get configuration content and name the folder's
exposure level. `--guided` keeps its own prompts (`migration-studio`, `pre-cutover-review`).

### Guided migration (prescan → decisions → conversion)

1. `submit_file(path, source_vendor, target_vendor?, job_type="prescan")` uploads the file and
   returns a `psc_` job id; nothing is converted yet. `wait_for_job` until it is completed.
2. `list_operations`, `get_decision_document` and `validate_decision_document` with
   `job_id=psc_…` read the decisions the prescan found.
3. With your OK, `propose_operations(job_id, changes, base_sha256)` records each choice as a new
   revision (the bridge asks first, naming the prescan, the base sha256 and the changes), and
   `submit_conversion(job_id, revision)` queues the conversion (confirmed like an upload); it
   answers with the new `tra_` job id. Where the account requires portal review,
   `request_submission_review(job_id, revision, idempotency_key)` is asked first too (see
   [PRESCAN_APPROVAL.md](PRESCAN_APPROVAL.md)). `wait_for_job` and `download` as usual.

The guided tools are in the default list only, so they need exposure level `full`:
run `netconverter privacy level full` in a terminal in the folder, then reconnect the assistant's
netconverter server (assistants cache the tool list). `propose_operations` and `submit_conversion`
are write tools: the server lists them only where they are enabled for your tenant, and checks
and audits every call. `account` (`guided_migration`) and the remote `get_account` say which tools
this session has and why any are missing. A sign-in (`netconverter login --clerk`) or an
enterprise API key with `write:jobs` both work; pilot (Terminal Quick) keys have no prescan.

Remote NetConverter tools are proxied only from a fixed allowlist, and never a
`submit_*` tool other than `submit_conversion` (a prescan id and a revision, no
configuration text). Default: `compare_against_intent`, `fetch`, `get_account`,
`get_acl_summary`, `get_critical_object_impact`, `get_dependency_chains`,
`get_evidence`, `get_interface_summary`, `get_job_brief`, `get_management_config`,
`get_nat_summary`, `get_object_dependencies`, `get_object_summary`, `get_report`,
`get_route_summary`, `get_target_config`, `get_translation_edge_summary`,
`get_unused_objects`, `get_vpn_summary`, `get_zone_summary`, `kb_explain`,
`kb_search`, `list_jobs`, `list_objects_with_attribute`, `list_rules_matching`,
`query_ir`, `search`, `select_job`, `simulate_flow`, `vendor_capability_lookup`,
`why_needs_review`, `get_mapping_questions`, `validate_mapping`, `apply_mapping_answers`, `list_operations`,
`get_decision_document`, `validate_decision_document`, `propose_operations`, `submit_conversion`,
`set_view_level` (lowers the server's view for the session; it can never raise it).
At levels `none`, `masked` and `selected` (the default is masked; `full` uses the default list):
`list_jobs`, `select_job`, `get_account`, `search`, `fetch`,
`kb_search`, `kb_explain`, `vendor_capability_lookup`, `get_job_brief`,
`get_evidence`, `get_report`, `why_needs_review`, the three guided-mapping tools, plus the chosen sections' tools under `selected`. A listed tool appears
only if the server offers it. `why_needs_review` (aws#1494: the ranked readiness checks that hold a job,
each with a count, up to five items, the remediation and the evidence section) needs a server that offers
it; on an older server a call returns `server_upgrade_required` ("needs a newer NetConverter server").
The bridge sends the level on every request (`X-NetConverter-View: none|masked|selected|full`;
the server may only lower the grant's view, never raise it) and reads the view in force from
`get_account`. Until the server applies it, the bridge enforces strict locally: it refuses
`get_evidence section=unparsed_lines`, `get_job_brief focus=target` and any `fetch` that is not
`kb:<doc_id>` before any network call, masks every IPv4/IPv6 address and prefix in remote results
as `<ip>`/`<cidr>`, and says so once on stderr. Names in summaries are tokenised only by the
server's strict view; `account` reports which side is enforcing.

Global options go before the subcommand: `netconverter --workspace DIR --server URL …`.
Environment: `NETCONVERTER_URL`, `NETCONVERTER_PROVIDER`, `NETCONVERTER_MODEL`,
`NETCONVERTER_AUTH=key` or `=clerk` (force one credential; unset, see [Which credential is
used](#which-credential-is-used); `NETCONVERTER_MCP_AUTH` overrides it for `mcp` only), `NETCONVERTER_API_KEY`
(an API key for this process; unset `NETCONVERTER_AUTH`, it wins over a sign-in), `NETCONVERTER_TRUSTED_HOSTS`, `NETCONVERTER_MCP_VIEW=none|masked|selected|full|strict` (same as `mcp --level`; it can only lower
the folder's exposure level, and an explicit flag wins),
`NETCONVERTER_MCP_UPLOAD_CONFIRM=0` (same as `mcp --no-upload-confirm`),
`NETCONVERTER_NO_UPDATE_CHECK=1` (no daily update check or notice; `account` then reports
`update_available: null`), `NETCONVERTER_KEYRING_TIMEOUT_S` (how long to wait for the OS keyring
before reporting it locked; default 5), `NETCONVERTER_CREDENTIAL_STORE`,
`NETCONVERTER_CREDENTIAL_PASSPHRASE`, `NETCONVERTER_CREDENTIAL_PASSPHRASE_FILE` and
`NETCONVERTER_CREDENTIAL_FILE` (the encrypted credential file; see Credentials and profiles).
Never put a literal key in shell history or a shared script.

## Exit codes

Plain commands print results on stdout and every error on stderr, as one
sentence that names the reason (the server's own reason when it sent one).

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | The command ran but did not succeed (a change was not applied, an update or model check failed) |
| `2` | Usage: unknown command or option, missing or unknown `--vendor` |
| `3` | Sign-in: not signed in, sign-in rejected or the keyring is locked, or the credential lacks the entitlement (HTTP 401/403) |
| `4` | Input refused: a missing, empty, oversized or out-of-workspace file, malformed `--options`, an invalid `NETCONVERTER_HTTPS_PROXY` or `NETCONVERTER_CA_BUNDLE`, or the server's 400/404/409/413/422 reason |
| `5` | NetConverter unreachable or failing: connection error, HTTP 429, 5xx |
| `130` | Cancelled with Ctrl-C ("Cancelled. Nothing was saved.") |

Local checks (the file and `--options`) run before the sign-in, so a missing
file is reported as a missing file, never as "not signed in".

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `netconverter` not found | Run `uv tool update-shell`, open a new Terminal, then `netconverter --help` |
| Setup suggests localhost | Run `netconverter --server https://api.netconverter.ai/external/v1 setup` to replace earlier demo settings |
| Connection failed behind a corporate proxy or TLS inspection | Set `NETCONVERTER_HTTPS_PROXY` and, for a private CA, `NETCONVERTER_CA_BUNDLE` (ambient `HTTPS_PROXY` / `SSL_CERT_FILE` are ignored); check `egress` in `netconverter whoami` ([ENTERPRISE-NETWORK.md](ENTERPRISE-NETWORK.md)) |
| `NETCONVERTER_HTTPS_PROXY is not valid` / `NETCONVERTER_CA_BUNDLE is not valid` | Nothing was sent. Fix the named variable as the message says, or unset it |
| 401 / invalid key | Rerun `login`; verify your issued key, its server, and whether it was revoked |
| 403 / restricted access | The credential lacks that permission (for example a pilot key on a non-ASA source); `netconverter capabilities` shows what it can do |
| 413 / file too large | Check `wc -c FILE` against the limit in `/refresh` (5 MB full API, 50 KB trial and pilot keys) |
| 422 / required decisions | Complete the indicated conversion fields using the server's supported choices |
| 429 / quota or active job | Check `/refresh` and `/jobs`; resume the existing active job or wait for the UTC daily reset |
| Model unavailable or forbidden operation | Continue using guided commands; use `/model` to retry with an accessible model; errors distinguish key, access, quota, rate limit, timeout, and tool incompatibility |
| Ollama connection fails | Start the local Ollama service and select an already installed tool-capable model; no hosted fallback is attempted |
| File not listed | Hidden files, downloaded outputs and binary types are skipped; choose **Type a relative file path** |
| "does not publish its capabilities" | The server predates 0.2.0; ask NetConverter, or use a pilot key meanwhile |
| Out-of-workspace path | Launch from a suitable containing folder or place a deliberate copy inside the workspace; escaping symlinks are rejected |
| Submit interrupted | Keep workspace state and use `/resume`; do not start a duplicate conversion |
| Download fails or hash mismatch | Retry `/download`; if persistent, retain the job ID and contact support |
| Existing output differs | Preserve your edited file by renaming/moving it, then retry; the client refuses to overwrite it |
| No verified configuration | Read validation reports and warnings; evidence can be available even when no deployable output is produced |
| Proxy-only network fails | Client HTTP connections ignore environment proxy settings and do not follow redirects; use a network with direct access to configured endpoints |
| Full-screen UI unsuitable | Use `netconverter plain` or individual CLI commands |
| "the credentials are in the encrypted file …, which this process cannot open" | Set `NETCONVERTER_CREDENTIAL_PASSPHRASE` (or `NETCONVERTER_CREDENTIAL_PASSPHRASE_FILE`) to the passphrase used at sign-in, in the shell or in the AI client's `env` for the bridge. "does not open" means a wrong passphrase or an altered file |
| "Your system keyring is locked" (exit 3) | The OS keyring did not answer within 5 seconds (a locked Secret Service collection after a reboot, or a keychain waiting for a password). Unlock it (for example by logging in to the desktop session), or sign in again with `netconverter login` |
| `keyring_unreachable` from the bridge (macOS) | Run the same installation under the same macOS user, unlock the login Keychain, and respond to any OS permission prompt yourself. Check `netconverter whoami`, then reconnect. Do not change privacy or paste credentials into chat. |
| `keyring_unreachable` from the bridge (Linux) | The assistant launched `netconverter mcp` without `DBUS_SESSION_BUS_ADDRESS`; the bridge tries `$XDG_RUNTIME_DIR/bus` and `/run/user/<uid>/bus`, else set that variable (or `NETCONVERTER_API_KEY`) in the assistant's MCP server environment and restart it |
| `submit_file` always fails `upload_declined` / `confirmation_required` (ChatGPT, Claude Code) | The assistant declines confirmation forms without showing them. Say yes in the conversation so it can retry with the `confirm_token`, or start the bridge with `--no-upload-confirm` (`NETCONVERTER_MCP_UPLOAD_CONFIRM=0`) |
| Guided tools missing | Read `account` → `guided_migration.tools` and the actual catalog. Masked sessions can expose mapping questions/validation when advertised. Broader editing requires full exposure; writes additionally require server permission. Exposure cannot grant that permission. |
| Assistant cannot see a NetConverter tool | The bridge lists only allowlisted remote tools the server offers (fewer below `full`; `netconverter privacy status` shows the level); update the client with `netconverter update` |
| `netconverter update` says uv is not on PATH | Install uv, or follow the printed download, `shasum -a 256 -c SHA256SUMS` and `uv tool install --force` steps |

Use the server job ID and client version when asking for help. Do not attach
real configurations, credentials, object names, addresses, or unredacted reports
to public issues. Redacted reproductions with synthetic data are preferred.

### Re-login while the MCP bridge is running

From 0.7.3, after an expired Clerk login, run `netconverter login --clerk` in a terminal. The running bridge reads the replacement from the same credential store on its next call; REST and remote tools keep using Clerk. Cached session, view and confirmation state is discarded, so an earlier confirmation token must be requested again. If the store is locked, unlock it and retry. Older installed bridges need one reconnect after upgrading to load the new code.
