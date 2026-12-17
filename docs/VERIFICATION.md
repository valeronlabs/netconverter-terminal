# Pilot verification status

Updated for client 0.8.10, December 17, 2026. Client 0.8.11 has the same code as 0.8.10
apart from its version number, with newer `httpx` and `pydantic` (see the changelog); the
release checks below were made on 0.8.10 and not repeated on 0.8.11. Client 0.8.12 adds
proxy and CA-bundle support; what was and was not checked for it is in
[Enterprise networks](ENTERPRISE-NETWORK.md#not-verified), and the 0.8.10 release checks
were not repeated on 0.8.12. Sections below the
first one are kept as history: each describes the client when it was written, and the release it names where it
names one.

## 0.8.10 release checks

Every check here used synthetic configurations. A check ran on macOS unless it says
otherwise.

**Package.** The complete client suite passed on the release commit: **3494 passed,
53 skipped**. The wheel built from that commit is byte-identical to the wheel on PyPI
(SHA-256 `f6858121ce5cb2fafa4a0e3780bdcda9923f195069978b389ab7b75abebabf65`). The
installer scripts served by the website are byte-identical to `scripts/install.sh` and
`scripts/install.ps1` at tag `v0.8.10`. An installed 0.8.9 client moved to 0.8.10 with
`netconverter update`, which checked the wheel's SHA-256 before installing.

**Production service.** The installed 0.8.10 client submitted a synthetic Cisco ASA
configuration for conversion to Palo Alto SET format; the job completed and its three
artifacts downloaded with checked hashes. The translated configuration has the same
SHA-256 as an earlier conversion of the same file with the 0.8.9 client. This is a
comparison of one file and one target format.

**MCP bridge.** Through the installed `netconverter mcp`, an MCP stdio client read the
job brief of that conversion; the result was not withheld by the secret filter. A
JSON line nested 100,000 levels deep got a JSON-RPC parse error and the bridge kept
serving. With local tools only, the same kind of client exercised the upload
confirmation without uploading anything:

| Call | Answer to the confirmation form | Result |
|---|---|---|
| `submit_file` on a path outside the workspace | no form is sent | `invalid_path`, reason `outside_workspace` |
| `submit_file` on a file in the workspace | accepted with no answer for the upload box | `confirmation_required` with a single-use token; nothing sent |
| `submit_file` on a file in the workspace | declined | `upload_declined` with the command to run in a terminal |

Each refusal wrote one metadata line to `bridge.jsonl` (tool, relative path, size,
SHA-256, status), with no file content.

**Workspace confinement.** In the installed package, reading a hard link to a file
outside the workspace, a symbolic link to one, and a file under a symlinked directory
were each refused. While a directory was swapped for a symbolic link to an outside
directory in a loop for 12 seconds, 663 reads succeeded on the inside file, 25,920 were
refused, and none returned the outside file.

**Secret filter.** In the installed package, a synthetic secret did not come back from
any shape reported against 0.8.9: a header with a fullwidth colon, a right-to-left
override or zero-width space inside a credential name, and a duplicate JSON key at the
top level and nested. JSON text nested 5,000 levels deep is withheld without an error.
Before the release, 120,000 generated documents went through the new filter and the 0.8.9
filter, each once directly and once at each of the four exposure levels (600,000
comparisons). In this comparison the new filter never returned a value that 0.8.9 had
removed.

**Not verified for 0.8.10:**

- The bridge's question before `propose_operations` and `request_submission_review`,
  and the refusal of guided calls that name no job, against the production service.
  They are covered by the client suite, which the public repository's Linux job also
  ran. The test account did not list those tools at the masked exposure level.
- The secret-filter shapes above arriving from the production service, which does not
  send them; they were given to the installed filter directly.
- Signing in with a browser (Clerk) and the saved-login recovery paths, on a live
  account.
- Installing, updating and running on a Windows or Linux desktop. For the release, the
  public repository's checks passed: the full suite on Linux and the Windows-specific
  tests on Windows. No person installed or ran the client on either.
- The confirmation forms as each assistant application shows them.
- Hosted model adapters with a live provider.

## 0.7.3 Clerk recovery candidate

The complete client suite passed: **875 passed, 24 skipped**. Seventeen synthetic
recovery cases include a persistent newline-delimited MCP server, external saved-login
replacement, remote session/view reset, stale confirmation refusal, failed deletion,
logout and locked-store recovery. The focused authentication suite passed 84 tests;
the frozen 0.7.2 implementation failed 14 of the 17 regression cases.

The built 0.7.3 wheel was installed in an isolated macOS environment. A genuine MCP
SDK client negotiated protocol 2025-11-25 and successfully read the authenticated
account and paginated evidence for an existing synthetic job. No configuration was
uploaded and no real credential was expired or revoked. This proves installed-wheel
read compatibility; expired-session recovery itself is tested with synthetic stores
and transports. Windows and other assistant UI acceptance are not newly claimed.

Release publication remains separate from this candidate verification.

## 0.3.0 status: pending

Not verified for 0.3.0. The client suite passes with mocked servers and a mocked
GitHub API. Live checks are still open: the server's strict view mode and
`get_account`, Claude Desktop with the merged config, the Claude Code read rule
in a real session, MCP progress notifications in each assistant, and
`netconverter update` against a published release.

## Client checks

The automated suite includes HTTP protocol mocks for all four model adapters,
Textual interaction tests, hidden-key setup, the production URL default,
workspace and byte boundaries, canary-based model-payload checks, forbidden
operations, retry idempotency, restart/resume, revision selection, and preservation
of originals and existing outputs. Run it using [CONTRIBUTING.md](../CONTRIBUTING.md).
These are client tests; mock responses do not prove a live provider/model works.

## 0.1.5 allowance display

The 43-case client suite passes, including an unlimited server allowance rendered
in the status line and `/allowance`. This tests the client display; production
activation of a specific account is a separate server administration step.

## 0.1.4 artifact selection

The 42-case client suite passes. A bounded download of the existing synthetic
production job verifies that six retained artifacts download with checked hashes
and the two excluded JSON evidence files are not requested or written. No new
conversion is submitted for this client-only change.

## 0.1.3 keyboard workflow checks

The 42-case client suite now drives SET and Panorama conversion entirely through
inline keyboard choices, including required decisions, advanced overrides, explicit
upload/submit, 50,000-byte bounds and escape cancellation. Model tests cover hidden
key entry, retry and preservation of the existing connection. The main UI has no
buttons or modal screens; mouse capture is disabled. Layouts are checked at 126×41
and 80×24. The earlier form tests were replaced by tests of the actual inline path.

The reported v0.1.2 screenshot showed a local source-format validation block,
not a submitted server failure. A read-only check of that pilot account found only
the earlier completed conversion with warnings; no new failed job was present.

A production acceptance run drove the new inline questions with synthetic ASA
input of exactly **50,000 bytes**, explicit SET/11.2/lr/like-for-like settings and
cleanup off. The server completed with warnings; all **eight SHA-256-verified
artifacts** downloaded automatically. Submission flow through download took
**142.448 seconds**, and the source hash stayed unchanged. This is one measured
case, not a speed guarantee or new acceptance of every output combination.

## 0.1.2 interface and setup checks (historical)

The automated suite has 42 passing cases, including the approved welcome layout
at 126×41 and 80×24, readable help, file-browser upload boundaries, ASA-only Quick
Convert, oversized inputs, explicit conversion decisions, model retry preserving
a working connection, and failed-download retry. Synthetic screenshots of the
actual Textual application were inspected at both sizes. No customer files or keys
were used in screenshots or public tests. The design's example logs, ETA, archive
encryption, cancellation and fabricated outputs are not product capabilities.

The original customer OpenAI failure was not diagnosed from the old generic error.
The release adds actionable safe errors and retry; live hosted-model acceptance
remains open. No server code or conversion algorithm changes are included. The updated client
also passed a read-only production HTTPS capabilities/job-list check using the
existing terminal profile. This check submitted no jobs and used no allowance.

## Service workflow evidence

Before public packaging, a real production HTTPS migration submitted a synthetic
ASA configuration of **exactly 50,000 bytes**, returned a `trm_` job ID, completed
with warnings, and downloaded eight hash-verified artifacts. Time from upload to
initial artifact download was **156.278 seconds** for that one run. The YAML parsed,
and the evidence workbook contained 23 sheets. Restart/resume and identical
repeat downloads were checked; the source hash did not change.

A 50,001-byte input was rejected before a job allowance was consumed. Restricted
API access and the read-only MCP catalog were checked. Staging exercises covered
SET, XML, and Panorama outputs. The recorded production run covered SET; it does
not constitute production acceptance of every format and option combination.

These measurements are evidence for specific synthetic cases, not a runtime SLA
or evidence that every 50 KB configuration finishes equally quickly. Validation
is not bypassed to meet a demo time target.

## Remaining acceptance

- Complete backend AI-provider payload privacy audit; the public pilot starts with
  synthetic configurations.
- Record each customer's actual hosted provider/model compatibility. A local
  Ollama model was exercised previously; hosted adapter tests are protocol mocks.
- Windows customer installation and workflow acceptance. Do not infer Windows
  support from a platform-independent wheel.
- Broader production combinations of output format, PAN-OS version, routing mode,
  App-ID, cleanup, policy, and unsupported configuration features.
- Public self-service enrollment, signed installers, and broader distribution.

Warnings, unsupported cases, and report-only findings remain visible. Inspect
reports and validate a generated configuration for its intended environment
before deployment. The client never pushes it to a firewall automatically.
