# Enterprise networks: proxy and private certificate authority

On a network that requires an outbound proxy, or that inspects TLS with a private
certificate authority, tell NetConverter about both explicitly. The client never uses
the general-purpose variables other tools set (see [What stays ignored](#what-stays-ignored)).

| Variable | Value | Effect |
| --- | --- | --- |
| `NETCONVERTER_HTTPS_PROXY` | `http://host:port` or `https://host:port`, optionally `http://user:password@host:port` | Every NetConverter connection (API, sign-in, MCP, the in-app model provider, update check and download) goes through this proxy with `CONNECT`. |
| `NETCONVERTER_CA_BUNDLE` | Absolute path of a PEM file of CA certificates | These certificates are trusted **in addition to** the bundled public roots. |

Unset means a direct connection with the bundled public roots, exactly as before.

## Rules

- **The proxy URL** must start with `http://` or `https://` and name a host. A port is
  optional (default 80, or 443 for `https://`). No path, query or fragment; no spaces or
  control characters, backslashes or IPv6 zones. SOCKS proxies are refused. Percent-encode
  special characters in a user name or password.
- **The CA bundle** must be an absolute path to a regular file (not a symbolic link) of at
  most 4 MiB with at least one `-----BEGIN CERTIFICATE-----` block, every block a valid
  certificate. A file that contains a private key is refused: give certificates only.
- **TLS verification cannot be switched off.** There is no insecure option; the bundle only
  adds trust.
- **An invalid value fails closed.** The command stops with a message naming the variable
  and what is wrong (never the value); nothing is sent, and there is no fallback to a
  direct or unverified connection. `--help`, `--version` and `license` still work.
- **Loopback is never proxied.** `localhost`, `127.0.0.0/8` and `::1` (for example a local
  Ollama model) are always reached directly.
- **The proxy user name and password are a credential.** They are sent only to the proxy
  (`Proxy-Authorization`), and never printed, logged, written to `bridge.jsonl`, the activity
  log, a tool result or an error message. Diagnostics show scheme, host and port only.

## What the proxy and the CA can see

- **A proxy whose operator also controls a certificate in your bundle can read and change
  everything**: API keys, sign-in tokens, the configurations you upload and the results. That
  is what TLS inspection is. Add a CA to the bundle only if you trust whoever holds its key as
  much as you trust NetConverter with your configurations.
- **Without such a CA**, the proxy sees which hosts the client connects to and how much data
  moves, not the content: every connection is a `CONNECT` tunnel with TLS to the destination,
  verified against the bundled public roots.
- **An `http://` proxy** receives its user name and password in clear text over the network
  (Basic authentication). Use an `https://` proxy if that path is not trusted.
- **The bundle is read once per process.** A long-running `netconverter mcp` started by an AI
  client keeps trusting a certificate you removed from the file, or ignores one you added, until
  that client restarts it. Restart the AI client after changing the file or either variable.
- **Every certificate in the bundle is trusted as given**: an expired certificate is accepted
  in the file and fails at connection time; a certificate that is not a CA is trusted only for
  itself.

## Where to set them

- **A shell or a script**: `export NETCONVERTER_HTTPS_PROXY=http://proxy.example.test:3128`
  and `export NETCONVERTER_CA_BUNDLE=/etc/pki/corp-root.pem` (PowerShell:
  `$env:NETCONVERTER_HTTPS_PROXY = '...'`; persistent: `setx`).
- **Device management (MDM)**: set them as user environment variables (macOS: a launchd
  `EnvironmentVariables` profile or `launchctl setenv`; Windows: Group Policy environment
  preferences). A desktop AI client started from the Dock or Start menu does not see a
  shell's exported variables.
- **The AI client's MCP server entry**: `netconverter connect codex` forwards both variables
  **by name** (`env_vars`; Codex otherwise clears the environment), so the values stay in your
  environment. Claude Code passes them through from the environment it starts in, and so does
  Gemini CLI, with one exception: Gemini CLI removes an inherited variable whose value is a URL
  with a user name and password. For a proxy with credentials under Gemini CLI, add
  `"NETCONVERTER_HTTPS_PROXY": "$NETCONVERTER_HTTPS_PROXY"` to the `env` block of the
  `netconverter` server in `~/.gemini/settings.json` yourself, and only while the variable is set.
  For Claude Desktop and other clients started outside your shell, add them to the server's
  `env` block yourself. Put a proxy password in an AI client's configuration file only if
  your policy allows a credential there; prefer an MDM-set user variable.

## `netconverter update`

The update check and the wheel download use the same proxy and trust. `uv`, which installs
the verified wheel and resolves its dependencies from PyPI, receives the proxy as
`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` (with `NO_PROXY` for loopback) in its environment,
never on its command line, and, when a bundle is set, `SSL_CERT_FILE` pointing at a private
temporary file holding the bundled public roots followed by your certificates (uv replaces
its roots with that file, so both are included). The file is removed when uv finishes.
The proxy user name and password are in uv's environment while it runs, where other processes
of the same user can read them, as they can read your own shell's environment. When only the
bundle is set, uv still uses any `HTTPS_PROXY` your environment already has.
On Windows, `netconverter update` prints a PowerShell block for you to run: set
`HTTPS_PROXY` and `SSL_CERT_FILE` in that PowerShell session if uv needs them there.
uv uses an `SSL_CERT_FILE` instead of its own roots, so that file must hold the public roots
as well as your certificates.

The web installers (`install.sh`, `install.ps1`) run before NetConverter is installed and
use the platform's own settings: `curl` honours `https_proxy` and the system trust store;
PowerShell uses the system proxy and certificate store.

## Check it

`netconverter whoami` prints an `egress` object:

```json
"egress": {
  "mode": "proxy",
  "proxy": "http://proxy.example.test:3128",
  "proxy_source": "NETCONVERTER_HTTPS_PROXY",
  "proxy_auth": true,
  "loopback": "direct",
  "ca_bundle": "/etc/pki/corp-root.pem",
  "ca_certificates": 2,
  "ca_source": "NETCONVERTER_CA_BUNDLE"
}
```

`{"mode": "direct"}` means neither is set; `{"mode": "invalid", "error": "..."}` names the
variable to fix.

## What stays ignored

`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (any case), `SSL_CERT_FILE`,
`SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` change nothing for the client's own
connections. Any tool on the machine can set them, and connections that carry your API key,
sign-in and configurations must not be redirected or intercepted by a setting you did not
make for NetConverter. (`uv`, a separate program, still reads its own environment as before
when the NetConverter variables are unset.)

## Not verified

Automated tests cover parsing, refusals, every client, the uv environment, and a real TLS
handshake through a local `CONNECT` proxy (with and without proxy authentication) to a local
server signed by a CA generated at test time. Not verified: a real corporate proxy
(NTLM/Kerberos proxy authentication is not supported), a real TLS-inspection CA, an
`https://` proxy, and these paths on a Windows host.
