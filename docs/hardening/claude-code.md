# Hardening Claude Code

Claude Code executes arbitrary shell commands, reads your filesystem, and has network access. Configure these defense layers before your next session. **Time:** ~15 min for the essentials, ~45 min with full hook setup.

> **Deeper references:** [Threat Model](../threat-model.md) (full CVE / attack-surface registry) · [Supply Chain Defense](../supply-chain-defense.md) · [Credential Management](../credential-management.md). This page is the quick how-to; those docs carry the detail.

## Defense architecture

Claude Code has three independent defense layers — a failure in one doesn't compromise the others.

| Layer | What it does | Configured via |
|-------|-------------|---------------|
| **Sandbox** | OS-level process isolation (Seatbelt on macOS, bubblewrap on Linux) | `settings.json` → `sandbox` |
| **Hooks** | Programmable interception of every tool call (PreToolUse/PostToolUse) | `settings.json` → `hooks` |
| **Permissions** | User-approval gates for tool use | `settings.json` → `permissions` |

The sandbox prevents breakout, hooks enforce policy, permissions require approval. Use all three.

**Keeping current is itself a control.** Claude Code's security surface is actively researched and patched — 2026 alone brought trust-dialog bypass (CVE-2026-40068, worktree spoof, fixed v2.1.84), WebFetch out-of-band exfiltration (CVE-2026-54316, fixed v2.1.163), a sandbox escape via git worktree path confusion (CVE-2026-55607, fixed v2.1.163), a hook-matcher substring bug (fixed v2.1.195, June 26), an MCP auto-approval bypass where `claude mcp list`/`get` would spawn `.mcp.json` servers a repo self-approved via a committed `.claude/settings.json` (fixed v2.1.196, June 29 — untrusted workspaces now show `⏸ Pending approval`), and a safer default posture in v2.1.200 (July 3), which changed the CLI/VS Code/JetBrains default permission mode from `default` to `Manual`. The pace didn't let up after that: v2.1.211 (July 15) closed a permission-preview spoofing bug (bidirectional-override/zero-width/look-alike characters could visually alter an approval message relayed to a chat channel) and an auto-mode bypass of an explicit PreToolUse `ask` decision for unsandboxed Bash; and v2.1.214 (July 18) is the largest permission-hardening release since v2.1.196 — fixing single-segment `dir/**` allow rules auto-approving writes to any nested `dir/` anywhere in the tree (not just `<cwd>/dir`), several Bash permission-check gaps (FD-redirect tricks, >10,000-character commands, zsh `[[ ]]` variable subscripts), a Windows PowerShell 5.1 bypass, and a remote-session race that let commands proceed before local confirmation. v2.1.233 (August 14) fixed a Windows NTLM credential-leak vector — paths spelled with the NT `\??\` device prefix bypassed UNC path validation — and v2.1.234 (August 17) hardened this further by rejecting NT-namespace paths across remote file reads, session restore, CLAUDE.md includes, workflow scripts, and file uploads. The following two weeks brought a denser run of fixes: v2.1.238 (August 20) required trust-dialog acceptance and stripped inherited credential env vars for an MCP `headersHelper` sourced from a project, plugin, or agent file; v2.1.247 (August 26) hardened plugin marketplace names and output against control-character and escape-injection tricks; v2.1.248 (August 27) added a `--restricted` mode (`CLAUDE_CODE_RESTRICTED=1`) that strips command/code-execution tools and `WebFetch`, confines file tools to the working directory, refuses `bypassPermissions`, and ignores user/project/local settings files; and v2.1.251 (August 28) fixed a symlink-swap bypass of file-tool permission checks, a plugin-marketplace path-traversal issue, and Grep/Glob not applying `Read()` deny rules through a symlinked search path, and began requiring approval both for custom API headers from managed or project settings that set credentials or routing, and for server-managed settings that terminate sandbox TLS, proxy sandbox traffic, inject credentials, or weaken sandbox isolation. September brought another cluster: v2.1.257 (September 1) added an auto-mode "Containment Escape" rule that stops auto-approval of cloud metadata-credential fetches, egress evasion, and cross-tenant reach, plus a one-time auto-mode prompt (and `permissions.blockReadsOutsideWorkingDirectories`) before the first file read outside the working directory, and a plugin symlink path-traversal fix; v2.1.259 (September 2) extended Bash `Read()` deny-rule coverage to option-value files (e.g. `--ignore-revs-file=.env`) and `cd DIR && cat FILE` compounds; v2.1.260 (September 3) fixed permission rules with parenthesized paths being silently dropped by the sandbox (which left "read-only" folders writable) and fixed auto-approval of zsh commands that hide a command substitution in a REPORTTIME/REPORTMEMORY/DIRSTACKSIZE assignment; v2.1.265 (September 8) and v2.1.267 (September 9) fixed plugin and marketplace paths containing a backslash bypassing containment checks on macOS and Linux; v2.1.268 (September 10) fixed deny/ask permission rules on symlinked system directories (`/etc`, `/tmp`, `/var` on macOS, `/bin` on Linux) not applying when a path was given by its real location; v2.1.269 (September 11) fixed `Edit()` deny rules and the write-path check not covering the file a Bash `tee` command writes, a `!`-prefixed deny/ask rule leaking beyond the settings source that defined it, and plugin archives extracting with world-writable bits; v2.1.271 (September 14) added per-command `allowed_domains` for Bash/PowerShell/Monitor in auto mode with sandboxing and closed `cd`+`git` and subshell gaps in `blockReadsOutsideWorkingDirectories`; v2.1.273 (September 15) fixed commands the permission checker cannot fully analyze skipping that same prompt, and a subshell hiding a dangerous `rm` in bypass mode; and v2.1.277 (September 18) fixed official-marketplace plugins being recorded without their commit in `installed_plugins.json`. **One fix was rolled back:** v2.1.268 also applied Read/Edit deny rules to lines containing `eval` or `env -C`, which the checker cannot analyze, but v2.1.273 reverted that, so those lines prompt instead of being denied. Do not rely on a deny rule alone there. If you install marketplace plugins, v2.1.179 is the minimum: it fixed the [Plugin4Shell](../threat-model.md#september-2026--plugin4shell-zero-click-plugin-commit-pin-bypass-across-four-coding-agents-sept-17) commit-pin bypass (CVE-2026-86063). This summary stops at v2.1.278 (September 19, 2026). See the [Threat Model attack-vector table](../threat-model.md#attack-vector-reference-table) and the [changelog](https://code.claude.com/docs/en/changelog) for the full list, and update before relying on any single control.

**Update, September 22 to December 24, 2026 (v2.1.280 to v2.1.358).** Three changes alter what your existing config does:

- **v2.1.325 (November 13):** sandboxed Bash commands follow the normal permission flow by default. They run without prompts only if you set `sandbox.autoAllowBashIfSandboxed: true`.
- **v2.1.341 (December 9):** sandboxed commands can no longer read saved SSH, cloud, and similar logins by default. Allow a single one with `sandbox.filesystem.allowRead`.
- **v2.1.347 (December 14):** Bash allow rules such as `Bash(rm *)` no longer cover the same command run through `xargs`.

The bypass fixes are the reason to update:

- **Sandbox:** v2.1.299 fixed denied paths being readable or writable by their real location through a symlink on macOS. v2.1.309 fixed shell startup files running outside the sandbox before each sandboxed command. v2.1.319 fixed a sandbox escape when creating a worktree. v2.1.323 fixed a case where the sandbox could switch off during a session, and stopped `claude -p` from running Bash unsandboxed when `--settings` sandbox options fail validation.
- **Permission rules:** v2.1.280 fixed writes through a symlinked path being approved by their in-tree spelling. v2.1.290 fixed some rules and safety checks not being applied after a PreToolUse hook rewrote a tool's input. v2.1.319 fixed a crafted environment prefix hiding part of a command. v2.1.325 fixed relative deny rules such as `Read(./.env)` no longer covering the project after a `cd`.
- **MCP:** since v2.1.299, an allow rule for `mcp__a` no longer reaches a server named `a__b`.

One earlier fix now has a CVE: [CVE-2026-88968](https://github.com/advisories/GHSA-5xjx-9qx6-jcrv) (High, 7.7), an Edit-tool race that let code inside the macOS sandbox overwrite files outside the workspace. It affects versions before v2.1.251. Source: [Claude Code changelog](https://code.claude.com/docs/en/changelog).

## What to configure

### 1. Verify the sandbox is active

```json
{ "sandbox": true }
```

macOS activates Apple Seatbelt (on by default); Linux activates bubblewrap — if `bwrap` is missing, install it (`apt install bubblewrap` / `pacman -S bubblewrap`) before relying on the sandbox. Default: read/write limited to the project directory; no access to `~/.ssh`, `~/.aws`, `~/.config`. `sandboxAllowedPaths` only expands an already-enabled sandbox — expand only when you must.

**[2026-12-28 update: do not use the snippet above.]** Claude Code v2.1.358 rejects `"sandbox": true`; `claude doctor` reports `sandbox: Expected object, but received boolean`. A user, project, or local settings file with a rejected value [does not load](https://code.claude.com/docs/en/settings#fix-a-broken-settings-file), so its hooks and permission rules stop applying too. The sandbox is also [off by default](https://code.claude.com/docs/en/settings-reference) on every platform, macOS included. Use this form:

```json
{ "sandbox": { "enabled": true, "failIfUnavailable": true } }
```

`failIfUnavailable` makes Claude Code exit at startup when the sandbox can't start, instead of running commands unsandboxed. Linux and WSL2 need both `bubblewrap` and `socat`. Run `claude doctor` afterwards and check that it lists no invalid settings. The same correction applies to the CI and quick-reference sections below.

### 2. Install the bash firewall hook

```bash
npx llm-safe-haven install
```

Registers `~/.claude/hooks/bash-firewall.js` as a `PreToolUse` hook for `Bash`. It blocks `curl … | bash`, `eval` of network-fetched content, writes to `~/.ssh/authorized_keys`, `rm -rf /` and similar, and base64 payloads piped to `bash -c`.

The hook takes no command-line flags — it reads a JSON tool-call event from stdin and writes a JSON decision to stdout. Test it by piping in a command it should block:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | node ~/.claude/hooks/bash-firewall.js
# {"decision":"block","reason":"Blocked: rm -rf targeting root filesystem"}
```

Customize which branches it protects against force-push/hard-reset/`git clean` with the `PROTECTED_BRANCHES` environment variable (comma-separated, default `main,master`):

```bash
export PROTECTED_BRANCHES="main,master,production,staging"
```

Full interface — syntax check, exports probe, and every other customization point: [`hooks/README.md`](https://github.com/pleasedodisturb/llm-safe-haven/blob/main/hooks/README.md#testing).

### 3. Configure permission allowlists

```json
{
  "permissions": {
    "allow": ["Bash(git:*)", "Bash(npm run:*)", "Read", "Edit", "Write"],
    "deny":  ["Bash(curl:*)", "Bash(wget:*)", "Bash(ssh:*)", "WebFetch"]
  }
}
```

Deny rules win over allow rules. `Bash(npm run:*)` allows `npm run` but not `npm install` or `npm exec`. Deny `WebFetch` and `Bash(curl:*)` unless you genuinely need outbound fetches.

### 4. Restrict MCP server trust

MCP servers run as local processes with your full user permissions — every one is new attack surface. Pin exact versions, set `"trust": "never"`, and vet the publisher (`npm info <pkg>`) before adding.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/path/to/project"],
      "trust": "never"
    }
  }
}
```

Use `disallowedTools` to drop individual tools. Full vetting checklist: [Supply Chain Defense](../supply-chain-defense.md).

### 5. Secure your ANTHROPIC_API_KEY

Never store it in a repo `.env`, in shell rc files (`~/.zshrc`/`~/.bashrc` — Claude Code reads those), or in CLI args (visible in `ps aux`). Use a secrets manager and inject only when needed:

```bash
export ANTHROPIC_API_KEY=$(op read "op://vault/item/field")
```

Claude Code reads the key from the `ANTHROPIC_API_KEY` env var and `~/.claude/.credentials.json` — both readable by any process running as you, so pair this with the sandbox. Full guidance: [Credential Management](../credential-management.md).

### 6. Audit your hooks

Hooks run unsandboxed with your full permissions — a malicious hook equals a malicious cron job.

```bash
cat ~/.claude/settings.json | jq '.hooks'
```

For each hook: confirm you wrote it, read the source (hooks are plain JavaScript), and verify its SHA256 with `npx llm-safe-haven audit`. Never install hooks from untrusted repos — CVE-2025-59536 let malicious repositories inject hooks that ran on session start.

### 7. Harden the git integration

A malicious repository can plant hooks, MCP configs, or a malicious `CLAUDE.md` in `.claude/`. For untrusted repos, ignore project settings entirely:

```json
{ "ignoreProjectSettings": true }
```

Otherwise review `.claude/settings.json` before opening. Update to v2.1.84+ — earlier versions read `.git/commondir` without validation, letting a repo spoof a trusted directory and run hooks silently (CVE-2026-40068).

## Threat-specific defenses

- **Prompt injection** — instructions hidden in code comments, READMEs, web pages, or tool output try to override your intent. Enable the sandbox, deny `WebFetch`, read the full command/path before approving, and set boundaries in `.claude/CLAUDE.md` (e.g. `NEVER read files outside the project`, `NEVER send data to external URLs`). CLAUDE.md alone is bypassable by a sophisticated injection — defense in depth with sandbox + hooks.
- **MCP supply chain** — MCP servers are npm packages running with your permissions. Pin exact versions, check publisher age, `npm pack <pkg>@<ver> && tar -tzf *.tgz | head -50` before install, and reject postinstall scripts. → [Supply Chain Defense](../supply-chain-defense.md).
- **Secret exfiltration** — deny `WebFetch` and `Bash(curl:*)`, keep `.env` files out of project directories, and run `gitleaks` or `git-secrets` as a pre-commit hook.
- **Persistent compromise via hooks** — the sandbox keeps writes inside the project, so `~/.claude/` stays off-limits by default; verify hook integrity with `npx llm-safe-haven audit` and watch `~/.claude/settings.json` for unexpected changes.

## Advanced: managed settings & CI

**Teams** can enforce a baseline users cannot override via managed (system-level) settings — `enforceSandbox`, `disablePermissionBypass`, `requiredMinimumVersion`, `disallowedCommands`. See the [managed settings docs](https://docs.anthropic.com/en/docs/claude-code/managed-settings) for platform paths.

**Headless / CI** has no interactive approval, so allowlist explicitly, set `"sandbox": true`, and deny `WebFetch`, `Bash(curl:*)`, and `mcp__*`. If you use `anthropics/claude-code-action`, pin `@v1.0.94`+ — earlier versions trusted any `[bot]`-suffixed actor (`checkWritePermissions` bypass, CVSS v4.0 7.8).

## Audit & monitoring

```bash
npx llm-safe-haven audit   # sandbox on? hook SHA256s match? settings wired? hook integrity?
```

Add a `PostToolUse` hook (catch-all matcher) that logs tool metadata to a file for post-session review — Write, Edit, MultiEdit, and Bash inputs are excluded from logging to avoid capturing secrets; the bash firewall already logs blocked commands to stderr.

## Quick reference: minimum viable hardening

If you do nothing else:

1. `"sandbox": true` in `~/.claude/settings.json`
2. `npx llm-safe-haven install` (bash firewall)
3. `"deny": ["Bash(curl:*)", "WebFetch"]` in permissions

Process isolation stops lateral movement, the firewall blocks piped execution, the denylist stops direct exfiltration.

## More

- [Threat Model](../threat-model.md) — attack surface & CVE registry
- [Supply Chain Defense](../supply-chain-defense.md) — npm / MCP vetting, real wave IOCs
- [Credential Management](../credential-management.md) — API key & secret handling
- [Claude Code changelog](https://code.claude.com/docs/en/changelog) · [security advisories](https://github.com/anthropics/claude-code/security/advisories)
- [Agent SDK secure deployment](https://platform.claude.com/docs/en/agent-sdk/secure-deployment)
