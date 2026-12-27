# Handoff: cloud session → local Claude

Written 2026-10-01 at the end of the Claude Code (cloud) session that built most of AI-BOM, and updated the same day after a local session on the user's Mac. Read with `CLAUDE.md`.

## Where things stand

Work happens on **`main`**. `features-addition` (formerly `claude/modest-ramanujan-d3i68v`) holds the same history up to the handoff. At handoff both included the user's latest commits (up to `50a99b8`). As of 2026-12-27 (branch `claude/project-thread-uxxxsg`, three passes after `52df057`): `npm test` runs 447 unit tests in 39 files; the browser suite (`npm run test:e2e`, 88 `test(` blocks in `e2e/dashboard.e2e.ts`) needs Chromium and was not run in those passes.

Built and pushed, roughly in order:

1. **Core scanner and dashboard.** Inventory across Claude Code/Desktop, Cursor, VS Code, Windsurf, Zed, Gemini CLI, Codex, Goose and more. Also covers the map, findings with OWASP LLM/Agentic Top 10 mapping, CVE checks (bundled advisories, OSV, NVD), CycloneDX/SARIF/HTML/Markdown reports, and doctor.
2. **Features 1–11.**
   - Fix-it-for-me with snapshots/undo.
   - Watch mode.
   - Pre-flight `check`.
   - Dangerous combinations / blast radius.
   - Trust signals.
   - Session-log usage and per-call audit.
   - Wider inventory: models, keys, apps, browser extensions.
   - Reports.
   - Signed advisory feed.
   - Triage.
   - Plain-language `explain` (opt-in).
3. **Tool behavior and hooks.** Each tool's code is compared with its description (the "weather tool that exfiltrates" case). Hooks are explained in plain words, and telemetry/OTEL export is detected.
4. **Persistence.** Everything lives in `~/.ai-bom`. `ai-bom state [export|import]`, preferences on the server, scan history.
5. **The second feature list** (the user's picks 2, 3, 4, 5, 9, 10, 12, 13):
   - safe add/upgrade (`ai-bom add|upgrade`);
   - activity timeline and incident mode;
   - context cost;
   - sandboxed live inspection;
   - dependency check;
   - menu bar plugin and VS Code/Cursor extension;
   - security score with trend and next best step;
   - Codex/Gemini logs and Windows paths.
6. **Baselines.**
   - MITRE ATLAS techniques on every finding, plus an ATLAS matrix view.
   - NIST AI RMF 1.0 and ISO/IEC 42001 Annex A controls, checked from scan evidence. Controls a scan can't see are answered by the user: `ai-bom baseline …`, the **Baselines** tab, stored in `attestations.json`.
7. **The user's own commits.**
   - `scripts/dummy-real.ts` (`npm run dummy`) plants removable dummy assets in the real home folder.
   - Dashboard accessibility/contrast/responsive fixes (`3716319`): a keyboard-navigable tab bar (now `TabBar.tsx`; the tab list and labels live in `nav.ts`), and the coarse-pointer sizes.
   - `c43dd56` … `50a99b8`:
     - fixes for two failing tests;
     - dialog focus/inert handling and an axe-clean browser test suite (`npm run test:e2e`);
     - CI on Linux and macOS (`.github/workflows/ci.yml`);
     - Baselines improvements: remembered view/filter, per-group progress, fix buttons, re-check after 90 days;
     - findings-over-time chart in History;
     - bulk triage;
     - command palette (Ctrl/Cmd+K);
     - **Safeguards** tab (protections, folder pre-flight, diagnostics);
     - first-run welcome.
   - These were written outside the cloud session; read them before changing those areas.

## Decisions already made

- **MCP gateway** (a proxy enforcing policy on every call): deferred. It would be a separate product, not part of this scanner.
- **Baselines framing.** NIST/ISO are organizational standards. We check what one machine can show and ask the user about the rest. It is never presented as compliance or certification. Control titles are paraphrases; ISO text is copyrighted, so don't paste it.
- **ATLAS mappings** must use IDs from the official ATLAS data. To regenerate `src/frameworks/atlas-data.ts`, download `dist/v6/ATLAS-<version>.yaml` from github.com/mitre-atlas/atlas-data and re-run the extraction (tactics via "achieves" relationships, subtechniques via "specializes").
- **Single user, local first.** No accounts, no telemetry, no uploads except explicit opt-ins.

## Verified locally on macOS (2026-10-01)

Everything below was run for real on the user's Mac, with scratch state (`AI_BOM_HOME`, a fake `$HOME`, fake keys) and cleaned up afterwards:

- **Online lookups** (`scan --online`): OSV.dev and NVD both answer. On 3 real MCP packages: 8 known CVEs plus 45 low `VULN-POSSIBLE` findings. That is noisy, so NVD keyword matching may deserve tightening.
- **`sandbox-exec` inspection**: `test/inspect.test.ts` runs (not skipped) and passes on macOS. The profile also blocks network, writes to `~` and reads of `~/Library/Keychains` against the real home.
- **Keychain**: the real `security` store round-trips awkward passwords, the `ai-bom-secrets` launcher works, and `fix` → `undo` restores the file and deletes the item. Cosmetic: undo restores the value but reformats the JSON whitespace, and a project `.mcp.json` secret is filed under `ai-bom/claude-code-<project>/…`.
- **Menu bar plugin**: install, run and uninstall work against a fake xbar folder (`HOME` override); the output format is right. Not seen rendering, because SwiftBar/xbar are not installed.
- **launchd watch service**: `watch --install` loads, runs once (exit 0), logs, and `--uninstall` removes it.
- **VS Code extension**: built, and activated in the real VS Code through `--extensionDevelopmentPath` plus an `--extensionTestsPath` runner (use short `--user-data-dir` paths; macOS socket paths are limited to about 103 characters). It registered all 3 commands and showed correct diagnostics on the right lines. Cursor is untested.

Still not verified:

- Windows: covered with a synthetic home only.
- The extension: `aiBom.command` is split on spaces (a path with a space breaks), and its fix command runs `ai-bom fix <id>` without the workspace folder.
- The newly added agent clients (below) follow vendor docs; none of those tools are installed on the user's Mac, so no real-install check yet.

## Claude Desktop and other agents (added 2026-10-01)

- **Claude Desktop account skills and plugins** (`src/scanners/claude-desktop.ts`): reads `local-agent-mode-sessions/skills-plugin/<account>/<org>/{manifest.json,skills/}` and `local-agent-mode-sessions/<account>/<org>/rpm/` (plugins). Skills merge with Claude Code's `~/.claude/skills/synced/…` copy (one asset, two occurrences); Desktop-only built-ins such as `schedule` and `setup-claude` are new. The manifest gives who made each skill (`creatorType` user/anthropic) and the enabled flag. A skills folder the manifest does not list is still shown, with a note.
- **Connectors cannot be read from Desktop.** Desktop's `claude_desktop_config.json` has no `mcpServers` here, and the claude.ai connector list is fetched from the server and not stored locally (the claude.ai web cache in `IndexedDB` is partial and may hold conversation data; do not mine it). The only complete source is the claude.ai API with the OAuth token in Desktop's `config.json`. That would be credential use, so it needs an explicit opt-in design. Today's connector sources are Claude Code's `claudeAiMcpEverConnected` and `mcp-needs-auth-cache.json`, plus the manual `ai-bom connectors add`.
- **New or extended clients** (paths from vendor docs): GitHub Copilot CLI (`~/.copilot/mcp-config.json`, `.github/mcp.json`; the shared project `.mcp.json` stays under Claude Code on purpose), Gemini CLI skills (`~/.gemini/skills`, `.gemini/skills`), Windsurf also at `~/.config/devin/mcp_config.json`, and opencode's plural `agents/ commands/ skills/ plugins/` folders in `~/.config/opencode` and `.opencode/` (plugin code files are listed as plugins).
- **Added 2026-10-02 (from current vendor docs, not real installs)**: Amp (`amp.mcpServers` is a literal dotted key, so it has its own reader), Factory Droid (`.factory/`), Qwen Code (`.qwen/`, `QWEN.md`), JetBrains Junie (`.junie/mcp/mcp.json`, `.junie/AGENTS.md`), Augment/Auggie (`~/.augment/settings.json`, rules), Trae (project `.trae/` only), and Aider (no MCP; plaintext keys in `.aider.conf.yml` become key assets, `read:` files are checked as instructions). Windsurf now also reads the Devin-era `.devin/{rules,workflows,skills,hooks.json}` and `~/.codeium/windsurf/{skills,hooks.json}`; Codex reads `hooks.json`; Copilot CLI reads `~/.copilot/skills`.
- **Still unconfirmed or skipped**: Kiro hooks (`.kiro/hooks/*.json`) and skills, Qwen extensions, Factory hooks and plugins, Codex inline `[hooks]` tables in `config.toml`, Trae user-level MCP (not a plain file), Amp user skills location, and Windows paths for the new clients. Skills/hooks/plugin locations for Cursor, Codex and Copilot CLI are now confirmed from docs except where listed. ChatGPT desktop shows up only as an installed app (its connectors are probably account-side), and Ollama has no MCP config (check whether an exposed `OLLAMA_HOST` is flagged).

## Skill checks and rough edges (added 2026-10-02)

- **`ai-bom check` takes more than a repo**: a skill folder (SKILL.md at its root), a single SKILL.md, a `.zip`/`.skill` download, or a repo that keeps skills outside the usual folders (`src/preflight.ts`, `extraSkillDirs` in `scan.ts`, `addSkillFolder` in `scanners/common.ts`). Symlinks are never followed. `extractZip` (`pkgfetch.ts`) counts bytes actually written, because a zip header's sizes are only claims (a test builds a bomb to prove it).
- **`CONTENT-NOT-INSPECTED`**: a file over 1 MB, or a skill with more than `SKILL_FILE_CAP` (200) files, is reported instead of silently skipped, and `check` says "review", never "safe", while anything is unread. It maps to no ATLAS technique on purpose (a coverage gap, not an attack). It is also raised for a project MCP server whose entry point cannot be found or whose code was only partly read (a symlink, a file over 2 MB, more files or tools than the limits, a schema defined in another module), for text over 8 KB in a tool definition, for a command over 8 KB (only its start and end are read), and for symlinks in a checked folder. Pre-flight reads a command the way a shell does (`src/checks/commands.ts`), never with one big regex, and every scan of repository text is length-bounded (see `test/review-fixes.test.ts` for the time-bound tests).
- **`CONTENT-PERSISTENCE`** (`src/checks/persistence.ts`, ATLAS AML.T0081): writes to shell startup files, SSH keys, cron, launchd, systemd, git hooks and AI tool settings, in scripts and fenced code blocks only (prose is masked). Shell profiles and `.mcp.json` are medium (setup skills do this legitimately); the rest are high.
- **Undo is byte-exact** when the file is unchanged since the fix: the snapshot keeps only the changed region (`splices`), with Keychain secrets replaced by a placeholder. Otherwise it falls back to value-level undo.
- **`VULN-POSSIBLE`** needs the contiguous product phrase and is dropped when NVD ties the CVE to another product; several unconfirmed matches collapse into one finding per package.
- **Dashboard**: the Findings card's total, severity counts, "N muted by you" and the score all open the Findings tab (one-shot severity filter).

Verified against a recorded SkillSpector report (Apache-2.0; ideas only, no code copied). Built since (each has its own test file and was checked against the user's real home for false positives):

- **Settings** (`SETTINGS-ENV-INJECTION`, `SETTINGS-TRAFFIC-INTERCEPT`, `PERM-BROAD-DIRS` in `checks/index.ts`): `LD_PRELOAD`/`DYLD_*`/`BASH_ENV`/`PYTHONSTARTUP`, `NODE_OPTIONS` that loads code, remote proxies, certificate checks off or extra CAs, and `additionalDirectories` covering home, `/` or credential folders. `disableAllHooks` was left out: how it combines across scopes is unclear.
- **Hidden instructions** (`CONTENT-HIDDEN-INSTRUCTION`, `checks/hidden.ts`): directives in HTML comments, letter-spaced text, base64 that decodes to commands, and safety-off phrases addressed to the model. The bare word "jailbreak" is deliberately not flagged (it hit a real security skill).
- **Look-alike names** (`TRUST-TYPOSQUAT-SKILL`, `SKILL-DEP-TYPOSQUAT`, `SKILL-DEP-UNPINNED`, `checks/skillsupply.ts`): one slip from a well-known skill/plugin/package name (neighbouring-letter swaps count as one). Two slips on long names was tried and dropped: it matched three unrelated real skills. The known-name lists are short on purpose; extend them with names you are sure of.
- **Concealed binaries** (`SKILL-BINARY`, `checks/binaries.ts`): ELF/Mach-O/PE/WebAssembly, `.pyc`/`.class`, macro Office files, recognised by first bytes; a program with a harmless name is high. It looks inside `__pycache__`, which `walkFiles` skips. Only exercised on synthetic files; the user's real skills ship none.

Still to do from it: registry redirection (`.npmrc registry=`, `pip --index-url`, `NPM_CONFIG_REGISTRY`), skill-script code checks (dynamic `exec`/`eval`, `pickle.load`, whole-environment copies), and an optional LLM `--review` pass that may only annotate findings. New ATLAS IDs must be checked against the official data first. A known unrelated issue: the Map tab has colour-contrast failures (`.view-switch > .meta`, `.count-pill`) that no e2e audit covers.

## Dashboard UI rework (added 2026-10-03)

Desktop only. Mobile was dropped from the brief, but the e2e suite still checks 320px for horizontal scroll, so keep that passing. Design reviews used the `better-*` skills; the design-system pass is `262d538`, the UI rework is `5238a8a`.

- **Navigation lives in the URL** (`web/src/nav.ts`, `navigate()` in `App.tsx`). `#<tab>` plus optional `?a=<asset id>&k=<kind,kind>`. Opening a view or an asset pushes a history entry; filters replace the current one; `popstate` restores everything. `history.state.trail` is the chain of assets opened by following links inside the pane (it drives the pane's **Back to …** button). `siblings` (in memory, not the URL) is the list an asset was opened from, for ‹ › and the `[` / `]` keys.
- **Details pane replaces the drawer** (`components/AssetPane.tsx`, was `AssetDrawer.tsx`). Non-modal `<aside>` beside the page (sticky, `--pane-w`), floating over the page below 1100px. Sections: Overview, Findings, Details, Where (jump chips with scroll-spy). Focus moves to the title on open and returns to the opener on close; Escape works from inside the pane. Sheets (fix, explain, add…) still make the whole `.workspace` inert.
- **Tabs** (`components/TabBar.tsx`): every tab shows while it fits; the rest move into a **More** menu only when the bar is too narrow, and the open view always stays in the row. Widths come from a hidden copy (`.tabs-measure`, width 0). The bar is sticky under the top bar.
- **Findings are grouped by cause** (`FindingsList.tsx`): key = rule + advisory + title minus its "(used by …)" suffix. One row per issue with a count, collapsed by default; the group checkbox selects all its findings, so bulk triage still works per finding. A single-finding group shows its fix button inline.
- **Dashboard top** (`Summary.tsx`): score ring, findings card, "Fix these first" (top 3 of `score.next`), and a compact stat strip with a tint on categories holding critical or high findings. `.summary` is a container, so the layout reflows when the pane narrows the page.
- **Filters** (`FilterMenu.tsx`): Inventory type / AI tool / sort are popovers with counts (type and tool take several choices). The Name column shrinks with an ellipsis and Changed / Scope drop out (container queries on `.table-wrap`) so Risk stays in view beside the pane.
- **Maps**: connectors that end at critical or high assets are drawn warm, those cards get a soft ring, a caption says what is highlighted, column titles stay pinned, and the open asset is marked. `.flow { overflow: clip }` (not `hidden`) so the sticky titles work.
- **Tokens**: colors are declared once with `light-dark()`; the theme switch only sets `color-scheme` (`system`, or `data-theme`). `--control-border` (3:1) is for controls, `--axis` for meaningful lines. Type sizes are `--text-xs … --text-xl`; curves are `--ease`, `--ease-out`, `--ease-sheet`; press scale is `--press` / `--press-lg`.

Gotchas found the hard way: several short class names are global (`.ring`, `.more`) and silently collide with older rules, so prefix new ones. The e2e tests open findings groups with `showFindings()` and tick groups with `pickGroups()`; the inert container is `.workspace`, not `main`.

Known and left alone: dimmed map cards (`.ccard.faded`, opacity 0.42) fail color contrast while another card is hovered; toasts still use keyframes; `.expander` and `.finding-wrap` animate `grid-template-rows`. Not checked: motion at 10% speed, 200% zoom, the sticky map titles while scrolled, RTL.

## Approved state and baseline diffs (added 2026-12-27)

- **Pins** (`src/trust/pins.ts`, `content.ts`): trust on first use. `fingerprintAssets` (always runs in `scan`) puts `Asset.hashes` and `Asset.identity` on assets: MCP servers (`tool:<name>`, `live:<name>` from `inspect`, `config`, `where`), skills/agents/commands/instructions (`file:<rel path>`), hooks (`command`, `script:<project-relative | plugin:<market>/<name>/<path> | ~ path>`). Pin parts are `tool: live: file: script: command` and, for MCP servers only, `config` (command, args, version, address, variable names); `where` is your own setting and feeds only `diff`. Hashes are 128 bits (`longHash`); `sameHash` accepts an older 12-char prefix. **Id vs identity:** a hook's id contains its command and a server's id its command/args/version, so editing them changes the id. `Asset.identity` (kind + name + config file, hook: file + jsonPath) is computed during the scan (paths still whole) and stored in each pin entry; `checkApprovals` matches an asset with no entry to an unmatched entry with the same identity and reports it as changed (an untracked predecessor stays untracked); `approveAssets(file, assets, allInventoryAssets)` removes the predecessor. `checkApprovals` adopts unseen assets, never overwrites an approval (it only re-records an unchanged one under a newer scheme), and reports `TRUST-TOOLS-CHANGED` (servers) / `TRUST-CONTENT-CHANGED` (everything else) on every scan until `ai-bom pin`. A server whose approved tools are no longer readable is reported ("tools no longer readable", low; `Approval.unreadable`); with `toolAnalysis: false` tool parts are ignored; a server pinned before its tools were readable takes them in silently the first time (no `tool:` parts recorded yet). Stored in `pins.json` (hashes only, in `state export/import`, validated by `cleanPins`; import drops `untracked`, empty entries and other-scheme entries and reports counts). **Bump `HASH_VERSION`** when the way a part is read or hashed changes; entries carry their own `hashVersion` and old ones are compared through `alignLegacy` (quiet re-record when unchanged, still reported when changed, `pins.json.bak` written). **Bump `ANALYZER_VERSION`** when code reading tools from server source changes what it extracts (entries record `analyzer`; changed tool hashes are re-recorded with a note, added/removed tools still reported). A corrupt or unreadable `pins.json` is an error (`approvals.error`; scan adopts nothing, `pin` refuses). The old `tool-hashes.json` is ignored (first scan adopts, with a note) and never deleted.
- Skipped on purpose: `live:` parts first seen after an `inspect` are adopted silently; plugins/extensions are not hashed themselves (their bundled skills, hooks and servers are); remote servers' tool lists are never fetched; a hook's matcher is not pinned (only its command and scripts); a token typed into the name of a folder that holds an asset is not masked in `occurrences[].source` (fixes need the path).
- **Diff** (`src/diff.ts`): `ai-bom diff`, and `check --baseline` (verdict and exit code about new findings plus `BASELINE-NEW-ASSET` / `BASELINE-CHANGED-ASSET` (medium) for new or changed servers, hooks, skills, agents, commands, instructions and plugins; `--fail-on-verdict`; exit 3 for an unusable baseline or any internal failure; `loadInventoryFile` validates every entry). Findings are keyed without `:line` and matched with counts. Assets match by id, then kind + name + project-relative path, so baselines survive a different checkout. Action inputs `baseline`, `baseline-dir`, `fail-on-new` (validated by `scripts/ci/validate.sh`; verdict mapping `verdict.sh`, thresholds `gate.sh`, all tested in `test/diff.test.ts`); `.pre-commit-hooks.yaml` uses `language: system` (needs `ai-bom` on PATH; the repo is not buildable by pre-commit's node installer because `dist/` is not committed).
- One-arg `ai-bom diff <old.json>` compares with a fresh scan: `last-scan.json` only keeps ids and names (and is overwritten on every scan), so there is no useful stored "latest scan" to diff against.
- Not done: dashboard UI for "changed since approved" (it shows as an ordinary finding; accepting it in the dashboard approves it); SPDX/VEX.

## Review passes of 2026-12-27 (pre-flight, rug pulls, secrets at rest, approvals)

Three passes driven by an audit of the repo against the 2026 AI-security landscape (notes outside the repo). Each rule has a `RULES` entry, a `RULE_ATLAS` entry (a test checks the ATLAS ids exist), OWASP ids, tests and a README row.

- **Pre-flight fixes** (`f4db009`): `HOOK-INLINE-CODE`, `PLUGIN-PROJECT-MARKETPLACE`, `.vscode/tasks.json` and all config read with `jsonc-parser`, unparsable or oversize config reported as `CONTENT-NOT-INSPECTED`, relative script paths and `${workspaceFolder}`/`${CLAUDE_PROJECT_DIR}` resolved inside the project. Tests: `preflight-bypass.test.ts`.
- **Tool schemas** (`f4db009`): `src/analysis/schema.ts` pulls parameter names, descriptions, defaults and enums out of zod, JSON Schema, FastMCP/pydantic and the live `inspect` schema; `MCP-TOOL-POISONING` scans them. Tests: `tool-schema.test.ts`.
- **Rug pulls and diffs** (`ebd6dcb`): see "Approved state and baseline diffs" above. New commands: `ai-bom pin [name|id|--all|--plugin <name>|--kind <kind>]`, `ai-bom unpin`, `ai-bom diff <old.json> [new.json]`, `ai-bom check --baseline <file>` (+ `--fail-on-verdict`). New files: `pins.json`. Rules: `TRUST-TOOLS-CHANGED`, `TRUST-CONTENT-CHANGED`.
- **Verdict semantics** (`verdictOf` in `src/preflight.ts`): `dangerous` if any active finding is high or critical, `review` if any is medium or anything was `CONTENT-NOT-INSPECTED`, else `safe`. With `--baseline`, the verdict and exit code are computed from the NEW findings only. Pre-flight (`projectOnly`) never reads user config, logs or history, so `LOG-SECRET-AT-REST` does not apply to it; project-level approval settings do.
- **Secrets at rest** (`LOG-SECRET-AT-REST`, `src/analysis/atrest.ts`): counts and paths only. Covers transcripts enumerated by `logSources` (all ages, files of any size), `~/.claude/history.jsonl` and `~/.codex/history.jsonl`, shell history (`~/.zsh_history`, `~/.bash_history`, fish, PowerShell) and Claude `permissions.allow` rules (from `col.settings`). Transcripts match only known token formats (`tokenMatches` in `util/secrets.ts`); shell history and rules also match `KEY=value`, `Bearer …`, `--password …` and `scheme://user:pw@host` (`commandMatches`). Reads the newest 64 MiB of a file in 1 MiB windows with a 4 KiB overlap, 512 MiB and 20 s per scan, `O_NOFOLLOW`, no symlinked directories; counts per unchanged file are cached in `~/.ai-bom/cache/atrest.json` (counts only). What was left unread shows up under coverage gaps. `Inventory.secretsAtRest` carries the per-file counts. Severity: transcripts low (medium when other users can read the file), shell history medium, approval rules medium (high in a project's committed `settings.json`). Fixes: `quarantine` for a transcript (moves it to `~/.ai-bom/quarantine`, undo moves it back; the file keeps its secrets there) and `settings` for approval rules (removes the rules that hold a secret; the snapshot Undo needs keeps them, owner-only). Shell history is never edited automatically. Skipped on purpose: `$HISTFILE` elsewhere, Codex `rules/*.rules`, Gemini policies, SQLite-backed agents. Review fixes (`secrets-hardening.test.ts`): `redactText` now also masks command-line credentials (so every finding, asset and activity string goes through it) and `maskValue` keeps no prefix or length; `redactLine` decodes each JSON string before masking; transcripts are unescaped (`unescapeJsonText`) and matched in 64 KB pieces (`matchInChunks`) with the clock checked between pieces; every pattern quantifier is bounded (timing tests use 1 MB of hostile text); agents take turns under the byte budget; `ai-bom undo --forget <snapshot>` deletes a snapshot that holds a removed secret. Reach analysis keys settings by client and project, built-in legs from "prompts off" only complete a combination two servers started, Codex's hosted web search and no-network sandbox are not ways out, and a trifecta that already counts the built-in shell replaces the duplicate COMBO-SHELL-UNTRUSTED. Not flagged on purpose: Codex `approval_policy = { granular = … }` (false rejects a prompt) and VS Code `chat.defaultConfiguration.mode` (not in the current reference). Tests: `secrets-at-rest.test.ts` (fixture helper `plantSecretsAtRest` in `test/fixture.ts`; kept out of `buildFixture`).
- **Approval modes of other agents** (`PERM-AGENT-BYPASS`, `PERM-AUTO-TASKS`, `src/scanners/approvals.ts`, results in `Collector.approvals`): Codex `approval_policy = "never"` / `sandbox_mode = "danger-full-access"` / `default_permissions = ":danger-full-access"` (also under `[profiles.*]`), Gemini CLI `general.defaultApprovalMode` (yolo, auto_edit), `tools.allowed` with an unrestricted shell or web tool, `tools.autoAccept`, VS Code `chat.tools.global.autoApprove`, `chat.permissions.default`, `chat.defaultConfiguration.approvals`, `task.allowAutomaticTasks`. **Confirmed in vendor docs on 2026-12-27:** the Codex keys, `general.defaultApprovalMode` and `tools.allowed`, the VS Code keys above. **Not confirmed:** Gemini's current reference says YOLO is command-line only, so `yolo` in a settings file, top-level `approvalMode` and `tools.autoAccept` are read from older docs and the finding says so; VS Code's `chat.tools.autoApprove` is the pre-1.104 name (low); whether VS Code honours these from a project's `.vscode/settings.json` is unknown, so project-level findings are lowered and say so; Codex project `.codex/config.toml` is read tolerantly. Fix button only for JSON/JSONC (removes the key through `applyFix`, undo is byte-exact); Codex TOML has no safe editor here, so findings give manual steps. Not covered: Codex `trust_level`, Cursor/Windsurf auto-run (app state), CLI flags (`--yolo`). Tests: `agent-approvals.test.ts`.
- **Reach and combinations** (`src/analysis/reach.ts`): `noPrompts` now also comes from `Collector.approvals` (user-level for the client, project-level for that project only). When prompts are off, or an allow rule pre-approves them (Claude `WebFetch`, `WebSearch`, bare `Bash`; Gemini `tools.allowed`), the client's built-in web and shell tools (`BUILTIN` table) become legs of `COMBO-LETHAL-TRIFECTA` / `COMBO-SHELL-UNTRUSTED`; with prompts on they are not counted (each use is the user's call), so existing combinations are unchanged. Built-in legs are never put in `related`. Only agents that already have at least one MCP/connector asset get a combination finding.

## Open items and ideas

- The user asked "I do not see any Governance tab?". The tab is called **Baselines** (between Findings and Activity). Offer to rename it to "Governance" if they prefer.
- The user's Mac had uncommitted edits that blocked a `git pull` (advised: `git stash`, pull, `git stash pop`). Their later pushes suggest it was resolved. If `git stash list` still shows an entry, check with the user before dropping it.
- Possible next steps, none requested yet:
  - the not-yet-covered agents and the unconfirmed skills/hooks paths above;
  - tighten `VULN-POSSIBLE` noise from NVD keyword matches;
  - a baselines section in the HTML/Markdown reports;
  - an ATLAS Navigator layer export;
  - the NIST AI 600-1 (GenAI profile) mapping.

## Quick verification after pulling

```bash
git log --oneline -5           # should include "Read Claude Desktop account skills/plugins; fill agent config gaps"
npm install && npm run typecheck && npm test && npm run build
npm start                      # dashboard; check the Baselines tab
npx tsx src/cli.ts baseline    # same in the terminal
```
