import path from 'node:path';
import type { Collector } from '../collector.js';
import type { ClientId, Scope, Severity } from '../types.js';
import { asStringArray, isObject } from '../util/fs.js';
import { readConfig } from './common.js';
import type { Scanner } from './index.js';

/**
 * Settings that switch off the "ask me first" step of other agents (Claude Code's are handled in checks/index.ts).
 *
 * Option names, checked against vendor documentation on 2026-12-27:
 *
 *  Codex   `approval_policy = "never"`, `sandbox_mode = "danger-full-access"` and `default_permissions = ":danger-full-access"`
 *          are in OpenAI's config reference and sample. A `[profiles.<name>]` table is read too, because older versions
 *          kept profiles in config.toml (the current docs use separate profile files).
 *  Gemini  `tools.allowed` (tools that skip confirmation) and `general.defaultApprovalMode` (default | auto_edit | plan)
 *          are documented. The current reference says YOLO "can only be enabled via command line", so `yolo` in a settings
 *          file, a top-level `approvalMode` and `tools.autoAccept` come from older docs and could NOT be confirmed in the
 *          current reference; they are still read, in case the user's version honours them, and findings say so.
 *          `approval_policy = { granular = { … } }` is NOT flagged: in that form `false` stops a kind of prompt from being
 *          shown to you and rejects it, which is stricter than asking, not looser (config reference, checked 2026-12-27).
 *  VS Code `chat.tools.terminal.autoApprove` (a map of command or /regex/ to true/false) and `chat.tools.urls.autoApprove`
 *          are in the AI settings reference; a catch-all entry that is true approves everything. `chat.defaultConfiguration.mode`
 *          = "autopilot" is NOT read: it is not in the current reference (autopilot is `chat.permissions.default`, read below).
 *  VS Code `chat.tools.global.autoApprove`, `chat.permissions.default` (default | autoApprove | autopilot),
 *          `chat.defaultConfiguration.approvals` (manual | assisted | allowAll) and `task.allowAutomaticTasks` (on | off)
 *          are documented. `chat.tools.autoApprove` is the pre-1.104 name of the global switch (renamed without
 *          migration), so it is reported at low severity. Whether VS Code honours these when they come from a
 *          workspace's .vscode/settings.json (rather than your own user settings) could not be confirmed; such findings
 *          are lowered and say so.
 *
 * Not covered: Codex `trust_level` for projects, Cursor and Windsurf auto-run modes (kept in app state, not in a plain
 * settings file), and command-line flags (`--yolo`, `--dangerously-bypass-approvals-and-sandbox`), which leave no trace in files.
 */

export interface ApprovalSetting {
  client: ClientId;
  scope: Scope;
  file: string;
  project?: string;
  ruleId: 'PERM-AGENT-BYPASS' | 'PERM-AUTO-TASKS';
  severity: Severity;
  title: string;
  /** `key = value`, as written. Never holds a secret. */
  evidence: string;
  detail?: string;
  /** How to turn the check back on. */
  remediation: string;
  /** The agent does not ask before running its tools. Feeds the dangerous-combination analysis. */
  noPrompts: boolean;
  /** Built-in capabilities this pre-approves: reaching the web, running shell commands. */
  grants: ('web' | 'shell')[];
  /** Commands still run in a sandbox with no network, so approvals being off does not give them a way to send data out. */
  sandboxed?: boolean;
  /** Where the value lives in a JSON/JSONC file, so a fix can remove it. Absent for TOML. */
  jsonPath?: JsonPath;
}

/** Same shape as fix/jsonedit's JsonPath (not imported, to keep the dashboard's type check away from the editor). */
type JsonPath = (string | number)[];

interface Where {
  scope: Scope;
  file: string;
  project?: string;
}

const UNCONFIRMED = 'This option name comes from older documentation and is not in the vendor\'s current reference; AI-BOM still reads it in case your version honours it.';
const WORKSPACE = 'VS Code may ignore this setting when it comes from a project folder (not confirmed), but a version that honours it would run unattended.';

/* ---------------- Codex (config.toml) ---------------- */

function codexTable(t: Record<string, unknown>, w: Where, profile?: string): ApprovalSetting[] {
  const out: ApprovalSetting[] = [];
  const never = t.approval_policy === 'never';
  const open = t.sandbox_mode === 'danger-full-access' || t.default_permissions === ':danger-full-access';
  const both = never && open;
  const who = profile ? ` in the "${profile}" profile` : '';
  const only = profile ? ` It applies when you start Codex with --profile ${profile}.` : '';
  // A profile is not active until chosen, so it never counts as "approvals are off" for the combination analysis.
  const base = { client: 'codex' as const, scope: w.scope, file: w.file, project: w.project, ruleId: 'PERM-AGENT-BYPASS' as const };
  const cap = (s: Severity): Severity => (profile && s === 'high' ? 'medium' : s);
  const file = w.file.replace(/^.*[\\/]/, '');
  if (never) {
    out.push({
      ...base,
      severity: cap(both ? 'high' : 'medium'),
      title: `Codex never asks before it acts${who}`,
      evidence: 'approval_policy = "never"',
      detail: `${both ? 'Together with the sandbox being off this is the same as running Codex with --yolo: nothing limits what a prompt-injected page or file can make it do.' : 'Codex runs commands without asking; only its sandbox limits what they can reach.'}${only}`,
      remediation: `In ${file}, set approval_policy = "on-request" (or delete the line) so Codex asks again. AI-BOM does not edit TOML files, so change it by hand.`,
      noPrompts: !profile,
      // Codex's own web search is hosted and is not gated by approvals; only its shell is unlocked.
      grants: profile ? [] : ['shell'],
      sandboxed: !profile && !open,
    });
  }
  if (open) {
    out.push({
      ...base,
      severity: cap(both ? 'high' : 'medium'),
      title: `Codex runs without a sandbox${who}`,
      evidence: t.sandbox_mode === 'danger-full-access' ? 'sandbox_mode = "danger-full-access"' : 'default_permissions = ":danger-full-access"',
      detail: `Every command it runs can read and change anything you can, and use the network.${both ? ' Approval prompts are off as well.' : ' You still get asked first, which is the only thing between a bad suggestion and your files.'}${only}`,
      remediation: `In ${file}, set sandbox_mode = "workspace-write" (or "read-only"), and remove any default_permissions = ":danger-full-access". AI-BOM does not edit TOML files, so change it by hand.`,
      noPrompts: false,
      grants: [],
    });
  }
  return out;
}

function codex(data: Record<string, unknown>, w: Where): ApprovalSetting[] {
  const out = codexTable(data, w);
  if (isObject(data.profiles)) for (const [name, t] of Object.entries(data.profiles)) if (isObject(t)) out.push(...codexTable(t, w, name));
  return out;
}

/* ---------------- Gemini CLI (settings.json) ---------------- */

const SHELL_TOOLS = /^(run_shell_command|ShellTool)(\(\*?\))?$/;
const WEB_TOOLS = /^(web_fetch|WebFetchTool|google_web_search|GoogleSearch|WebSearchTool)$/;

function gemini(data: Record<string, unknown>, w: Where): ApprovalSetting[] {
  const out: ApprovalSetting[] = [];
  const base = { client: 'gemini-cli' as const, scope: w.scope, file: w.file, project: w.project, ruleId: 'PERM-AGENT-BYPASS' as const };
  const general = isObject(data.general) ? data.general : {};
  const tools = isObject(data.tools) ? data.tools : {};
  const modes: [string, unknown, JsonPath, boolean][] = [
    ['general.defaultApprovalMode', general.defaultApprovalMode, ['general', 'defaultApprovalMode'], true],
    ['approvalMode', data.approvalMode, ['approvalMode'], false],
    ['tools.approvalMode', tools.approvalMode, ['tools', 'approvalMode'], false],
  ];
  const how = (key: string) => `Remove "${key}" from ${path.basename(w.file)} (the fix button does this and Undo puts it back); Gemini CLI then asks before running tools again.`;
  for (const [key, value, jsonPath, confirmed] of modes) {
    const v = typeof value === 'string' ? value.toLowerCase() : '';
    if (v === 'yolo') {
      out.push({
        ...base,
        severity: 'high',
        title: 'Gemini CLI approves every tool call without asking (YOLO mode)',
        evidence: `${key} = "yolo"`,
        detail: `Shell commands, file writes and web requests all run unattended, so a prompt-injected page or file can act on its own. Gemini's current reference says YOLO can only be switched on from the command line, so a version that ignores this value would still ask.${confirmed ? '' : ` ${UNCONFIRMED}`}`,
        remediation: how(key),
        noPrompts: true,
        grants: ['web', 'shell'],
        jsonPath,
      });
    } else if (v === 'auto_edit') {
      out.push({
        ...base,
        severity: 'low',
        title: 'Gemini CLI applies file edits without asking',
        evidence: `${key} = "auto_edit"`,
        detail: 'Edits are accepted automatically; shell commands and web requests still ask first.',
        remediation: how(key),
        noPrompts: false,
        grants: [],
        jsonPath,
      });
    }
  }
  for (const [key, value, jsonPath] of [['tools.autoAccept', tools.autoAccept, ['tools', 'autoAccept']], ['autoAccept', data.autoAccept, ['autoAccept']]] as [string, unknown, JsonPath][]) {
    if (value === true) {
      out.push({
        ...base,
        severity: 'low',
        title: 'Gemini CLI accepts tool calls it considers safe without asking',
        evidence: `${key} = true`,
        detail: `Calls Gemini judges to be low-risk (such as reading files) run without a prompt. ${UNCONFIRMED}`,
        remediation: how(key),
        noPrompts: false,
        grants: [],
        jsonPath,
      });
    }
  }
  const allowed = asStringArray(tools.allowed) ?? [];
  allowed.forEach((tool, i) => {
    const t = tool.trim();
    const shell = SHELL_TOOLS.test(t);
    if (!shell && !WEB_TOOLS.test(t)) return;
    out.push({
      ...base,
      severity: shell ? 'medium' : 'low',
      title: shell ? 'Gemini CLI may run any shell command without asking' : `Gemini CLI may use ${t} without asking`,
      evidence: `tools.allowed: "${t}"`,
      detail: shell ? 'The shell tool is on the allowed list with no command limit, so it skips confirmation for every command.' : 'This tool reaches the web, so a prompt injection can make it fetch (and send data to) any address without a prompt.',
      remediation: `Remove "${t}" from tools.allowed (or limit it, for example run_shell_command(git status)). The fix button does this and Undo puts it back.`,
      noPrompts: false,
      grants: [shell ? 'shell' : 'web'],
      jsonPath: ['tools', 'allowed', i],
    });
  });
  return out;
}

/* ---------------- VS Code (settings.json) ---------------- */

/** `true`, or the object form `{ approve: true }` / `{ approveRequest: true }`. */
const approves = (v: unknown): boolean => v === true || (isObject(v) && (v.approve === true || v.approveRequest === true));
// A pattern that matches any command: a regex such as .* or .+ between slashes (with or without ^ and $), or a bare *.
const TERMINAL_CATCH_ALL = /^(?:\*|\/\^?(?:\.[*+]|\[\\s\\S\][*+])\$?\/[a-z]*)$/;
/** An address pattern that matches every site. */
const URL_CATCH_ALL = /^(?:\*{1,2}|\*:\/\/\*(?:\/\*)?|https?:\/\/\*{1,2}(?:\/\*{1,2})?)$/;

function vscode(data: Record<string, unknown>, w: Where): ApprovalSetting[] {
  const out: ApprovalSetting[] = [];
  const user = w.scope === 'user';
  const base = { client: 'vscode' as const, scope: w.scope, file: w.file, project: w.project };
  const how = (key: string) => `Remove "${key}" from ${path.basename(w.file)} (the fix button does this and Undo puts it back). In VS Code you can also switch off "Auto approve all tools" in the Chat permissions menu.`;
  const note = user ? '' : ` ${WORKSPACE}`;
  const bypass = (key: string, value: string, title: string, severity: Severity, detail: string, jsonPath: JsonPath, active = user): void => {
    out.push({ ...base, ruleId: 'PERM-AGENT-BYPASS', severity: user ? severity : severity === 'high' ? 'medium' : severity, title, evidence: `${key} = ${value}`, detail: detail + note, remediation: how(key), noPrompts: active, grants: active ? ['web', 'shell'] : [], jsonPath });
  };
  if (data['chat.tools.global.autoApprove'] === true) {
    bypass('chat.tools.global.autoApprove', 'true', 'VS Code agent mode approves every tool without asking', 'high', 'Terminal commands, file edits, web requests and MCP tools run unattended, so a prompt-injected page or file can act on its own.', ['chat.tools.global.autoApprove']);
  }
  if (data['chat.tools.autoApprove'] === true) {
    bypass('chat.tools.autoApprove', 'true', 'VS Code has the old "approve every tool" setting switched on', 'low', 'VS Code 1.104 renamed this to chat.tools.global.autoApprove without carrying the value over, so current versions most likely ignore it. An older VS Code would approve every tool. Remove it so it cannot come back after a downgrade.', ['chat.tools.autoApprove'], false);
  }
  const perm = data['chat.permissions.default'];
  if (perm === 'autoApprove' || perm === 'autopilot') {
    bypass('chat.permissions.default', JSON.stringify(perm), `New VS Code chat sessions start with ${perm === 'autopilot' ? 'autopilot' : 'all tools approved'}`, 'high', 'Every new chat starts in a mode that does not ask before acting.', ['chat.permissions.default']);
  }
  const cfg = data['chat.defaultConfiguration'];
  if (isObject(cfg) && cfg.approvals === 'allowAll') {
    bypass('chat.defaultConfiguration.approvals', '"allowAll"', 'New Copilot sessions in VS Code start with every tool approved', 'high', 'Every new session starts in a mode that does not ask before acting.', ['chat.defaultConfiguration', 'approvals']);
  }
  // A catch-all in the per-command / per-address lists approves everything, whatever the other entries say.
  const term = data['chat.tools.terminal.autoApprove'];
  if (isObject(term)) {
    for (const [pattern, v] of Object.entries(term)) {
      if (!TERMINAL_CATCH_ALL.test(pattern.trim()) || !approves(v)) continue;
      out.push({
        ...base,
        ruleId: 'PERM-AGENT-BYPASS',
        severity: user ? 'high' : 'medium',
        title: 'VS Code agent mode runs every terminal command without asking',
        evidence: `chat.tools.terminal.autoApprove: ${JSON.stringify(pattern)} = true`,
        detail: `The entry matches every command, so the terminal tool never asks (the default list that holds back rm, curl and similar is overridden for anything it also matches).${note}`,
        remediation: how(`chat.tools.terminal.autoApprove" entry "${pattern}`),
        noPrompts: false,
        grants: user ? ['shell'] : [],
        jsonPath: ['chat.tools.terminal.autoApprove', pattern],
      });
    }
  }
  const urls = data['chat.tools.urls.autoApprove'];
  if (isObject(urls)) {
    for (const [pattern, v] of Object.entries(urls)) {
      if (!URL_CATCH_ALL.test(pattern.trim()) || !approves(v)) continue;
      out.push({
        ...base,
        ruleId: 'PERM-AGENT-BYPASS',
        severity: user ? 'medium' : 'low',
        title: 'VS Code agent mode fetches any web address without asking',
        evidence: `chat.tools.urls.autoApprove: ${JSON.stringify(pattern)} = true`,
        detail: `The entry matches every address, so a prompt-injected page can make the agent fetch (and send data to) any site without a prompt.${note}`,
        remediation: how(`chat.tools.urls.autoApprove" entry "${pattern}`),
        noPrompts: false,
        grants: user ? ['web'] : [],
        jsonPath: ['chat.tools.urls.autoApprove', pattern],
      });
    }
  }
  if (data['task.allowAutomaticTasks'] === 'on') {
    out.push({
      ...base,
      ruleId: 'PERM-AUTO-TASKS',
      severity: user ? 'medium' : 'low',
      title: 'VS Code runs "run on folder open" tasks without asking',
      evidence: 'task.allowAutomaticTasks = "on"',
      detail: `Any trusted folder whose tasks.json has "runOn": "folderOpen" runs its command the moment you open it.${note}`,
      remediation: `Remove "task.allowAutomaticTasks" from ${path.basename(w.file)} (the default is "off", which asks once per folder). The fix button does this and Undo puts it back.`,
      noPrompts: false,
      grants: [],
      jsonPath: ['task.allowAutomaticTasks'],
    });
  }
  return out;
}

/**
 * Every approval-off setting in one parsed config. `file` decides the reader (config.toml is Codex, a settings.json
 * under .gemini is Gemini CLI, anything else is VS Code), so a fix can run the same check on the file again.
 */
export function approvalSettings(data: Record<string, unknown>, w: Where): ApprovalSetting[] {
  const base = path.basename(w.file);
  const dir = path.basename(path.dirname(w.file));
  if (base === 'config.toml') return codex(data, w);
  if (dir === '.gemini') return gemini(data, w);
  return vscode(data, w);
}

const VSCODE_FLAVORS = ['Code', 'Code - Insiders', 'VSCodium'];

async function read(col: Collector, file: string, w: Omit<Where, 'file'>): Promise<void> {
  const data = await readConfig(col, file);
  if (!data) return;
  for (const s of approvalSettings(data, { ...w, file })) {
    // The title names a Codex profile, so the same line in a profile and at the top level are two settings.
    if (!col.approvals.some((x) => x.file === s.file && x.evidence === s.evidence && x.ruleId === s.ruleId && x.title === s.title)) col.approvals.push(s);
  }
}

export const approvalScanner: Scanner = {
  id: 'generic',
  async scanUser(col) {
    const w = { scope: 'user' as const };
    await read(col, path.join(col.ctx.home, '.codex', 'config.toml'), w);
    await read(col, path.join(col.ctx.home, '.gemini', 'settings.json'), w);
    for (const f of VSCODE_FLAVORS) await read(col, path.join(col.ctx.appSupport, f, 'User', 'settings.json'), w);
  },
  async scanProject(col, dir) {
    if (path.resolve(dir) === path.resolve(col.ctx.home)) return; // the home folder is read as user level above
    const w = { scope: 'project' as const, project: dir };
    await read(col, path.join(dir, '.codex', 'config.toml'), w);
    await read(col, path.join(dir, '.gemini', 'settings.json'), w);
    await read(col, path.join(dir, '.vscode', 'settings.json'), w);
  },
};
