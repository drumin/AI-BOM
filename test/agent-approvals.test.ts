import { beforeEach, describe, expect, it } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { scan } from '../src/scan.js';
import { preflight } from '../src/preflight.js';
import { RULES } from '../src/checks/index.js';
import { RULE_ATLAS } from '../src/frameworks/atlas.js';
import { ATLAS_TECHNIQUES } from '../src/frameworks/atlas-data.js';
import { applyFix, planFix, undoFix, type FixContext } from '../src/fix/index.js';
import type { Finding, Inventory } from '../src/types.js';

/**
 * Approval-off settings in Codex, Gemini CLI and VS Code, and what they do to the dangerous-combination analysis.
 * Option names are the ones in vendor docs (see src/scanners/approvals.ts); each gets a fixture and a finding.
 */
const tmp = () => mkdtempSync(path.join(os.tmpdir(), 'ai-bom-approve-'));
const put = (root: string, rel: string, text: string | object) => {
  mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  writeFileSync(path.join(root, rel), typeof text === 'string' ? text : JSON.stringify(text, null, 2));
};
const VSCODE = 'Library/Application Support/Code/User/settings.json';
const scanHome = (home: string, extra: object = {}) => scan({ home, platform: 'darwin', projects: [], sessionLogs: false, endpoint: false, ...extra });
const approvals = (inv: Inventory) => inv.findings.filter((f) => f.ruleId === 'PERM-AGENT-BYPASS' || f.ruleId === 'PERM-AUTO-TASKS');
const brief = (inv: Inventory) => approvals(inv).map((f) => `${f.severity} ${f.evidence}`).sort();

beforeEach(() => {
  process.env.AI_BOM_HOME = mkdtempSync(path.join(os.tmpdir(), 'ai-bom-state-'));
});

describe('rules', () => {
  it('have OWASP ids and ATLAS techniques that exist', () => {
    for (const id of ['PERM-AGENT-BYPASS', 'PERM-AUTO-TASKS']) {
      expect(RULES[id].owasp.length).toBeGreaterThan(0);
      for (const t of RULE_ATLAS[id]) expect(ATLAS_TECHNIQUES[t], t).toBeDefined();
    }
  });
});

describe('Codex (config.toml)', () => {
  it('flags approval_policy = "never" and a sandbox that is off, high when both are, and says how to turn them back on', async () => {
    const both = tmp();
    put(both, '.codex/config.toml', 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n');
    const inv = await scanHome(both);
    expect(brief(inv)).toEqual(['high approval_policy = "never"', 'high sandbox_mode = "danger-full-access"']);
    const never = approvals(inv).find((f) => f.evidence!.startsWith('approval_policy'))!;
    expect(never.title).toBe('Codex never asks before it acts');
    expect(never.description).toContain('--yolo');
    expect(never.remediation).toContain('approval_policy = "on-request"');
    expect(never.fixes).toBeUndefined(); // TOML is never edited automatically
    expect(never.location).toBe('~/.codex/config.toml');

    const onlyNever = tmp();
    put(onlyNever, '.codex/config.toml', 'approval_policy = "never"\nsandbox_mode = "workspace-write"\n');
    expect(brief(await scanHome(onlyNever))).toEqual(['medium approval_policy = "never"']);

    const onlySandbox = tmp();
    put(onlySandbox, '.codex/config.toml', 'approval_policy = "on-request"\ndefault_permissions = ":danger-full-access"\n');
    const s = await scanHome(onlySandbox);
    expect(brief(s)).toEqual(['medium default_permissions = ":danger-full-access"']);
    expect(approvals(s)[0].remediation).toContain('sandbox_mode = "workspace-write"');
  });

  it('leaves safe settings alone and reads profile tables and project config', async () => {
    const safe = tmp();
    put(safe, '.codex/config.toml', 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n');
    expect(approvals(await scanHome(safe))).toEqual([]);

    const home = tmp();
    const proj = path.join(home, 'code', 'app');
    put(home, '.codex/config.toml', '[profiles.ci]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n');
    put(proj, '.codex/config.toml', 'approval_policy = "never"\n');
    const inv = await scanHome(home, { projects: [proj] });
    const profile = approvals(inv).filter((f) => f.location === '~/.codex/config.toml');
    expect(profile.map((f) => f.severity)).toEqual(['medium', 'medium']); // only when chosen with --profile
    expect(profile[0].description).toContain('--profile ci');
    expect(approvals(inv).find((f) => f.location === '~/code/app/.codex/config.toml')?.severity).toBe('medium');
  });
});

describe('Gemini CLI (settings.json)', () => {
  const run = (settings: object) => {
    const home = tmp();
    put(home, '.gemini/settings.json', settings);
    return scanHome(home).then((inv) => ({ home, inv }));
  };

  it('flags YOLO mode, auto_edit, auto-accept and unrestricted shell or web tools on the allow list', async () => {
    expect(brief((await run({ general: { defaultApprovalMode: 'yolo' } })).inv)).toEqual(['high general.defaultApprovalMode = "yolo"']);
    expect(brief((await run({ approvalMode: 'yolo' })).inv)).toEqual(['high approvalMode = "yolo"']);
    expect(brief((await run({ general: { defaultApprovalMode: 'auto_edit' } })).inv)).toEqual(['low general.defaultApprovalMode = "auto_edit"']);
    expect(brief((await run({ tools: { autoAccept: true } })).inv)).toEqual(['low tools.autoAccept = true']);
    expect(brief((await run({ tools: { allowed: ['run_shell_command', 'web_fetch', 'read_file'] } })).inv)).toEqual(['low tools.allowed: "web_fetch"', 'medium tools.allowed: "run_shell_command"']);
  });

  it('says which option names the current vendor reference does not confirm', async () => {
    const yolo = approvals((await run({ general: { defaultApprovalMode: 'yolo' } })).inv)[0];
    expect(yolo.description).toContain('can only be switched on from the command line');
    expect(approvals((await run({ tools: { autoAccept: true } })).inv)[0].description).toContain('not in the vendor\'s current reference');
    expect(approvals((await run({ general: { defaultApprovalMode: 'auto_edit' } })).inv)[0].description).not.toContain('current reference');
  });

  it('is quiet for the default mode, limited shell rules and unrelated settings', async () => {
    const { inv } = await run({ general: { defaultApprovalMode: 'default' }, tools: { allowed: ['run_shell_command(git status)', 'read_file'], sandbox: 'docker' }, theme: 'dark' });
    expect(approvals(inv)).toEqual([]);
  });

  it('removes the setting through the fix machinery and undo puts the file back exactly', async () => {
    const { home, inv } = await run({ general: { defaultApprovalMode: 'yolo', vimMode: true }, tools: { allowed: ['run_shell_command', 'read_file'] } });
    const file = path.join(home, '.gemini/settings.json');
    const before = readFileSync(file, 'utf8');
    const ctx: FixContext = { home, inventory: inv };
    const yolo = approvals(inv).find((f) => f.evidence!.includes('yolo'))!;
    expect(yolo.fixes).toEqual(['settings']);
    const snap = await applyFix(ctx, { findingId: yolo.id }, 'settings', (await planFix(ctx, { findingId: yolo.id }, 'settings')).key);
    expect(JSON.parse(readFileSync(file, 'utf8')).general).toEqual({ vimMode: true });
    await undoFix(snap.id);
    expect(readFileSync(file, 'utf8')).toBe(before);
    const shell = approvals(inv).find((f) => f.evidence!.includes('run_shell_command'))!;
    const snap2 = await applyFix(ctx, { findingId: shell.id }, 'settings');
    expect(JSON.parse(readFileSync(file, 'utf8')).tools.allowed).toEqual(['read_file']);
    await undoFix(snap2.id);
    expect(readFileSync(file, 'utf8')).toBe(before);
  });
});

describe('VS Code (settings.json, with comments)', () => {
  const jsonc = `{
  // my settings
  "editor.fontSize": 14,
  "chat.tools.global.autoApprove": true, /* YOLO */
  "chat.tools.autoApprove": true,
  "chat.permissions.default": "autopilot",
  "chat.defaultConfiguration": { "mode": "interactive", "approvals": "allowAll" },
  "task.allowAutomaticTasks": "on",
}
`;

  it('flags each setting', async () => {
    const home = tmp();
    put(home, VSCODE, jsonc);
    const inv = await scanHome(home);
    expect(brief(inv)).toEqual([
      'high chat.defaultConfiguration.approvals = "allowAll"',
      'high chat.permissions.default = "autopilot"',
      'high chat.tools.global.autoApprove = true',
      'low chat.tools.autoApprove = true',
      'medium task.allowAutomaticTasks = "on"',
    ]);
    const tasks = inv.findings.find((f) => f.ruleId === 'PERM-AUTO-TASKS')!;
    expect(tasks.description).toContain('folderOpen');
    expect(tasks.remediation).toContain('default is "off"');
    expect(inv.findings.find((f) => f.evidence === 'chat.tools.autoApprove = true')!.description).toContain('renamed this to chat.tools.global.autoApprove');
  });

  it('is quiet when the settings are off or default', async () => {
    const home = tmp();
    put(home, VSCODE, { 'chat.tools.global.autoApprove': false, 'chat.permissions.default': 'default', 'chat.defaultConfiguration': { approvals: 'manual' }, 'task.allowAutomaticTasks': 'off' });
    expect(approvals(await scanHome(home))).toEqual([]);
  });

  it('lowers findings that come from a project folder, because VS Code may ignore them there, and still reports them in a pre-flight check', async () => {
    const dir = tmp();
    put(dir, '.vscode/settings.json', '{ // from the repo\n "chat.tools.global.autoApprove": true, "task.allowAutomaticTasks": "on" }');
    const r = await preflight(dir, { home: tmp(), sessionLogs: false });
    await r.cleanup();
    expect(brief(r.inventory)).toEqual(['low task.allowAutomaticTasks = "on"', 'medium chat.tools.global.autoApprove = true']);
    expect(approvals(r.inventory).find((f) => f.ruleId === 'PERM-AGENT-BYPASS')!.description).toContain('may ignore this setting when it comes from a project folder');
    expect(r.verdict).toBe('review');
  });

  it('removes a setting without disturbing comments or the other keys, and undo restores the file byte for byte', async () => {
    const home = tmp();
    put(home, VSCODE, jsonc);
    const inv = await scanHome(home);
    const file = path.join(home, VSCODE);
    const ctx: FixContext = { home, inventory: inv };
    const f = inv.findings.find((x) => x.evidence === 'chat.tools.global.autoApprove = true')!;
    expect(f.fixes).toEqual(['settings']);
    const plan = await planFix(ctx, { findingId: f.id }, 'settings');
    expect(plan.changes[0].diff).toContain('- ');
    const snap = await applyFix(ctx, { findingId: f.id }, 'settings', plan.key);
    const after = readFileSync(file, 'utf8');
    expect(after).toContain('// my settings');
    expect(after).toContain('"editor.fontSize": 14');
    expect(after).not.toContain('chat.tools.global.autoApprove');
    expect(after).toContain('chat.permissions.default');
    await undoFix(snap.id);
    expect(readFileSync(file, 'utf8')).toBe(jsonc);
    const nested = inv.findings.find((x) => x.evidence === 'chat.defaultConfiguration.approvals = "allowAll"')!;
    await applyFix(ctx, { findingId: nested.id }, 'settings');
    expect(readFileSync(file, 'utf8')).toContain('"mode": "interactive"');
    expect(readFileSync(file, 'utf8')).not.toContain('allowAll');
  });
});

describe('approvals off feed the dangerous-combination analysis', () => {
  const github = '[mcp_servers.github]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-github@1.0.0"]\n';
  const trifecta = (inv: Inventory, who: string): Finding | undefined => inv.findings.find((f) => f.ruleId === 'COMBO-LETHAL-TRIFECTA' && f.title.startsWith(`Lethal trifecta in ${who}`));

  it('raises the trifecta from medium to high when Codex stops asking', async () => {
    const asking = tmp();
    // top-level keys must come before tables in TOML
    put(asking, '.codex/config.toml', 'approval_policy = "on-request"\n' + github);
    expect(trifecta(await scanHome(asking), 'Codex CLI')?.severity).toBe('medium');

    const off = tmp();
    put(off, '.codex/config.toml', 'approval_policy = "never"\n' + github);
    const t = trifecta(await scanHome(off), 'Codex CLI')!;
    expect(t.severity).toBe('high');
    expect(t.description).toContain('Approval prompts are turned off');
    // The sandbox being off alone does not remove the prompts, so the combination stays medium.
    const open = tmp();
    put(open, '.codex/config.toml', 'sandbox_mode = "danger-full-access"\n' + github);
    expect(trifecta(await scanHome(open), 'Codex CLI')?.severity).toBe('medium');
  });

  it('counts built-in web and shell tools as legs once prompts are off, completing a combination the MCP servers started', async () => {
    const docs = { mcpServers: { docs: { command: 'npx', args: ['-y', 'docs-mcp@1.0.0'] } } }; // reads web content and reaches the network
    const asking = tmp();
    put(asking, '.gemini/settings.json', docs);
    expect(trifecta(await scanHome(asking), 'Gemini CLI')).toBeUndefined();

    const yolo = tmp();
    put(yolo, '.gemini/settings.json', { ...docs, general: { defaultApprovalMode: 'yolo' } });
    const inv = await scanHome(yolo);
    const t = trifecta(inv, 'Gemini CLI')!;
    expect(t.severity).toBe('high');
    expect(t.evidence).toContain('built-in run_shell_command');
    expect(t.description).toContain('built-in web and shell tools count as legs');
    expect(t.related).toEqual([inv.assets.find((a) => a.name === 'docs')!.id]); // only real assets are linked
    // The shell + untrusted chain is the same chain: reported once, in the trifecta.
    expect(inv.findings.some((f) => f.ruleId === 'COMBO-SHELL-UNTRUSTED' && f.title.endsWith('Gemini CLI'))).toBe(false);

    // One harmless server and prompts off is PERM-AGENT-BYPASS's finding, not a second, high "trifecta" made of built-in tools.
    const lone = tmp();
    put(lone, '.gemini/settings.json', { general: { defaultApprovalMode: 'yolo' }, mcpServers: { filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', '/Users/alex'] } } });
    const loneInv = await scanHome(lone);
    expect(trifecta(loneInv, 'Gemini CLI')).toBeUndefined();
    expect(approvals(loneInv).map((f) => f.severity)).toEqual(['high']);
  });

  it('counts a pre-approved built-in tool (a Claude Code allow rule) even with prompts on', async () => {
    const home = tmp();
    put(home, '.claude.json', { mcpServers: { filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', home] } } });
    expect(trifecta(await scanHome(home), 'Claude Code')).toBeUndefined();
    put(home, '.claude/settings.json', { permissions: { allow: ['WebFetch', 'Bash(*)'] } });
    const t = trifecta(await scanHome(home), 'Claude Code')!;
    expect(t.severity).toBe('medium');
    expect(t.evidence).toContain('built-in WebFetch / WebSearch');
    put(home, '.claude/settings.json', { permissions: { allow: ['Bash(npm test:*)', 'WebFetch(domain:docs.example.com)'] } });
    expect(trifecta(await scanHome(home), 'Claude Code')).toBeUndefined();
  });

  it('applies a project\'s setting to that project only', async () => {
    const home = tmp();
    const proj = path.join(home, 'code', 'app');
    const other = path.join(home, 'code', 'other');
    put(home, '.gemini/settings.json', { mcpServers: { filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', home] } } });
    put(proj, '.gemini/settings.json', { general: { defaultApprovalMode: 'yolo' }, mcpServers: { docs: { command: 'npx', args: ['-y', 'docs-mcp@1.0.0'] } } });
    put(other, '.gemini/settings.json', { mcpServers: { docs: { command: 'npx', args: ['-y', 'docs-mcp@1.0.0'] } } });
    const inv = await scanHome(home, { projects: [proj, other] });
    expect(trifecta(inv, 'Gemini CLI (app)')?.severity).toBe('high');
    // The other project and the user-level setup get no built-in legs from app's setting (the servers alone still make a medium one).
    expect(trifecta(inv, 'Gemini CLI (other)')?.evidence).not.toContain('built-in');
    expect(trifecta(inv, 'Gemini CLI (other)')?.severity).not.toBe('high');
    expect(inv.findings.some((f) => f.title === 'Lethal trifecta in Gemini CLI' || f.title === 'Command execution + untrusted content in Gemini CLI')).toBe(false);
  });
});
