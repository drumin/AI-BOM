import { beforeEach, describe, expect, it } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { scan } from '../src/scan.js';
import { addAtRestFindings, atRestKind, scanSecretsAtRest } from '../src/analysis/atrest.js';
import { Findings, RULES } from '../src/checks/index.js';
import { RULE_ATLAS } from '../src/frameworks/atlas.js';
import { ATLAS_TECHNIQUES } from '../src/frameworks/atlas-data.js';
import { applyFix, listSnapshots, planFix, publicPlan, publicSnapshot, undoFix, type FixContext } from '../src/fix/index.js';
import { toCycloneDX } from '../src/bom/cyclonedx.js';
import { toSarif } from '../src/reports/sarif.js';
import { toMarkdown } from '../src/reports/markdown.js';
import { toHtml } from '../src/reports/html.js';
import { renderSummary } from '../src/report.js';
import { diffInventories, renderDiff, type InventoryLike } from '../src/diff.js';
import { allSecretMatches } from '../src/util/secrets.js';
import type { Inventory } from '../src/types.js';
import { AT_REST, AT_REST_VALUES, buildFixture, plantSecretsAtRest, type Fixture } from './fixture.js';

let fx: Fixture;
let planted: ReturnType<typeof plantSecretsAtRest>;
let inv: Inventory;
const opts = () => ({ home: fx.home, platform: 'darwin' as const, systemRoot: fx.systemRoot, projects: [fx.project], endpoint: false as const });
const atRest = (rel: string) => inv.secretsAtRest!.files.find((f) => f.file === `~/${rel}`);
const finding = (rel: string) => inv.findings.find((f) => f.ruleId === 'LOG-SECRET-AT-REST' && f.location === `~/${rel}`)!;
const leaks = (text: string) => AT_REST_VALUES.filter((v) => text.includes(v));

beforeEach(async () => {
  process.env.AI_BOM_HOME = mkdtempSync(path.join(os.tmpdir(), 'ai-bom-state-'));
  fx = buildFixture();
  planted = plantSecretsAtRest(fx.home, fx.project);
  inv = await scan(opts());
});

describe('secrets at rest: counts and files', () => {
  it('counts different secrets and occurrences per file, from transcripts, history and approval rules', () => {
    const e = planted.expect;
    expect(atRest(planted.files.claude)).toMatchObject({ store: 'claude-code', ...e.claude, kinds: { 'Anthropic API key': 1, 'OpenAI API key': 1, 'Slack token': 1 } });
    expect(atRest(planted.files.codex)).toMatchObject({ store: 'codex', ...e.codex, kinds: { 'AWS access key': 1 } });
    expect(atRest(planted.files.gemini)).toMatchObject({ store: 'gemini-cli', ...e.gemini, kinds: { 'Google API key': 1 } });
    expect(atRest(planted.files.prompts)).toMatchObject({ store: 'prompt-history', ...e.prompts });
    // The GitHub token typed twice is one secret seen twice; the placeholder, the $VAR and the keychain lookup are not secrets.
    expect(atRest(planted.files.zsh)).toMatchObject({ store: 'shell-history', ...e.zsh, kinds: { 'GitHub token': 1, 'Credential in an authorization header': 1 } });
    expect(atRest(planted.files.bash)).toMatchObject({ store: 'shell-history', ...e.bash, kinds: { 'Secret in a variable assignment': 1 } });
    expect(atRest(planted.files.fish)).toMatchObject({ store: 'shell-history', ...e.fish, kinds: { 'Password in a URL': 1 } });
    expect(atRest('code/webapp/.claude/settings.local.json')).toMatchObject({ store: 'approval-rules', secrets: e.local.secrets, occurrences: e.local.occurrences });
  });

  it('reports one finding per file with the file path, credential types and the counts in words, never a value', () => {
    const f = finding(planted.files.claude);
    expect(f).toMatchObject({ severity: 'medium', title: 'Secrets saved in Claude Code session logs', evidence: 'Anthropic API key, OpenAI API key, Slack token' });
    expect(f.description).toContain('3 different secrets (seen 4 times)');
    expect(finding(planted.files.zsh).description).toContain('2 different secrets (seen 3 times)');
    expect(finding(planted.files.zsh).title).toBe('Secrets typed into your shell are saved in its history');
    expect(inv.secretsAtRest!.skipped).toBe(0);
    // Findings are only made for files that hold something: the existing fixture log has one too.
    expect(inv.findings.filter((x) => x.ruleId === 'LOG-SECRET-AT-REST').map((x) => x.location).sort()).toEqual(
      [
        '~/.bash_history',
        '~/.claude/history.jsonl',
        '~/.claude/projects/-Users-alex-code-webapp/0001.jsonl',
        '~/.claude/projects/-Users-alex-code-webapp/at-rest.jsonl',
        '~/.codex/sessions/2026/10/01/rollout-2026-10-01T09-00-00-secrets.jsonl',
        '~/.gemini/tmp/7c1d/chats/session-2026-10-01.json',
        '~/.local/share/fish/fish_history',
        '~/.zsh_history',
        '~/code/webapp/.claude/settings.local.json',
      ].sort(),
    );
  });

  it('maps to ATLAS Unsecured Credentials and OWASP LLM02', () => {
    expect(RULES['LOG-SECRET-AT-REST'].owasp).toEqual(['LLM02']);
    expect(RULE_ATLAS['LOG-SECRET-AT-REST']).toEqual(['AML.T0055']);
    expect(ATLAS_TECHNIQUES['AML.T0055'].name).toBe('Unsecured Credentials');
    expect(finding(planted.files.codex).atlas).toEqual(['AML.T0055 Unsecured Credentials']);
    expect(finding(planted.files.codex).owasp).toEqual(['LLM02:2025 Sensitive Information Disclosure']);
  });

  it('rates by exposure: a private transcript is low, a readable one medium, a committed approval rule high', async () => {
    const claude = path.join(fx.home, planted.files.claude);
    expect(finding(planted.files.claude).severity).toBe('medium'); // the fixture file is 0644
    chmodSync(claude, 0o600);
    writeFileSync(path.join(fx.project, '.claude/settings.json'), JSON.stringify({ permissions: { allow: [`Bash(GITHUB_TOKEN=${AT_REST.github} gh pr list:*)`] } }));
    inv = await scan(opts());
    expect(finding(planted.files.claude).severity).toBe('low');
    const shared = finding('code/webapp/.claude/settings.json');
    expect(shared.severity).toBe('high');
    expect(shared.description).toContain('normally committed to git');
    expect(finding('code/webapp/.claude/settings.local.json').severity).toBe('medium');
  });

  it('is off with sessionLogs: false', async () => {
    const off = await scan({ ...opts(), sessionLogs: false });
    expect(off.secretsAtRest).toBeUndefined();
    expect(off.findings.some((f) => f.ruleId === 'LOG-SECRET-AT-REST')).toBe(false);
  });
});

describe('secrets at rest: the value never appears anywhere', () => {
  it('stays out of the inventory JSON, CycloneDX, SARIF, Markdown, HTML and the terminal summary', () => {
    const outputs: Record<string, string> = {
      json: JSON.stringify(inv),
      cyclonedx: JSON.stringify(toCycloneDX(inv)),
      sarif: JSON.stringify(toSarif(inv)),
      markdown: toMarkdown(inv),
      html: toHtml(inv),
      summary: renderSummary(inv),
    };
    for (const [name, text] of Object.entries(outputs)) expect(leaks(text), name).toEqual([]);
    // ...and the findings really are in those outputs, so the check above is not vacuous.
    expect(outputs.sarif).toContain('LOG-SECRET-AT-REST');
    expect(outputs.markdown).toContain('Secrets saved in Claude Code session logs');
    // Not even a short prefix of a value.
    for (const v of AT_REST_VALUES.filter((x) => x.length > 12)) expect(outputs.json).not.toContain(v.slice(0, 8));
  });

  it('stays out of diff and baseline output', async () => {
    const before = JSON.parse(JSON.stringify(inv)) as InventoryLike;
    // A second leaked secret appears between the two scans.
    writeFileSync(path.join(fx.home, '.bash_history'), `export API_SECRET=${AT_REST.assigned}\nexport DB_PASSWORD=Zq8-rT5-xK2-mW9-nB4\n`);
    const after = JSON.parse(JSON.stringify(await scan(opts()))) as InventoryLike;
    const d = diffInventories(before, after);
    const text = renderDiff(d) + renderDiff(d, { onlyNew: true }) + JSON.stringify(d);
    expect(text).not.toContain('Zq8-rT5-xK2-mW9-nB4');
    expect(leaks(text)).toEqual([]);
    // The finding id and evidence are the same, so a growing log does not look like a brand new finding every scan.
    expect(d.findings.new.filter((f) => f.location === '~/.bash_history')).toHaveLength(0);
  });

  it('stays out of the fix plan, its preview diff and the snapshot summary', async () => {
    const ctx: FixContext = { home: fx.home, inventory: inv };
    const rules = finding('code/webapp/.claude/settings.local.json');
    const plan = await planFix(ctx, { findingId: rules.id }, 'settings');
    expect(leaks(JSON.stringify(publicPlan(plan)))).toEqual([]);
    expect(publicPlan(plan).changes[0].diff).toContain('- ');
    const snap = await applyFix(ctx, { findingId: rules.id }, 'settings');
    expect(leaks(JSON.stringify(publicSnapshot(snap)))).toEqual([]);
    expect(leaks(readFileSync(path.join(process.env.AI_BOM_HOME!, 'audit.log'), 'utf8'))).toEqual([]);
  });

  it('keeps only counts in its cache', async () => {
    const cacheFile = path.join(process.env.AI_BOM_HOME!, 'cache', 'atrest.json');
    await scan({ ...opts(), atRestCacheFile: cacheFile });
    const cache = readFileSync(cacheFile, 'utf8');
    expect(leaks(cache)).toEqual([]);
    expect(cache).toContain('"occurrences"');
  });
});

describe('secrets at rest: what is not a secret', () => {
  it('ignores placeholders, references and command substitutions', () => {
    const text = [
      'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      'export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
      'export OPENAI_API_KEY=$(security find-generic-password -s openai -w)',
      'curl -H "Authorization: Bearer $TOKEN" https://x.example.com',
      'curl -H "Authorization: Bearer ${GITHUB_TOKEN}" https://x.example.com',
      'docker login --password-stdin registry.example.com',
      'gpg --key ~/.gnupg/private.key',
      'export TOKEN_FILE=/home/alex/.token',
      'psql postgres://admin:${DB_PASSWORD}@db.example.com/app',
      'API_KEY=changeme',
    ].join('\n');
    expect(allSecretMatches(text)).toEqual([]);
  });
});

describe('secrets at rest: limits and safety', () => {
  const input = (home: string) => ({ home, claudeDir: path.join(home, '.claude'), platform: 'darwin' as NodeJS.Platform, appSupport: path.join(home, 'Library', 'Application Support') });
  const tmpHome = () => mkdtempSync(path.join(os.tmpdir(), 'ai-bom-rest-'));
  const put = (home: string, rel: string, text: string) => {
    mkdirSync(path.dirname(path.join(home, rel)), { recursive: true });
    writeFileSync(path.join(home, rel), text);
  };

  it('never follows a symlink out of the expected folders', async () => {
    const home = tmpHome();
    const outside = tmpHome();
    put(outside, 'elsewhere.jsonl', `${AT_REST.github}\n`);
    put(outside, 'history', `export GITHUB_TOKEN=${AT_REST.github}\n`);
    put(outside, 'dir/linked.jsonl', `${AT_REST.openai}\n`);
    mkdirSync(path.join(home, '.claude/projects/p'), { recursive: true });
    symlinkSync(path.join(outside, 'elsewhere.jsonl'), path.join(home, '.claude/projects/p/linked.jsonl'));
    symlinkSync(path.join(outside, 'dir'), path.join(home, '.claude/projects/linkeddir'));
    symlinkSync(path.join(outside, 'history'), path.join(home, '.zsh_history'));
    put(home, '.claude/projects/p/real.jsonl', 'nothing to see\n');
    const r = await scanSecretsAtRest(input(home));
    expect(r.files).toEqual([]);
    expect(r.scanned).toBe(1); // only the real file
  });

  it('counts a credential that straddles the seam between two read windows exactly once', async () => {
    const home = tmpHome();
    const window = 1 << 20;
    const pad = (n: number) => 'a '.repeat(n / 2);
    // One token whose first bytes sit just before the 1 MiB mark, one exactly on it, one well inside the overlap, and a repeat.
    const body = pad(window - 20) + AT_REST.github + ' ' + pad(40) + AT_REST.anthropic + ' ' + pad(2000) + AT_REST.slack + ' ' + pad(window) + AT_REST.github + '\n';
    put(home, '.claude/projects/p/seam.jsonl', body);
    const r = await scanSecretsAtRest(input(home));
    expect(r.files).toHaveLength(1);
    expect(r.files[0]).toMatchObject({ secrets: 3, occurrences: 4 });
    for (const shift of [1, 7, 4090, 4096, 4100]) {
      put(home, '.claude/projects/p/seam.jsonl', pad(window - shift - (shift % 2)) + (shift % 2 ? ' ' : '') + AT_REST.aws + '\n');
      const s = await scanSecretsAtRest(input(home));
      expect(s.files[0], `shift ${shift}`).toMatchObject({ secrets: 1, occurrences: 1 });
    }
  });

  it('reads only the newest part of a very large file and says so', async () => {
    const home = tmpHome();
    put(home, '.claude/projects/p/big.jsonl', `${AT_REST.openai}\n` + 'filler line\n'.repeat(20000) + `${AT_REST.github}\n`);
    const r = await scanSecretsAtRest(input(home), { perFileBytes: 64 * 1024 });
    expect(r.files[0]).toMatchObject({ secrets: 1, truncated: true, kinds: { 'GitHub token': 1 } });
    expect(r.bytes).toBeLessThanOrEqual(64 * 1024);
    const f = new Findings();
    addAtRestFindings(f, r);
    expect(f.list[0].description).toContain('Only the most recent part');
  });

  it('stops at the byte budget, counts what it left unread and reports it as a gap', async () => {
    const home = tmpHome();
    for (let i = 0; i < 4; i++) put(home, `.claude/projects/p/s${i}.jsonl`, `${'x '.repeat(100_000)}\n${AT_REST.github}\n`);
    const r = await scanSecretsAtRest(input(home), { budgetBytes: 250_000 });
    expect(r.scanned).toBe(4);
    expect(r.skipped).toBeGreaterThan(0);
    expect(r.files.length + r.skipped).toBe(4);
    const inv2 = await scan({ home, platform: 'darwin', projects: [], endpoint: false });
    expect(inv2.secretsAtRest!.skipped).toBe(0); // the default budget is far larger
  });

  it('remembers unchanged files, so a rescan reads nothing, and reads again when a file changes', async () => {
    const home = tmpHome();
    const cacheFile = path.join(tmpHome(), 'atrest.json');
    put(home, '.claude/projects/p/a.jsonl', `${AT_REST.github}\n`);
    const first = await scanSecretsAtRest(input(home), { cacheFile });
    expect(first.bytes).toBeGreaterThan(0);
    const second = await scanSecretsAtRest(input(home), { cacheFile });
    expect(second.bytes).toBe(0);
    expect(second.files).toEqual(first.files);
    put(home, '.claude/projects/p/a.jsonl', `${AT_REST.github}\n${AT_REST.openai}\n`);
    utimesSync(path.join(home, '.claude/projects/p/a.jsonl'), new Date(), new Date(Date.now() + 5000));
    const third = await scanSecretsAtRest(input(home), { cacheFile });
    expect(third.files[0].secrets).toBe(2);
  });

  it('classifies files by name only', () => {
    expect(atRestKind('/home/a/.zsh_history')).toBe('shell-history');
    expect(atRestKind('/home/a/proj/.claude/settings.local.json')).toBe('approval-rules');
    expect(atRestKind('/home/a/.claude/projects/p/s.jsonl')).toBe('transcript');
  });
});

describe('secrets at rest: fixes go through applyChanges-style snapshots and undo', () => {
  const ctx = (): FixContext => ({ home: fx.home, inventory: inv });

  it('quarantines a transcript and puts it back on undo; shell history has no automatic fix', async () => {
    const f = finding(planted.files.claude);
    expect(f.fixes).toEqual(['quarantine']);
    const file = path.join(fx.home, planted.files.claude);
    const before = readFileSync(file, 'utf8');
    const plan = await planFix(ctx(), { findingId: f.id }, 'quarantine');
    expect(plan.warnings.join(' ')).toContain('Close the agent first');
    const snap = await applyFix(ctx(), { findingId: f.id }, 'quarantine', plan.key);
    expect(existsSync(file)).toBe(false);
    expect(existsSync(path.join(process.env.AI_BOM_HOME!, 'quarantine', snap.id, 'at-rest.jsonl'))).toBe(true);
    expect((await listSnapshots())[0].id).toBe(snap.id);
    await undoFix(snap.id);
    expect(readFileSync(file, 'utf8')).toBe(before);

    for (const rel of [planted.files.zsh, planted.files.bash, planted.files.fish]) expect(finding(rel).fixes, rel).toBeUndefined();
    await expect(planFix(ctx(), { findingId: finding(planted.files.zsh).id })).rejects.toThrow(/No automatic fix/);
  });

  it('removes only the approval rules that hold a secret, keeps the rest, and undo restores the file byte for byte', async () => {
    const f = finding('code/webapp/.claude/settings.local.json');
    expect(f.fixes).toEqual(['settings']);
    const file = path.join(fx.project, '.claude/settings.local.json');
    const before = readFileSync(file, 'utf8');
    const snap = await applyFix(ctx(), { findingId: f.id }, 'settings');
    expect(JSON.parse(readFileSync(file, 'utf8')).permissions.allow).toEqual(['Bash(npm test:*)']);
    await undoFix(snap.id);
    expect(readFileSync(file, 'utf8')).toBe(before);
  });

  it('refuses to move a file that is not a transcript inside the home folder', async () => {
    const f = finding(planted.files.claude);
    const forged = { ...inv, findings: inv.findings.map((x) => (x.id === f.id ? { ...x, location: '/etc/hosts.jsonl' } : x)) };
    await expect(planFix({ home: fx.home, inventory: forged }, { findingId: f.id }, 'quarantine')).rejects.toThrow(/not one AI-BOM moves/);
  });
});
