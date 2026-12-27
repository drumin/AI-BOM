import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { promises as fsp } from 'node:fs';
import { scan } from '../src/scan.js';
import { scanSecretsAtRest } from '../src/analysis/atrest.js';
import { applyFix, forgetSnapshot, listSnapshots, planFix, publicPlan, publicSnapshot, undoFix, type FixContext } from '../src/fix/index.js';
import { lineDiff, redactLine } from '../src/fix/jsonedit.js';
import { allSecretMatches, commandMatches, looksLikeSecretName, maskValue, redactArgs, redactCommands, redactText, tokenMatches } from '../src/util/secrets.js';
import { toCycloneDX } from '../src/bom/cyclonedx.js';
import { toSarif } from '../src/reports/sarif.js';
import { toMarkdown } from '../src/reports/markdown.js';
import { toHtml } from '../src/reports/html.js';
import { renderSummary } from '../src/report.js';
import type { Inventory } from '../src/types.js';

/**
 * Review fixes for the secrets-at-rest work: nothing of a secret is ever printed (no value, no prefix), command-line
 * credentials in their common forms are found, a regex cannot be made to run for minutes, and fixes survive odd
 * file systems. Every fake secret here starts with ZQXV so one check ("ZQXV" appears nowhere) also rules out prefixes.
 */
const tmp = () => mkdtempSync(path.join(os.tmpdir(), 'ai-bom-hard-'));
const put = (root: string, rel: string, text: string | object) => {
  mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  writeFileSync(path.join(root, rel), typeof text === 'string' ? text : JSON.stringify(text, null, 2));
};

beforeEach(() => {
  process.env.AI_BOM_HOME = mkdtempSync(path.join(os.tmpdir(), 'ai-bom-state-'));
});

/* ---------------- Detection: the common forms ---------------- */

describe('credentials typed on a command line', () => {
  const forms: [string, string][] = [
    ['--password X', 'curl --password ZQXVhunter2pw https://x.test'],
    ['--password=X', 'tool --password=ZQXVhunter2pw'],
    ['--token X', 'gh --token ZQXVtokenvalue1 api /user'],
    ['--api-key X', 'python -c print --api-key ZQXVpyapikey123'],
    ['--secret X', 'deploy --secret ZQXVsecretvalue1'],
    ['--client-secret X', 'auth --client-secret ZQXVclientsecret1'],
    ['quoted --password', 'tool --password "ZQXVquoted pass 1"'],
    ['sshpass -p X', 'sshpass -p ZQXVsshpass1 ssh host'],
    ['mysql -pX', 'mysql -u root -pZQXVmysqlpw1 db'],
    ['curl -u user:pw', 'curl -u bob:ZQXVhunter2pw https://x.test'],
    ['curl --user user:pw', 'curl --user bob:ZQXVhunter2pw https://x.test'],
    ['-H X-Api-Key', 'curl -H "X-Api-Key: ZQXVxapikey1234" https://x.test'],
    ['-H Authorization: token', 'curl -H "Authorization: token ZQXVauthtoken12" https://x.test'],
    ['Authorization: Bearer', 'curl -H "Authorization: Bearer ZQXVbearertoken1234567890" https://x.test'],
    ['two-word assignment', 'PASSWORD="ZQXVtwo words here" ./run'],
    ['assignment', 'API_TOKEN=ZQXVassigned1234 curl https://x.test'],
    ['aws_secret_access_key X', 'aws configure set aws_secret_access_key ZQXVawssecret1234567890abcdefgh'],
    ['url password', 'git clone https://bob:ZQXVurlpwd1@x.test/r.git'],
  ];
  it.each(forms)('finds and masks %s', (_name, text) => {
    expect(commandMatches(text).length, text).toBeGreaterThan(0);
    for (const out of [redactText(text), redactCommands(text)]) {
      expect(out, text).not.toContain('ZQXV');
    }
    // The command around the secret stays readable.
    expect(redactText(text)).toContain('<redacted>');
  });

  it('does not report ordinary commands, names or placeholders', () => {
    const fine = [
      'docker run --user 1000:1000 -p 8080:80 nginx',
      'mkdir -p /tmp/x && ssh -p 2222 host',
      'psql --no-password mydbname',
      'curl -u $USER:$PASS https://x.test',
      'curl --user www-data',
      'tool --token <token> --password PASSWORD --api-key $KEY',
      'AUTHOR=somebody GIT_AUTHOR_EMAIL=somebody@example.com AUTH0_DOMAIN=abc.eu.auth0.com',
      'AUTH_STRATEGY=jwtstrategy PASSWORD_MIN_LENGTH=12345678 MYAPP_ACCESS_KEY_ID_PREFIX=ABCDEFGHIJK',
      'vault kv put secret/app foo=bar',
      'Authorization: Required',
      'echo -----BEGIN PRIVATE KEY-----',
      'git commit --author=someone',
    ];
    for (const t of fine) expect(allSecretMatches(t), t).toEqual([]);
    for (const n of ['AUTHOR', 'GIT_AUTHOR_EMAIL', 'AUTH0_DOMAIN', 'AUTH_STRATEGY', 'PASSWORD_MIN_LENGTH', 'MYAPP_ACCESS_KEY_ID_PREFIX', 'TOKENIZER']) expect(looksLikeSecretName(n), n).toBe(false);
    for (const n of ['GITHUB_TOKEN', 'apiKey', 'db_password', 'AUTH', 'OPENAI_API_KEY', 'aws_secret_access_key', 'accessToken']) expect(looksLikeSecretName(n), n).toBe(true);
  });

  it('wants a private key to have a body, not just the header line', () => {
    expect(tokenMatches('-----BEGIN PRIVATE KEY-----')).toEqual([]);
    expect(tokenMatches('grep -----BEGIN RSA PRIVATE KEY----- file')).toEqual([]);
    const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu';
    const key = `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`;
    expect(tokenMatches(key)).toHaveLength(1);
    expect(redactText(`before\n${key}\nafter`)).toBe('before\n<redacted>\nafter');
  });
});

describe('masks keep nothing of the value', () => {
  it('shows no prefix and no length', () => {
    expect(maskValue('sk-proj-abcdefghijklmnop1234567890')).toBe('<redacted>');
    expect(redactArgs(['--api-key', 'plainsecret99', '-u', 'bob:ZQXVpw12345'])).toEqual(['--api-key', '<redacted>', '-u', '<redacted>']);
    const out = redactText('Bearer ZQXVbearer1234567890abcdef and --token ZQXVtokenvalue1 and token: ZQXVkeyvalue12345');
    expect(out).not.toMatch(/ZQXV|\d+ chars/);
  });
});

/* ---------------- Fix previews ---------------- */

describe('fix previews and diffs', () => {
  it('redact secrets between JSON-escaped quotes', () => {
    const before = ['{', '  "permissions": {', '    "allow": [', '      "Bash(npm test:*)",', '      "Bash(API_TOKEN=\\"ZQXVescapedquote1234\\" curl https://x:*)",', '      "Bash(mytool --password \\"ZQXVescflag1234\\":*)"', '    ]', '  }', '}'].join('\n');
    const after = ['{', '  "permissions": {', '    "allow": [', '      "Bash(npm test:*)"', '    ]', '  }', '}'].join('\n');
    const diff = lineDiff(before, after);
    expect(diff).toContain('- ');
    expect(diff).not.toContain('ZQXV');
    // Still valid JSON on the line, with the quotes escaped as before.
    expect(redactLine('      "Bash(API_TOKEN=\\"ZQXVescapedquote1234\\" curl https://x:*)",')).toMatch(/^ {6}"Bash\(.*\)",$/);
    expect(redactLine('"Authorization": "Bearer ZQXVbearertoken1234567890"')).not.toContain('ZQXV');
    expect(redactLine('"MY_SECRET": "ZQXVliteralvalue1234"')).not.toContain('ZQXV');
  });

  it('keep every value and prefix out of reports, plans, the audit log, snapshots and the cache', async () => {
    const home = tmp();
    const proj = path.join(home, 'code', 'app');
    const rules = [
      'Bash(npm test:*)',
      'Bash(API_TOKEN="ZQXVescapedquote1234" curl https://x:*)',
      'Bash(mytool --password "ZQXVescflag1234":*)',
      'Bash(curl https://bob:ZQXVurlpwd1@x.test:*)',
      'Bash(curl --password hunter2ZQXVa1 https://x:*)',
      'Bash(curl -u bob:ZQXVhunter2pw https://x:*)',
      'Bash(python -c print --api-key ZQXVpyapikey123:*)',
      'Bash(curl -H "Authorization: Bearer ZQXVbearer1234567890abc" https://x:*)',
    ];
    put(proj, '.claude/settings.local.json', { permissions: { allow: rules }, hooks: { PostToolUse: [{ hooks: [{ type: 'command', command: 'notify --password ZQXVhookpass1 --token ZQXVhooktoken1' }] }] } });
    put(home, '.claude.json', { mcpServers: { tool: { command: 'npx', args: ['-y', 'some-mcp@1.0.0', '--password', 'ZQXVmcppass123', '-u', 'bob:ZQXVmcpuser123', '--token=ZQXVmcptoken12'] } } });
    put(home, '.claude/projects/-p/session.jsonl', JSON.stringify({ type: 'user', timestamp: new Date().toISOString(), cwd: proj, message: { role: 'user', content: 'run curl --password ZQXVprompt12345 https://x.test' } }) + '\n');
    put(home, '.zsh_history', ': 1700000000:0;mytool --api-key ZQXVhistory12345\n');
    const cacheFile = path.join(process.env.AI_BOM_HOME!, 'cache', 'atrest.json');
    const inv: Inventory = await scan({ home, platform: 'darwin', projects: [proj], endpoint: false, atRestCacheFile: cacheFile });
    const outputs = [JSON.stringify(inv), JSON.stringify(toSarif(inv)), toMarkdown(inv), toHtml(inv), JSON.stringify(toCycloneDX(inv)), renderSummary(inv), readFileSync(cacheFile, 'utf8')];
    for (const o of outputs) expect(o).not.toContain('ZQXV');
    expect(inv.findings.some((f) => f.ruleId === 'PERM-BROAD-ALLOW')).toBe(true);

    const ctx: FixContext = { home, inventory: inv };
    let planned = 0;
    for (const f of inv.findings.filter((x) => x.fixes?.length && /settings(\.local)?\.json$/.test(x.location ?? ''))) {
      const plan = await planFix(ctx, { findingId: f.id }, f.fixes![0]).catch(() => undefined);
      if (!plan) continue;
      planned++;
      expect(JSON.stringify(publicPlan(plan))).not.toContain('ZQXV');
    }
    expect(planned).toBeGreaterThan(0);
    const secretFinding = inv.findings.find((f) => f.ruleId === 'LOG-SECRET-AT-REST' && /settings\.local\.json$/.test(f.location ?? ''))!;
    // The plan says the snapshot holds the removed rules, and how to delete it.
    expect(publicPlan(await planFix(ctx, { findingId: secretFinding.id }, 'settings')).warnings.join(' ')).toContain('ai-bom undo --forget');
    const snap = await applyFix(ctx, { findingId: secretFinding.id }, 'settings');
    expect(JSON.stringify(publicSnapshot(snap))).not.toContain('ZQXV');
    expect(readFileSync(path.join(process.env.AI_BOM_HOME!, 'audit.log'), 'utf8')).not.toContain('ZQXV');
    // Forgetting the snapshot removes the only copy of the secrets AI-BOM holds.
    expect(readFileSync(path.join(process.env.AI_BOM_HOME!, 'snapshots', snap.id, 'manifest.json'), 'utf8')).toContain('ZQXV');
    await forgetSnapshot(snap.id);
    expect(existsSync(path.join(process.env.AI_BOM_HOME!, 'snapshots', snap.id))).toBe(false);
    expect(readFileSync(path.join(process.env.AI_BOM_HOME!, 'audit.log'), 'utf8')).not.toContain('ZQXV');
    await expect(undoFix(snap.id)).rejects.toThrow(/No snapshot/);
  });

  it('removes a broad allow rule that holds a secret, without printing it', async () => {
    const home = tmp();
    const proj = path.join(home, 'code', 'app');
    put(proj, '.claude/settings.local.json', { permissions: { allow: ['Bash(curl --password hunter2ZQXVa1 https://x:*)'] } });
    const inv = await scan({ home, platform: 'darwin', projects: [proj], endpoint: false, sessionLogs: false });
    const f = inv.findings.find((x) => x.ruleId === 'PERM-BROAD-ALLOW')!;
    expect(f.evidence).not.toContain('ZQXV');
    const plan = await planFix({ home, inventory: inv }, { findingId: f.id }, 'settings');
    expect(plan.title).not.toContain('ZQXV');
    expect(JSON.stringify(publicPlan(plan))).not.toContain('ZQXV');
    expect(plan.warnings.join(' ')).toContain('--forget');
    const snap = await applyFix({ home, inventory: inv }, { findingId: f.id }, 'settings');
    expect(snap.title).not.toContain('ZQXV');
    expect(JSON.parse(readFileSync(path.join(proj, '.claude/settings.local.json'), 'utf8')).permissions.allow).toEqual([]);
    await undoFix(snap.id);
    expect(readFileSync(path.join(proj, '.claude/settings.local.json'), 'utf8')).toContain('hunter2ZQXVa1');
  });
});

/* ---------------- Transcripts ---------------- */

describe('secrets in transcripts', () => {
  const input = (home: string) => ({ home, claudeDir: path.join(home, '.claude'), platform: 'darwin' as const, appSupport: path.join(home, 'Library', 'Application Support') });

  it('finds a key right after a JSON-escaped line break, and counts each different one once', async () => {
    const home = tmp();
    const keys = ['AKIAIOSFODNN7ABCDEFG', 'sk-proj-abcdefghijklmnop1234567890QWER', 'sk-ant-api03-abcdefghijklmnopqrstuvwx', 'sk_live_abcdefghijklmnopqrstuv', 'hf_abcdefghijklmnopqrstuvwxyzABCDEF', 'ntn_' + 'a1B2c3D4e5'.repeat(4), 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop'];
    const text = keys.map((k, i) => `k${i}:\n${k}\n`).join('') + `again:\n${keys[0]}\n`;
    put(home, '.claude/projects/-p/a.jsonl', JSON.stringify({ c: text }) + '\n' + JSON.stringify({ c: `tab\t${keys[1]}\r\n"${keys[2]}"` }) + '\n');
    const r = await scanSecretsAtRest(input(home));
    expect(r.files).toHaveLength(1);
    expect(r.files[0].secrets).toBe(keys.length);
    expect(r.files[0].occurrences).toBe(keys.length + 3);
  });

  it('is not held up by hostile text: a 1 MiB line of repeating token starts finishes quickly', async () => {
    const home = tmp();
    const MB = 1 << 20;
    const rep = (u: string) => u.repeat(Math.ceil(MB / u.length)).slice(0, MB);
    for (const [i, u] of ['-eyJ', 'sk-', 'Bearer ', '-----BEGIN PRIVATE KEY-----', '--password ', 'curl -u ', 'a://b:'].entries()) put(home, `.claude/projects/-p/h${i}.jsonl`, JSON.stringify({ c: rep(u) }) + '\n');
    const t0 = Date.now();
    const r = await scanSecretsAtRest(input(home));
    expect(Date.now() - t0).toBeLessThan(15_000);
    expect(r.scanned).toBe(7);
    expect(r.skipped).toBe(0);
  });

  it('checks the clock between pieces of a big window, and does not remember a half-read file as clean', async () => {
    const home = tmp();
    put(home, '.claude/projects/-p/big.jsonl', '-eyJ'.repeat(2_000_000));
    const cacheFile = path.join(home, 'cache.json');
    const t0 = Date.now();
    const r = await scanSecretsAtRest(input(home), { maxMillis: 30, cacheFile });
    expect(Date.now() - t0).toBeLessThan(10_000);
    expect(r.skipped).toBe(1);
    expect(existsSync(cacheFile) ? readFileSync(cacheFile, 'utf8') : '').not.toContain('big.jsonl');
  });

  it('matches the patterns over 1 MB of hostile text in bounded time', () => {
    const MB = 1 << 20;
    const rep = (u: string) => u.repeat(Math.ceil(MB / u.length)).slice(0, MB);
    const t0 = Date.now();
    for (const u of ['-eyJ', 'eyJabcdefghijk.eyJ', 'sk-', 'Bearer ', '-----BEGIN PRIVATE KEY-----A', '--password ', '--a-token ', 'curl ', 'mysql ', 'x-a-', 'Authorization: ', 'aws_secret_access_key ', 'aa://a:bbbbbb', 'abc=x']) {
      const text = rep(u);
      tokenMatches(text);
      commandMatches(text);
      redactText(text);
    }
    expect(Date.now() - t0).toBeLessThan(20_000);
  });

  it('says another user can read a file only if the folders above it let them in too', async () => {
    const home = tmp();
    const file = path.join(home, '.claude/projects/-p/a.jsonl');
    put(home, '.claude/projects/-p/a.jsonl', JSON.stringify({ c: 'AKIAIOSFODNN7ABCDEFG' }) + '\n');
    chmodSync(home, 0o755);
    chmodSync(file, 0o644);
    chmodSync(path.dirname(file), 0o755);
    expect((await scanSecretsAtRest(input(home))).files[0].othersCanRead).toBe(true);
    chmodSync(path.dirname(file), 0o700);
    try {
      expect((await scanSecretsAtRest(input(home))).files[0].othersCanRead).toBe(false);
    } finally {
      chmodSync(path.dirname(file), 0o755);
    }
  });

  it('gives each agent a turn when the byte budget runs short', async () => {
    const home = tmp();
    const line = (k: string) => JSON.stringify({ type: 'user', timestamp: new Date().toISOString(), message: { role: 'user', content: k } }) + '\n';
    for (let i = 0; i < 5; i++) put(home, `.claude/projects/-p/c${i}.jsonl`, line('AKIAIOSFODNN7ABCDE' + String(i).padStart(2, '0')));
    put(home, '.gemini/tmp/x/chats/session-1.jsonl', JSON.stringify({ type: 'user', content: 'AIza' + 'SyD4f7Gh2Jk9Lm3Np6Qr1St5Uv8Wx0Yz2Ab' }) + '\n');
    const r = await scanSecretsAtRest(input(home), { budgetBytes: 1 });
    // A budget of one byte lets exactly one file through per turn at most; the second agent's file must not wait behind all five.
    expect(r.files.some((f) => f.store === 'gemini-cli') || r.files.length === 1).toBe(true);
    const wide = await scanSecretsAtRest(input(home), { budgetBytes: 300 });
    expect(wide.files.map((f) => f.store)).toContain('gemini-cli');
  });

  it('notes in the coverage gaps when the file list is cut at 200', async () => {
    const home = tmp();
    for (let i = 0; i < 205; i++) put(home, `.zsh_history_${i}`, 'x');
    for (let i = 0; i < 205; i++) put(home, `.claude/projects/-p/f${i}.jsonl`, JSON.stringify({ c: `AKIAIOSFODNN7AB${String(i).padStart(5, '0')}` }) + '\n');
    const inv = await scan({ home, platform: 'darwin', projects: [], endpoint: false });
    expect(inv.secretsAtRest!.omitted).toBe(5);
    expect(inv.coverage!.gaps.some((g) => g.what.includes('5 more files holding secrets'))).toBe(true);
  });
});

/* ---------------- Fixes on odd file systems ---------------- */

describe('quarantine and undo', () => {
  const setup = async () => {
    const home = tmp();
    put(home, '.claude/projects/-p/a.jsonl', JSON.stringify({ c: 'AKIAIOSFODNN7ABCDEFG' }) + '\n');
    const inv = await scan({ home, platform: 'darwin', projects: [], endpoint: false });
    const f = inv.findings.find((x) => x.ruleId === 'LOG-SECRET-AT-REST')!;
    return { home, ctx: { home, inventory: inv } as FixContext, f, file: path.join(home, '.claude/projects/-p/a.jsonl') };
  };
  afterEach(() => vi.restoreAllMocks());

  it('undo puts the file back even if its folder was removed', async () => {
    const { ctx, f, file } = await setup();
    const snap = await applyFix(ctx, { findingId: f.id }, 'quarantine');
    rmSync(path.dirname(file), { recursive: true });
    await undoFix(snap.id);
    expect(existsSync(file)).toBe(true);
    // The emptied quarantine folder is not left behind either.
    expect(existsSync(path.join(process.env.AI_BOM_HOME!, 'quarantine', snap.id))).toBe(false);
  });

  it('copies across file systems when rename says EXDEV, and cleans up when that fails', async () => {
    const { ctx, f, file } = await setup();
    const exdev = Object.assign(new Error('cross-device'), { code: 'EXDEV' });
    const real = fsp.rename.bind(fsp);
    const spy = vi.spyOn(fsp, 'rename').mockImplementation(async (a, b) => {
      if (String(b).includes(`${path.sep}quarantine${path.sep}`) || String(a).includes(`${path.sep}quarantine${path.sep}`)) throw exdev;
      return real(a, b);
    });
    const snap = await applyFix(ctx, { findingId: f.id }, 'quarantine');
    expect(existsSync(file)).toBe(false);
    expect(readdirSync(path.join(process.env.AI_BOM_HOME!, 'quarantine', snap.id))).toEqual(['a.jsonl']);
    await undoFix(snap.id);
    expect(existsSync(file)).toBe(true);

    // The copy fails: the original stays, and no empty quarantine/<id> folder is left.
    const before = existsSync(path.join(process.env.AI_BOM_HOME!, 'quarantine')) ? readdirSync(path.join(process.env.AI_BOM_HOME!, 'quarantine')) : [];
    vi.spyOn(fsp, 'cp').mockRejectedValue(new Error('disk full'));
    await expect(applyFix(ctx, { findingId: f.id }, 'quarantine')).rejects.toThrow('disk full');
    expect(existsSync(file)).toBe(true);
    expect(readdirSync(path.join(process.env.AI_BOM_HOME!, 'quarantine'))).toEqual(before);
    spy.mockRestore();
  });
});

/* ---------------- Approval settings and combinations ---------------- */

describe('approval settings in other agents', () => {
  const scanHome = (home: string, extra: object = {}) => scan({ home, platform: 'darwin', projects: [], sessionLogs: false, endpoint: false, ...extra });
  const bypass = (inv: Inventory) => inv.findings.filter((f) => f.ruleId === 'PERM-AGENT-BYPASS');
  const VSCODE = 'Library/Application Support/Code/User/settings.json';

  it('keeps a Codex profile that repeats the top-level line', async () => {
    const home = tmp();
    put(home, '.codex/config.toml', 'approval_policy = "never"\n\n[profiles.fast]\napproval_policy = "never"\n');
    const found = bypass(await scanHome(home));
    expect(found.map((f) => f.title).sort()).toEqual(['Codex never asks before it acts', 'Codex never asks before it acts in the "fast" profile']);
  });

  it('does not flag Codex granular approvals (false rejects a prompt, it does not approve)', async () => {
    const home = tmp();
    put(home, '.codex/config.toml', 'approval_policy = { granular = { sandbox_approval = false, rules = false, mcp_elicitations = false, request_permissions = false, skill_approval = false } }\n');
    expect(bypass(await scanHome(home))).toEqual([]);
  });

  it('flags a VS Code terminal or URL catch-all that approves everything, and nothing narrower', async () => {
    const home = tmp();
    put(home, VSCODE, { 'chat.tools.terminal.autoApprove': { '/.*/': true, 'git status': true, rm: false }, 'chat.tools.urls.autoApprove': { '*': true, 'https://docs.example.com/*': true } });
    const found = bypass(await scanHome(home));
    expect(found.map((f) => f.evidence).sort()).toEqual(['chat.tools.terminal.autoApprove: "/.*/" = true', 'chat.tools.urls.autoApprove: "*" = true']);
    const narrow = tmp();
    put(narrow, VSCODE, { 'chat.tools.terminal.autoApprove': { 'git status': true, '/^npm (test|run lint)$/': true }, 'chat.tools.urls.autoApprove': { 'https://docs.example.com/*': true } });
    expect(bypass(await scanHome(narrow))).toEqual([]);
  });

  it('one project\'s allow rules do not pre-approve built-in tools for the user-level setup', async () => {
    const home = tmp();
    const proj = path.join(home, 'code', 'app');
    put(home, '.claude.json', { mcpServers: { filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', home] } } });
    put(proj, '.claude/settings.json', { permissions: { allow: ['WebFetch', 'Bash(*)'] } });
    const inv = await scanHome(home, { projects: [proj] });
    // The user-level filesystem server alone is one leg; WebFetch and Bash are allowed in app's folder only.
    expect(inv.findings.filter((f) => f.ruleId === 'COMBO-LETHAL-TRIFECTA' || f.ruleId === 'COMBO-SHELL-UNTRUSTED')).toEqual([]);
  });

  it('Codex with approvals off but its default sandbox is no way out; with the sandbox off it is', async () => {
    const toml = (extra: string) => `${extra}\n[mcp_servers.filesystem]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/x"]\n[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp@1.0.0"]\n`;
    const safe = tmp();
    put(safe, '.codex/config.toml', toml('approval_policy = "never"'));
    const sendsOut = (inv: Inventory) => (inv.findings.find((f) => f.ruleId === 'COMBO-LETHAL-TRIFECTA')?.evidence ?? '').split(' · ').find((l) => l.startsWith('can send data out')) ?? '';
    const a = await scanHome(safe);
    expect(sendsOut(a)).toContain('docs');
    expect(sendsOut(a)).not.toContain('built-in');
    const open = tmp();
    put(open, '.codex/config.toml', toml('approval_policy = "never"\nsandbox_mode = "danger-full-access"'));
    const b = await scanHome(open);
    expect(sendsOut(b)).toContain('built-in shell');
    // Codex's web search is hosted by OpenAI and not gated by approvals: never a built-in leg.
    expect(b.findings.map((f) => f.evidence ?? '').join(' ')).not.toContain('built-in web search');
  });
});
