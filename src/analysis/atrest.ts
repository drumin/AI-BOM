import { constants as FS, promises as fs } from 'node:fs';
import path from 'node:path';
import type { Findings } from '../checks/index.js';
import { logSources, type AgentId } from '../agentlogs.js';
import { allSecretMatches, tokenMatches, type TokenMatch } from '../util/secrets.js';
import { readJsonFile, writeJsonFile } from '../util/store.js';

/**
 * Secrets that sit in plain text where you forget them: what you pasted into an agent, what a tool printed, and
 * what you typed in a shell. Transcripts and shell history are the biggest unwatched stores of credentials on a
 * developer machine, and "don't ask again" approval rules can embed a whole command line, key included.
 *
 * This only ever reports COUNTS and FILE PATHS (and the kind of credential, such as "GitHub token"). The values are
 * matched in memory, reduced to a short fingerprint so repeats are not counted twice, and dropped; nothing here
 * can print one. Files are read in fixed-size windows (never a whole file), at most `perFileBytes` from the end of
 * each file and `budgetBytes` / `maxMillis` in total, so a multi-gigabyte log cannot stall a scan. Symlinks are
 * never followed (directories by the listing, files by `O_NOFOLLOW`).
 */

export type AtRestStore = AgentId | 'prompt-history' | 'shell-history' | 'approval-rules';

export interface AtRestFile {
  file: string;
  store: AtRestStore;
  /** Different secrets (the same key seen 40 times counts once). */
  secrets: number;
  /** Every time one was seen. */
  occurrences: number;
  /** Different secrets per credential type. */
  kinds: Record<string, number>;
  /** Readable by other users of this computer (POSIX only). */
  othersCanRead?: boolean;
  /** Only the most recent part of a large file was read. */
  truncated?: boolean;
  /** Approval rules: the rule file is shared with a repository (committed), not private to you. */
  shared?: boolean;
  /** Approval rules: how many rules hold a secret. */
  rules?: number;
}

export interface AtRestResult {
  files: AtRestFile[];
  /** Files (transcripts, history) looked at, including unchanged ones answered from the cache. */
  scanned: number;
  bytes: number;
  /** Files left unread because the byte or time budget ran out. */
  skipped: number;
}

export interface AtRestOptions {
  /** Most bytes read from one file (its newest part). Default 64 MiB. */
  perFileBytes?: number;
  /** Most bytes read in one scan. Default 512 MiB. */
  budgetBytes?: number;
  /** Stop starting new files after this long. Default 20 s. */
  maxMillis?: number;
  /** Remember counts per unchanged file here (counts only, never values). */
  cacheFile?: string;
}

const LABEL: Record<AtRestStore, string> = {
  'claude-code': 'Claude Code',
  codex: 'Codex',
  'gemini-cli': 'Gemini CLI',
  'claude-desktop': 'Claude Desktop',
  'copilot-cli': 'Copilot CLI',
  cline: 'Cline / Roo Code / Kilo Code',
  'prompt-history': 'prompt history',
  'shell-history': 'shell history',
  'approval-rules': 'approval rules',
};

const WINDOW = 1 << 20;
/** Longer than any credential we look for, so one that straddles two windows is seen whole. */
const OVERLAP = 4096;
const MAX_DISTINCT = 5000;
const CACHE_VERSION = 1;

/* ---------------- Matching ---------------- */

type Mode = 'tokens' | 'commands';

/** Counts distinct secrets by fingerprint. Fingerprints stay in memory for the length of one file. */
export class Tally {
  occurrences = 0;
  readonly seen = new Map<string, string>();
  add(m: TokenMatch) {
    this.occurrences++;
    if (!this.seen.has(m.fingerprint) && this.seen.size < MAX_DISTINCT) this.seen.set(m.fingerprint, m.kind);
  }
  kinds(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const k of this.seen.values()) out[k] = (out[k] ?? 0) + 1;
    return out;
  }
}

function matchesIn(text: string, mode: Mode): TokenMatch[] {
  // Known formats win, so a GitHub token typed as GITHUB_TOKEN=ghp_… is one GitHub token, not also an "assignment".
  return mode === 'commands' ? allSecretMatches(text) : tokenMatches(text);
}

/** Count secrets in a string held in memory (approval rules, tests). */
export function countSecrets(text: string, mode: Mode = 'commands'): Tally {
  const t = new Tally();
  for (const m of matchesIn(text, mode)) t.add(m);
  return t;
}

/** True if this one string (an approval rule, say) holds a credential. */
export const holdsSecret = (text: string): boolean => matchesIn(text, 'commands').length > 0;

/* ---------------- Reading ---------------- */

const noFollow = (FS as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;

/**
 * Stream the last `cap` bytes of one regular file through the matcher. A credential is attributed to the window
 * where it starts, and each window repeats the tail of the one before, so nothing is missed or counted twice at the
 * seams. Returns undefined when the file is not a plain file (a symlink, a device) or cannot be opened.
 */
async function scanFile(file: string, mode: Mode, cap: number, until: () => boolean): Promise<{ tally: Tally; read: number; truncated: boolean } | undefined> {
  let handle;
  try {
    handle = await fs.open(file, FS.O_RDONLY | noFollow);
  } catch {
    return undefined;
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) return undefined;
    const start = Math.max(0, st.size - cap);
    const tally = new Tally();
    const buf = Buffer.allocUnsafe(WINDOW);
    let pos = start;
    let carry = '';
    let from = start; // first absolute position this window may claim
    let read = 0;
    while (pos < st.size) {
      if (until()) break;
      const { bytesRead } = await handle.read(buf, 0, Math.min(WINDOW, st.size - pos), pos);
      if (!bytesRead) break;
      read += bytesRead;
      const text = carry + buf.toString('latin1', 0, bytesRead);
      const base = pos - carry.length;
      const end = pos + bytesRead;
      const last = end >= st.size;
      const to = last ? Infinity : end - OVERLAP;
      for (const m of matchesIn(text, mode)) {
        const at = base + m.index;
        if (at >= from && at < to) tally.add(m);
      }
      if (last) break;
      from = to;
      carry = text.slice(-(OVERLAP + 1));
      pos = end;
    }
    return { tally, read, truncated: start > 0 };
  } finally {
    await handle.close().catch(() => {});
  }
}

interface CacheEntry {
  size: number;
  mtimeMs: number;
  secrets: number;
  occurrences: number;
  kinds: Record<string, number>;
  truncated?: boolean;
}
interface Cache {
  version: number;
  cap: number;
  files: Record<string, CacheEntry>;
}

const isOpen = (mode: number) => (mode & 0o044) !== 0;

export interface AtRestInput {
  home: string;
  claudeDir: string;
  platform: NodeJS.Platform;
  appSupport: string;
  /** Claude Code settings documents: the rules in `permissions.allow` are checked. */
  settings?: { file: string; scope: string; allow: string[] }[];
}

/** Shell history files in their usual places (an unusual $HISTFILE is not followed). */
function historyFiles(i: AtRestInput): string[] {
  const h = i.home;
  return [
    path.join(h, '.zsh_history'),
    path.join(h, '.bash_history'),
    path.join(h, '.local', 'share', 'fish', 'fish_history'),
    ...(i.platform === 'win32' ? [path.join(i.appSupport, 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine', 'ConsoleHost_history.txt')] : []),
  ];
}

export async function scanSecretsAtRest(input: AtRestInput, opts: AtRestOptions = {}): Promise<AtRestResult> {
  const cap = opts.perFileBytes ?? 64 * 1024 * 1024;
  let budget = opts.budgetBytes ?? 512 * 1024 * 1024;
  const deadline = Date.now() + (opts.maxMillis ?? 20_000);
  const until = () => Date.now() > deadline || budget <= 0;
  const cache: Cache = { version: CACHE_VERSION, cap, files: {} };
  const old = opts.cacheFile ? await readJsonFile<Cache>(opts.cacheFile) : undefined;
  const prior = old?.version === CACHE_VERSION && old.cap === cap && old.files && typeof old.files === 'object' ? old.files : {};
  const result: AtRestResult = { files: [], scanned: 0, bytes: 0, skipped: 0 };

  const todo: { file: string; store: AtRestStore; mode: Mode }[] = [];
  for (const f of historyFiles(input)) todo.push({ file: f, store: 'shell-history', mode: 'commands' });
  for (const f of [path.join(input.claudeDir, 'history.jsonl'), path.join(input.home, '.codex', 'history.jsonl')]) todo.push({ file: f, store: 'prompt-history', mode: 'tokens' });
  // Newest first within each agent; days is huge on purpose: an old transcript holds its secrets just as well.
  for (const s of await logSources({ claudeDir: input.claudeDir, home: input.home }, { days: 36_500, maxFiles: 5000, maxFileBytes: Number.MAX_SAFE_INTEGER })) {
    for (const f of s.files) todo.push({ file: f, store: s.agent, mode: 'tokens' });
  }

  for (const t of todo) {
    let st;
    try {
      st = await fs.lstat(t.file);
    } catch {
      continue;
    }
    if (!st.isFile()) continue; // symlinks (a history file pointing at /dev/null, say) and anything odd are left alone
    result.scanned++;
    const hit = prior[t.file];
    let entry: CacheEntry | undefined = hit && hit.size === st.size && hit.mtimeMs === st.mtimeMs ? hit : undefined;
    if (!entry) {
      if (until()) {
        result.skipped++;
        continue;
      }
      const r = await scanFile(t.file, t.mode, cap, until);
      if (!r) continue;
      budget -= r.read;
      result.bytes += r.read;
      entry = { size: st.size, mtimeMs: st.mtimeMs, secrets: r.tally.seen.size, occurrences: r.tally.occurrences, kinds: r.tally.kinds(), truncated: r.truncated || undefined };
      // A read cut short by the budget must not be remembered as "clean".
      if (until() && r.read < Math.min(cap, st.size)) {
        result.skipped++;
        if (!entry.secrets) continue;
      } else cache.files[t.file] = entry;
    } else cache.files[t.file] = entry;
    if (entry.secrets) {
      result.files.push({ file: t.file, store: t.store, secrets: entry.secrets, occurrences: entry.occurrences, kinds: entry.kinds, othersCanRead: input.platform !== 'win32' && isOpen(st.mode), truncated: entry.truncated });
    }
  }

  // "Don't ask again" rules: a saved approval can hold the whole command, key included.
  for (const d of input.settings ?? []) {
    const t = countSecrets(d.allow.join('\n'), 'commands');
    if (!t.seen.size) continue;
    result.files.push({
      file: d.file,
      store: 'approval-rules',
      secrets: t.seen.size,
      occurrences: t.occurrences,
      kinds: t.kinds(),
      rules: d.allow.filter(holdsSecret).length,
      shared: d.scope === 'project' && path.basename(d.file) === 'settings.json',
    });
  }

  if (opts.cacheFile) await writeJsonFile(opts.cacheFile, cache).catch(() => {});
  result.files.sort((a, b) => b.secrets - a.secrets || a.file.localeCompare(b.file));
  return result;
}

/* ---------------- Findings ---------------- */

/** Which kind of place a finding's file is. Decided from the name alone, so a fix can re-check it. */
export function atRestKind(location: string): 'shell-history' | 'approval-rules' | 'transcript' {
  const base = path.basename(location);
  if (/^(\.zsh_history|\.bash_history|fish_history|ConsoleHost_history\.txt)$/.test(base)) return 'shell-history';
  if (/^settings(\.local)?\.json$/.test(base)) return 'approval-rules';
  return 'transcript';
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const kindList = (kinds: Record<string, number>) => Object.keys(kinds).sort().slice(0, 6).join(', ');
const MAX_FINDINGS = 40;

export function addAtRestFindings(f: Findings, r: AtRestResult): void {
  const shown = r.files.slice(0, MAX_FINDINGS);
  for (const x of shown) {
    const counts = `${plural(x.secrets, 'different secret')} (seen ${x.occurrences} ${x.occurrences === 1 ? 'time' : 'times'})`;
    const note = x.truncated ? ' Only the most recent part of this large file was read, so there may be more.' : '';
    const types = kindList(x.kinds);
    if (x.store === 'shell-history') {
      f.add('LOG-SECRET-AT-REST', 'medium', {
        title: 'Secrets typed into your shell are saved in its history',
        location: x.file,
        evidence: types,
        detail: `Found ${counts} in commands you ran. Any program running as you can read this file, and backups and dotfile repos often include it.${note}`,
        remediation: 'Rotate each credential that is still live. Then open the history file in an editor and delete those lines (AI-BOM does not edit shell history for you). To stop it happening again, put a space before commands that carry a secret (set HISTCONTROL=ignorespace in bash, or setopt HIST_IGNORE_SPACE in zsh) and load keys from your keychain instead of typing them.',
      });
    } else if (x.store === 'approval-rules') {
      f.add('LOG-SECRET-AT-REST', x.shared ? 'high' : 'medium', {
        title: 'A saved "don\'t ask again" approval rule contains a secret',
        location: x.file,
        evidence: types,
        detail: `${plural(x.rules ?? 1, 'allow rule')} in this file hold${(x.rules ?? 1) === 1 ? 's' : ''} ${counts}. Agents save the whole command when you choose "don't ask again", so a command with a key in it is stored with the key.${x.shared ? ' This file belongs to a project and is normally committed to git, so the secret is shared with everyone who can see the repository.' : ''}`,
        remediation: 'Rotate the credential. Remove the rule (the fix button does this and Undo brings it back), then allow the command again in a form that reads the key from the environment.',
      });
    } else {
      const open = x.othersCanRead;
      const label = LABEL[x.store];
      f.add('LOG-SECRET-AT-REST', open ? 'medium' : 'low', {
        title: x.store === 'prompt-history' ? `Secrets saved in your ${label}` : `Secrets saved in ${label} session logs`,
        location: x.file,
        evidence: types,
        detail: `Found ${counts}. ${x.store === 'prompt-history' ? 'This keeps what you typed' : 'Transcripts keep everything you pasted and everything a tool printed'}, so a key that appeared once stays on disk in plain text.${open ? ' Other users of this computer can read this file.' : ''}${note}`,
        remediation: `Rotate each credential that is still live. To stop keeping this ${x.store === 'prompt-history' ? 'history' : 'transcript'}, use the Quarantine fix: it moves the file to ~/.ai-bom/quarantine (Undo puts it back, and the file keeps its secrets until you delete it there). Close the agent first. ${x.store === 'claude-code' ? 'Claude Code\'s cleanupPeriodDays setting limits how long transcripts are kept. ' : ''}Do not paste secrets into prompts; load them from a keychain.`,
      });
    }
  }
  const rest = r.files.slice(MAX_FINDINGS);
  if (rest.length) {
    const secrets = rest.reduce((n, x) => n + x.secrets, 0);
    f.add('LOG-SECRET-AT-REST', 'low', {
      title: `${plural(rest.length, 'more file')} holding secrets`,
      location: path.dirname(rest[0].file),
      evidence: kindList(Object.assign({}, ...rest.map((x) => x.kinds))),
      detail: `Only the ${MAX_FINDINGS} files with the most secrets are listed one by one. The other ${rest.length} hold ${plural(secrets, 'different secret')} between them.`,
    });
  }
}

/** The part of the result that goes into the inventory: counts and paths, never values. */
export function atRestSummary(r: AtRestResult) {
  return {
    scanned: r.scanned,
    skipped: r.skipped,
    files: r.files.slice(0, 200).map((x) => ({ file: x.file, store: x.store, secrets: x.secrets, occurrences: x.occurrences, kinds: x.kinds })),
  };
}
