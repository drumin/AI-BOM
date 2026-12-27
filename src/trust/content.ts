import path from 'node:path';
import { promises as fs } from 'node:fs';
import { createHash } from 'node:crypto';
import type { Collector } from '../collector.js';
import type { Asset } from '../types.js';
import { createReadStream } from 'node:fs';
import { longHash, shortHash, stableJson } from '../util/hash.js';
import { SKILL_FILE_CAP, walkFiles } from '../util/fs.js';
import { redactArgs, redactText, redactUrl } from '../util/secrets.js';
import { tilde, untildeDeep } from '../util/paths.js';

/**
 * Content fingerprints: hashes of what an asset is made of, never the content itself.
 *
 *   tool:<name>     an MCP tool's name, description, parameters (what the model reads)
 *   live:<name>     the same as the running server sent it (description, input schema, annotations)
 *   file:<path>     a skill/agent/command/instructions file, path relative to the asset
 *   script:<path>   a script a hook runs (relative to the project, `plugin:` for a plugin's own files, ~ for the home folder)
 *   command         a hook's command line
 *   config          how an MCP server is started (command, arguments, address, variable names); pinned for MCP servers only
 *   where           where an asset is configured (your own setting; it only feeds `ai-bom diff`)
 *
 * `tool:`, `live:`, `file:`, `script:`, `command` and an MCP server's `config` are the parts a publisher or
 * another program can change behind your back, so they are what "approved" means (see pins.ts).
 *
 * Text files are hashed with Windows line endings turned into Unix ones, so a Windows and a Linux checkout
 * of the same repository give the same hashes. Hashes are 128 bits (32 hex characters).
 *
 * Bump HASH_VERSION whenever the way a part is read or hashed changes (pins.ts keeps old approvals and compares
 * them in a way that tolerates the older, shorter hashes: unchanged assets are re-recorded quietly, changed ones
 * stay reported). Bump ANALYZER_VERSION whenever the code that reads tools out of a server's source changes what
 * it extracts (pins.ts re-records tool hashes quietly when only that changed).
 */
export const HASH_VERSION = 2;
export const ANALYZER_VERSION = 1;

const PIN_PART = /^(tool:|live:|file:|script:|command$|config$)/;
export const isPinPart = (key: string): boolean => PIN_PART.test(key);

/** Largest file read into memory; a larger one is hashed as raw bytes while streaming. */
const MAX_HASH_BYTES = 8 * 1024 * 1024;
/** Files in a skill folder that are not content: operating system leftovers and compiled caches. */
const JUNK = /^(\.DS_Store|Thumbs\.db|desktop\.ini|__pycache__|.*\.py[co])$/i;
/** True for a `file:` part that is only an operating system leftover or a compiled cache. */
export const isJunkPart = (key: string): boolean => key.startsWith('file:') && JUNK.test(key.slice(5).split('/').pop() ?? '');
/** How many files are counted (not hashed) in a skill folder. */
const MAX_WALK = 5000;
const slash = (p: string) => p.split(path.sep).join('/');

async function streamHash(file: string): Promise<string> {
  const h = createHash('sha256');
  for await (const chunk of createReadStream(file)) h.update(chunk as Buffer);
  return h.digest('hex').slice(0, 32);
}

/** Hash of a file's content; text has its line endings made the same everywhere. */
async function contentHash(real: string): Promise<string> {
  const st = await fs.stat(real);
  if (!st.isFile()) return 'not-a-file';
  if (st.size > MAX_HASH_BYTES) return streamHash(real);
  const buf = await fs.readFile(real);
  const isText = !buf.subarray(0, 8000).includes(0);
  const bytes = isText && buf.includes(13) ? Buffer.from(buf.toString('latin1').replace(/\r\n/g, '\n'), 'latin1') : buf;
  return createHash('sha256').update(bytes).digest('hex').slice(0, 32);
}

/**
 * Fingerprint one file. A path that goes through a link (the file itself, or a folder above it) also hashes where the
 * link leads, so pointing it somewhere else is a change even when the new target has the same text.
 * `expected` is where the file would be if no link were involved.
 */
async function hashFile(file: string, home: string, expected?: string): Promise<string> {
  try {
    const real = await fs.realpath(file);
    const digest = await contentHash(real);
    if (digest === 'not-a-file') return digest;
    return expected && real !== expected ? longHash('link', tilde(real, home), digest) : digest;
  } catch {
    return 'unreadable';
  }
}

async function fileParts(a: Asset, home: string, out: Record<string, string>): Promise<void> {
  if (!a.path) return;
  let st;
  try {
    st = await fs.stat(a.path);
  } catch {
    return;
  }
  if (st.isFile()) {
    out[`file:${redactText(path.basename(a.path))}`] = await hashFile(a.path, home);
    return;
  }
  if (!st.isDirectory()) return;
  const root = await fs.realpath(a.path).catch(() => a.path!);
  const all = (await walkFiles(a.path, 6, MAX_WALK, (n) => JUNK.test(n))).sort();
  const one = (rel: string) => hashFile(path.join(a.path!, rel), home, path.join(root, rel));
  for (const rel of all.slice(0, SKILL_FILE_CAP)) out[`file:${redactText(slash(rel))}`] = await one(rel);
  // Files past the first SKILL_FILE_CAP (in name order) are not listed one by one, but they are still read: one
  // combined fingerprint, so changing or adding any of them is a change. A folder too big to walk says so.
  if (all.length > SKILL_FILE_CAP) {
    const rest: string[] = [];
    for (const rel of all.slice(SKILL_FILE_CAP)) rest.push(`${slash(rel)}\0${await one(rel)}`);
    out[`file:(files after the first ${SKILL_FILE_CAP})`] = longHash(...rest);
  }
  if (all.length >= MAX_WALK) out[`file:(more than ${MAX_WALK} files)`] = 'too-many';
}

function where(a: Asset): string {
  return shortHash(stableJson(a.occurrences.map((o) => [o.client, o.scope, o.enabled === false ? 'off' : 'on']).sort()));
}

/**
 * Name of a script that a hook runs, the same on every machine: relative to the project when it lives in
 * one, without the version folder for a plugin's own files, and with ~ for the home folder.
 */
function scriptKey(abs: string, a: Asset, col: Collector): string {
  const home = col.ctx.home;
  const plugin = slash(abs).match(/\/plugins\/cache\/([^/]+)\/([^/]+)\/[^/]+\/(.+)$/);
  if (plugin) return `plugin:${plugin[1]}/${plugin[2]}/${plugin[3]}`;
  const roots = [...a.occurrences.map((o) => o.project), ...col.ctx.projects]
    .filter((r): r is string => !!r && r !== home && r !== '/')
    .sort((x, y) => y.length - x.length);
  for (const r of roots) if (abs.startsWith(r + path.sep)) return slash(path.relative(r, abs));
  return slash(tilde(abs, home));
}

/**
 * Where an asset is configured, as a hash: what stays the same when a command, arguments or version are edited
 * (kind, name, and the file it is configured in; for a hook in a JSON file the position instead of the name).
 * Pins use it to find the approval of an asset whose id changed because an editable field is part of the id.
 */
export function identityOf(a: Asset): string {
  const hookByPath = a.kind === 'hook' && a.occurrences.some((o) => o.jsonPath);
  const sources = [...new Set(a.occurrences.map((o) => `${o.client}|${o.source}${hookByPath && o.jsonPath ? `|${JSON.stringify(o.jsonPath)}` : ''}`))].sort();
  return longHash(a.kind, hookByPath ? '' : a.name, ...sources);
}

/** Compute and attach `hashes` to every asset that has something worth fingerprinting. */
export async function fingerprintAssets(col: Collector): Promise<void> {
  const home = col.ctx.home;
  for (const a of col.assets.values()) {
    const out: Record<string, string> = {};
    if (a.kind === 'mcp-server' && a.mcp) {
      const m = a.mcp;
      const envNames = new Set<string>([...Object.keys(m.env ?? {}), ...a.occurrences.flatMap((o) => Object.keys(o.env ?? {}))]);
      const headerNames = new Set<string>([...Object.keys(m.headers ?? {}), ...a.occurrences.flatMap((o) => Object.keys(o.headers ?? {}))]);
      out.config = longHash(
        stableJson({
          transport: m.transport,
          command: m.command && redactText(m.command),
          args: m.args && redactArgs(m.args),
          url: m.url && redactUrl(m.url),
          remoteUrl: m.remoteUrl && redactUrl(m.remoteUrl),
          env: [...envNames].sort(),
          headers: [...headerNames].sort(),
          package: m.package ? [m.package.ecosystem, m.package.name, m.package.version ?? '', m.package.pinned] : undefined,
        }),
      );
      for (const t of m.tools ?? []) {
        const name = redactText(t.name);
        out[`tool:${name}`] = longHash(stableJson({ d: t.description ?? '', p: t.params ?? [], a: t.annotations ?? {} }));
        if (t.liveHash) out[`live:${name}`] = t.liveHash;
      }
    } else if (a.kind === 'hook' && a.hook) {
      out.command = longHash(redactText(a.hook.command));
      for (const s of a.hook.explanation?.scripts ?? []) {
        const abs = untildeDeep(s, home);
        out[`script:${redactText(scriptKey(abs, a, col))}`] = await hashFile(abs, home);
      }
    } else if (a.kind === 'skill' || a.kind === 'agent' || a.kind === 'command' || a.kind === 'instructions') {
      await fileParts(a, home, out);
    } else if (a.kind === 'connector' && a.connector) {
      out.config = longHash(stableJson([a.connector.platform, a.connector.access]));
    } else if (a.kind === 'telemetry' && a.telemetry) {
      out.config = longHash(stableJson({ e: a.telemetry.endpoint && redactUrl(a.telemetry.endpoint), p: a.telemetry.protocol, l: a.telemetry.logsPrompts, t: a.telemetry.logsToolDetails, s: a.telemetry.signals }));
    }
    a.identity = identityOf(a);
    if (Object.keys(out).length) {
      out.where = where(a);
      a.hashes = out;
    }
  }
}

/** Two hashes are the same when one is the start of the other (an older, shorter hash of the same content). */
export const sameHash = (approved: string, now: string): boolean => approved === now || (approved.length < now.length && now.startsWith(approved));
