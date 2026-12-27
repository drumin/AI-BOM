import path from 'node:path';
import { promises as fs } from 'node:fs';
import { createHash } from 'node:crypto';
import type { Collector } from '../collector.js';
import type { Asset } from '../types.js';
import { shortHash, stableJson } from '../util/hash.js';
import { SKILL_FILE_CAP, walkFiles } from '../util/fs.js';
import { redactArgs, redactText, redactUrl } from '../util/secrets.js';
import { tilde, untildeDeep } from '../util/paths.js';

/**
 * Content fingerprints: hashes of what an asset is made of, never the content itself.
 *
 *   tool:<name>     an MCP tool's name, description, parameters (what the model reads)
 *   live:<name>     the same as the running server sent it (description, input schema, annotations)
 *   file:<path>     a skill/agent/command/instructions file, path relative to the asset
 *   script:<path>   a script a hook runs (path with ~ for the home folder)
 *   command         a hook's command line
 *   config / where  how an asset is set up (command, arguments, URL, variable names) and where it is configured
 *
 * `tool:`, `live:`, `file:`, `script:` and `command` are the parts a publisher or another program can change
 * behind your back, so they are what "approved" means (see pins.ts). `config` and `where` are your own
 * settings; they only feed `ai-bom diff`.
 *
 * Bump HASH_VERSION whenever the way a part is read or hashed changes, so stored approvals are
 * re-adopted instead of every asset suddenly looking changed.
 */
export const HASH_VERSION = 1;

const PIN_PART = /^(tool:|live:|file:|script:|command$)/;
export const isPinPart = (key: string): boolean => PIN_PART.test(key);

/** Largest file read into memory to hash it; a larger one is hashed by size only. */
const MAX_HASH_BYTES = 8 * 1024 * 1024;

async function hashFile(file: string, within?: string): Promise<string> {
  try {
    const real = await fs.realpath(file);
    // A link that leaves the asset's own folder is recorded as a link, not followed.
    if (within && real !== within && !real.startsWith(within + path.sep)) return 'outside-link';
    const st = await fs.stat(real);
    if (!st.isFile()) return 'not-a-file';
    if (st.size > MAX_HASH_BYTES) return `large-${st.size}`;
    return createHash('sha256').update(await fs.readFile(real)).digest('hex').slice(0, 12);
  } catch {
    return 'unreadable';
  }
}

async function fileParts(a: Asset, out: Record<string, string>): Promise<void> {
  if (!a.path) return;
  let st;
  try {
    st = await fs.stat(a.path);
  } catch {
    return;
  }
  if (st.isFile()) {
    out[`file:${path.basename(a.path)}`] = await hashFile(a.path);
    return;
  }
  if (!st.isDirectory()) return;
  const root = await fs.realpath(a.path).catch(() => a.path!);
  const files = await walkFiles(a.path, 6, SKILL_FILE_CAP);
  for (const rel of files) out[`file:${rel.split(path.sep).join('/')}`] = await hashFile(path.join(a.path, rel), root);
  // A skill with more files than are hashed says so, so adding one past the limit is not invisible.
  if (files.length >= SKILL_FILE_CAP) out['file:(more than the first ' + SKILL_FILE_CAP + ' files)'] = 'capped';
}

function where(a: Asset): string {
  return shortHash(stableJson(a.occurrences.map((o) => [o.client, o.scope, o.enabled === false ? 'off' : 'on']).sort()));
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
      out.config = shortHash(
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
        out[`tool:${t.name}`] = shortHash(stableJson({ d: t.description ?? '', p: t.params ?? [], a: t.annotations ?? {} }));
        if (t.liveHash) out[`live:${t.name}`] = t.liveHash;
      }
    } else if (a.kind === 'hook' && a.hook) {
      out.command = shortHash(redactText(a.hook.command));
      for (const s of a.hook.explanation?.scripts ?? []) {
        const abs = untildeDeep(s, home);
        out[`script:${tilde(abs, home)}`] = await hashFile(abs);
      }
    } else if (a.kind === 'skill' || a.kind === 'agent' || a.kind === 'command' || a.kind === 'instructions') {
      await fileParts(a, out);
    } else if (a.kind === 'connector' && a.connector) {
      out.config = shortHash(stableJson([a.connector.platform, a.connector.access]));
    } else if (a.kind === 'telemetry' && a.telemetry) {
      out.config = shortHash(stableJson({ e: a.telemetry.endpoint && redactUrl(a.telemetry.endpoint), p: a.telemetry.protocol, l: a.telemetry.logsPrompts, t: a.telemetry.logsToolDetails, s: a.telemetry.signals }));
    }
    if (Object.keys(out).length) {
      out.where = where(a);
      a.hashes = out;
    }
  }
}
