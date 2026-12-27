import path from 'node:path';
import { promises as fs } from 'node:fs';
import type { Asset, Finding } from './types.js';
import { compareParts, describePart } from './trust/pins.js';

/**
 * Compare two saved scans (`ai-bom scan --json`, `ai-bom check --json`): which assets were added, removed
 * or changed, and which findings are new or resolved. Used by `ai-bom diff` and `ai-bom check --baseline`.
 *
 * Assets are matched by id first (same machine, same place), then by kind, name and path relative to the
 * project, so a baseline made in one checkout still lines up with a scan of another (CI vs your laptop).
 * Muted findings are ignored on both sides.
 */

export interface InventoryLike {
  assets: Asset[];
  findings: Finding[];
  /** Folder that was scanned (`check --json`). */
  root?: string;
  projects?: { path: string }[];
  scannedAt?: string;
}

export interface AssetRef {
  id: string;
  kind: Asset['kind'];
  name: string;
  /** Where it is configured (project-relative when inside the scanned folder). */
  where?: string;
}

export interface InventoryDiff {
  assets: { added: AssetRef[]; removed: AssetRef[]; changed: (AssetRef & { changes: string[] })[] };
  findings: { new: Finding[]; resolved: Finding[] };
  /** False when the older scan has no content fingerprints, so "changed" could not be told. */
  comparable: boolean;
  notes: string[];
}

export async function loadInventoryFile(file: string): Promise<InventoryLike> {
  let data: unknown;
  try {
    data = JSON.parse(await fs.readFile(file, 'utf8'));
  } catch (e) {
    throw new Error(`Could not read ${file}: ${(e as NodeJS.ErrnoException).code === 'ENOENT' ? 'no such file' : 'it is not valid JSON'}.`);
  }
  const d = data as Partial<InventoryLike> | null;
  if (!d || !Array.isArray(d.assets) || !Array.isArray(d.findings)) {
    throw new Error(`${file} does not look like an AI-BOM scan. Make one with \`ai-bom scan --json <file>\` or \`ai-bom check --json\`.`);
  }
  return { assets: d.assets, findings: d.findings, root: typeof d.root === 'string' ? d.root : undefined, projects: Array.isArray(d.projects) ? d.projects : undefined, scannedAt: d.scannedAt };
}

const slash = (p: string) => p.replace(/\\/g, '/');

function makeNormalizer(inv: InventoryLike) {
  const roots = [inv.root, ...(inv.projects ?? []).map((p) => p.path)].filter((r): r is string => !!r && r !== '/').map(slash).sort((a, b) => b.length - a.length);
  const bases = new Set(roots.map((r) => path.posix.basename(r)).filter(Boolean));
  const text = (s: string) => {
    let t = slash(s);
    for (const r of roots) t = t.split(`${r}/`).join('');
    return t;
  };
  const name = (n: string) => {
    let t = n;
    for (const b of bases) if (t.startsWith(`${b}/`)) t = t.slice(b.length + 1);
    return text(t);
  };
  return { text, name };
}

function assetKey(a: Asset, norm: ReturnType<typeof makeNormalizer>): string {
  const sources = [...new Set(a.occurrences.map((o) => norm.text(o.source)))].sort();
  return `${a.kind}|${norm.name(a.name)}|${sources.join(';')}`;
}

function describeChange(key: string, kind: 'changed' | 'added' | 'removed'): string {
  if (key === 'config') return 'its setup changed (command, arguments, address or variable names)';
  if (key === 'where') return 'where it is turned on changed';
  return `${describePart(key)} (${kind === 'added' ? 'new' : kind})`;
}

export function diffInventories(before: InventoryLike, after: InventoryLike): InventoryDiff {
  const nb = makeNormalizer(before);
  const na = makeNormalizer(after);
  const ref = (a: Asset, norm: ReturnType<typeof makeNormalizer>): AssetRef => ({ id: a.id, kind: a.kind, name: a.name, where: a.occurrences[0] ? norm.text(a.occurrences[0].source) : undefined });

  // Match assets: same id first, then same kind + name + relative path.
  const pairs = new Map<Asset, Asset>(); // after -> before
  const oldLeft = new Map(before.assets.map((a) => [a.id, a]));
  const newLeft: Asset[] = [];
  for (const a of after.assets) {
    const o = oldLeft.get(a.id);
    if (o) {
      pairs.set(a, o);
      oldLeft.delete(a.id);
    } else newLeft.push(a);
  }
  const byKey = new Map<string, Asset[]>();
  for (const o of oldLeft.values()) byKey.set(assetKey(o, nb), [...(byKey.get(assetKey(o, nb)) ?? []), o]);
  const added: Asset[] = [];
  for (const a of newLeft) {
    const list = byKey.get(assetKey(a, na));
    const o = list?.shift();
    if (o) {
      pairs.set(a, o);
      oldLeft.delete(o.id);
    } else added.push(a);
  }
  const removed = [...oldLeft.values()];

  const notes: string[] = [];
  let comparable = true;
  const changed: InventoryDiff['assets']['changed'] = [];
  for (const [a, o] of pairs) {
    if (!a.hashes && !o.hashes) continue;
    if (!a.hashes || !o.hashes) {
      comparable = false;
      continue;
    }
    const d = compareParts(o.hashes, a.hashes);
    const changes = [...d.changed.map((k) => describeChange(k, 'changed')), ...d.added.map((k) => describeChange(k, 'added')), ...d.removed.map((k) => describeChange(k, 'removed'))];
    if (changes.length) changed.push({ ...ref(a, na), changes });
  }
  if (!comparable) notes.push('The older scan has no content fingerprints (it was made by an older AI-BOM), so changes to assets that exist in both could not be detected. Additions, removals and findings were compared.');

  // Findings: identity is rule + the asset it is about + location + evidence, with folder paths made relative.
  const newKey = new Map<string, string>(); // asset id (after) -> key
  const oldKey = new Map<string, string>(); // asset id (before) -> key
  for (const a of after.assets) newKey.set(a.id, assetKey(a, na));
  for (const [a, o] of pairs) oldKey.set(o.id, assetKey(a, na));
  for (const o of before.assets) if (!oldKey.has(o.id)) oldKey.set(o.id, assetKey(o, nb));
  const fkey = (f: Finding, keys: Map<string, string>, norm: ReturnType<typeof makeNormalizer>) =>
    [f.ruleId, f.assetId ? keys.get(f.assetId) ?? f.assetId : '', f.location ? norm.text(f.location) : '', norm.text(f.evidence ?? ''), norm.text(f.title)].join('\u0000');
  const live = (list: Finding[]) => list.filter((f) => !f.muted);
  const oldF = new Map(live(before.findings).map((f) => [fkey(f, oldKey, nb), f]));
  const newF = new Map(live(after.findings).map((f) => [fkey(f, newKey, na), f]));

  return {
    assets: { added: added.map((a) => ref(a, na)), removed: removed.map((a) => ref(a, nb)), changed },
    findings: { new: [...newF].filter(([k]) => !oldF.has(k)).map(([, f]) => f), resolved: [...oldF].filter(([k]) => !newF.has(k)).map(([, f]) => f) },
    comparable,
    notes,
  };
}

export const isEmpty = (d: InventoryDiff): boolean => !d.assets.added.length && !d.assets.removed.length && !d.assets.changed.length && !d.findings.new.length && !d.findings.resolved.length;

const SEV = ['critical', 'high', 'medium', 'low', 'info'];

/** Plain-text report. `onlyNew` leaves out removed assets and resolved findings (`check --baseline`). */
export function renderDiff(d: InventoryDiff, opts: { onlyNew?: boolean; style?: { bold: (s: string) => string; dim: (s: string) => string; red: (s: string) => string; green: (s: string) => string; yellow: (s: string) => string } } = {}): string {
  const id = (s: string) => s;
  const st = opts.style ?? { bold: id, dim: id, red: id, green: id, yellow: id };
  const out: string[] = [];
  const where = (r: AssetRef) => (r.where ? st.dim(`  ${r.where}`) : '');
  out.push(st.bold('Assets'));
  const any = d.assets.added.length || d.assets.changed.length || (!opts.onlyNew && d.assets.removed.length);
  if (!any) out.push(st.dim('  No assets added, changed or removed.'));
  for (const a of d.assets.added) out.push(`  ${st.green('+ new')}      ${a.kind} ${a.name}${where(a)}`);
  for (const a of d.assets.changed) out.push(`  ${st.yellow('~ changed')}  ${a.kind} ${a.name}${where(a)}\n             ${st.dim(a.changes.slice(0, 6).join('; ') + (a.changes.length > 6 ? `; and ${a.changes.length - 6} more` : ''))}`);
  if (!opts.onlyNew) for (const a of d.assets.removed) out.push(`  ${st.red('- removed')}  ${a.kind} ${a.name}${where(a)}`);
  const sort = (l: Finding[]) => [...l].sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  out.push('');
  out.push(st.bold(`New findings (${d.findings.new.length})`));
  if (!d.findings.new.length) out.push(st.dim('  None.'));
  for (const f of sort(d.findings.new)) out.push(`  ${f.severity.toUpperCase().padEnd(8)} ${f.title}${f.location ? st.dim(` — ${f.location}`) : ''}${f.evidence ? `\n           ${st.dim(f.evidence)}` : ''}`);
  if (!opts.onlyNew) {
    out.push('');
    out.push(st.bold(`Resolved findings (${d.findings.resolved.length})`));
    if (!d.findings.resolved.length) out.push(st.dim('  None.'));
    for (const f of sort(d.findings.resolved)) out.push(`  ${f.severity.toUpperCase().padEnd(8)} ${f.title}${f.location ? st.dim(` — ${f.location}`) : ''}`);
  }
  for (const n of d.notes) out.push('', st.yellow(`! ${n}`));
  return out.join('\n');
}
