import path from 'node:path';
import { promises as fs } from 'node:fs';
import type { Collector } from '../collector.js';
import type { Findings } from '../checks/index.js';
import type { Approval, Asset, AssetKind, Inventory } from '../types.js';
import { dataDir, readJsonFile, writeJsonFile } from '../util/store.js';
import { HASH_VERSION, isPinPart } from './content.js';

/**
 * Approved state ("trust on first use").
 *
 * The first time AI-BOM sees a server's tools, a skill, a hook (and the scripts it runs) or an
 * instruction file, it records a hash of each part as the approved state. From then on every scan
 * compares with that record and keeps reporting "changed since you approved it" until you approve
 * the new version with `ai-bom pin`. The record is never rewritten by a scan, so a change cannot
 * hide by being seen once. Only hashes are stored, never content.
 *
 * An asset that first shows up later is "new", not "changed": it is adopted as approved on that scan.
 */

export interface PinEntry {
  kind: AssetKind;
  name: string;
  approvedAt: string;
  lastSeen: string;
  /** Hash of each part at approval (see content.ts). Empty for a server whose tools were not readable yet. */
  parts: Record<string, string>;
  /** You asked AI-BOM to stop tracking this asset (`ai-bom unpin`). */
  untracked?: true;
}

export interface PinFile {
  version: 2;
  hashVersion: number;
  pins: Record<string, PinEntry>;
}

export const defaultPinsFile = () => path.join(dataDir(), 'pins.json');
const LEGACY_FILE = 'tool-hashes.json';
const DAY = 86_400_000;
/** Approvals of assets not seen for this long are dropped. */
const FORGET_AFTER_DAYS = 180;
const MAX_PINS = 5000;
const MAX_PARTS = 400;

const ID = /^[a-z-]+:[0-9a-f]{12}$/;
const HASH = /^[0-9a-z-]{1,24}$/;
const KINDS: AssetKind[] = ['mcp-server', 'skill', 'plugin', 'extension', 'agent', 'command', 'hook', 'instructions', 'connector', 'telemetry', 'model', 'api-key', 'app', 'browser-extension'];

/** Keep only well-formed entries from an untrusted file (a state import). */
export function cleanPins(raw: unknown): Record<string, PinEntry> {
  const out: Record<string, PinEntry> = {};
  if (!raw || typeof raw !== 'object') return out;
  const date = (x: unknown) => (typeof x === 'string' && !Number.isNaN(Date.parse(x)) ? new Date(x).toISOString() : undefined);
  for (const [id, v] of Object.entries(raw).slice(0, MAX_PINS)) {
    const e = v as Partial<PinEntry> | null;
    if (!ID.test(id) || !e || typeof e !== 'object' || !KINDS.includes(e.kind as AssetKind)) continue;
    const parts: Record<string, string> = {};
    for (const [k, h] of Object.entries(e.parts && typeof e.parts === 'object' ? e.parts : {}).slice(0, MAX_PARTS)) {
      if (isPinPart(k) && k.length <= 300 && typeof h === 'string' && HASH.test(h)) parts[k] = h;
    }
    const at = date(e.approvedAt) ?? new Date().toISOString();
    out[id] = { kind: e.kind as AssetKind, name: typeof e.name === 'string' ? e.name.slice(0, 120) : id, approvedAt: at, lastSeen: date(e.lastSeen) ?? at, parts, ...(e.untracked ? { untracked: true as const } : {}) };
  }
  return out;
}

export async function loadPins(file = defaultPinsFile()): Promise<PinFile | undefined> {
  const d = await readJsonFile<Partial<PinFile>>(file);
  if (!d || d.version !== 2 || typeof d.pins !== 'object') return undefined;
  return { version: 2, hashVersion: typeof d.hashVersion === 'number' ? d.hashVersion : 0, pins: cleanPins(d.pins) };
}

async function savePins(file: string, pins: PinFile): Promise<void> {
  await writeJsonFile(file, pins);
}

export const pinParts = (a: Asset): Record<string, string> => Object.fromEntries(Object.entries(a.hashes ?? {}).filter(([k]) => isPinPart(k)));

/** Plain words for a part key. */
export function describePart(key: string): string {
  if (key.startsWith('tool:')) return key.slice(5);
  if (key.startsWith('live:')) return `${key.slice(5)} (as the running server describes it)`;
  if (key.startsWith('file:')) return key.slice(5);
  if (key.startsWith('script:')) return key.slice(7);
  return key === 'command' ? 'its command' : key;
}

export function compareParts(approved: Record<string, string>, now: Record<string, string>): { changed: string[]; added: string[]; removed: string[] } {
  const changed: string[] = [];
  const added: string[] = [];
  const removed: string[] = [];
  for (const [k, h] of Object.entries(now)) {
    if (!(k in approved)) added.push(k);
    else if (approved[k] !== h) changed.push(k);
  }
  for (const k of Object.keys(approved)) if (!(k in now)) removed.push(k);
  return { changed, added, removed };
}

/** Text like "send_message (changed), fetch (new)" used as finding evidence, stable between scans. */
function evidenceOf(c: { changed: string[]; added: string[]; removed: string[] }): string[] {
  return [...c.changed.map((k) => `${describePart(k)} (changed)`), ...c.added.map((k) => `${describePart(k)} (new)`), ...c.removed.map((k) => `${describePart(k)} (removed)`)];
}

const OWNER_NOTE = 'You approved it earlier; this scan found it different.';

/**
 * Compare every asset with its approved state, report what changed, and adopt assets seen for the first time.
 * Never overwrites an existing approval.
 */
export async function checkApprovals(col: Collector, f: Findings, file: string, opts: { toolAnalysis?: boolean } = {}): Promise<NonNullable<Inventory['approvals']>> {
  const stored = await loadPins(file);
  const fresh = !stored || stored.hashVersion !== HASH_VERSION;
  // After a change in how parts are hashed everything is adopted again, but "stop tracking" choices are kept.
  const kept = Object.fromEntries(Object.entries(stored?.pins ?? {}).filter(([, e]) => e.untracked));
  const pins: PinFile = fresh ? { version: 2, hashVersion: HASH_VERSION, pins: kept } : stored!;
  const now = new Date().toISOString();
  const summary = { tracked: 0, changed: 0, untracked: 0, adopted: 0 } as NonNullable<Inventory['approvals']>;
  let dirty = fresh;
  const seenIds = new Set<string>();

  for (const a of col.assets.values()) {
    const current = pinParts(a);
    // Tool lists come from reading the server's code; with that switched off, or nothing readable right now
    // (npx cache cleared), an empty list means "unknown", not "every tool was removed".
    if (a.kind === 'mcp-server' && (opts.toolAnalysis === false || !Object.keys(current).some((k) => k.startsWith('tool:')))) continue;
    if (!Object.keys(current).length) continue;
    seenIds.add(a.id);
    const entry = pins.pins[a.id];
    if (!entry) {
      pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts: current };
      summary.adopted++;
      summary.tracked++;
      dirty = true;
      continue;
    }
    if (Date.parse(entry.lastSeen) < Date.parse(now) - DAY) {
      entry.lastSeen = now;
      dirty = true;
    }
    entry.name = a.name;
    if (entry.untracked) {
      summary.untracked++;
      a.approval = { status: 'untracked', since: entry.approvedAt, changed: [], added: [], removed: [] };
      continue;
    }
    summary.tracked++;
    // What the running server says about a tool is only known after `ai-bom inspect`; the first time it shows up it is adopted.
    const approved = { ...entry.parts };
    for (const [k, h] of Object.entries(current)) {
      if (k.startsWith('live:') && !(k in approved)) {
        entry.parts[k] = h;
        approved[k] = h;
        dirty = true;
      }
    }
    const diff = compareParts(approved, current);
    // A server that was inspected earlier and not now still has its approved live parts: not a removal.
    diff.removed = diff.removed.filter((k) => !k.startsWith('live:'));
    if (!diff.changed.length && !diff.added.length && !diff.removed.length) {
      a.approval = { status: 'approved', since: entry.approvedAt, changed: [], added: [], removed: [] };
      continue;
    }
    const approval: Approval = {
      status: 'changed',
      since: entry.approvedAt,
      changed: diff.changed.map(describePart),
      added: diff.added.map(describePart),
      removed: diff.removed.map(describePart),
    };
    a.approval = approval;
    summary.changed++;
    const list = evidenceOf(diff);
    const loc = a.occurrences[0]?.source;
    if (a.kind === 'mcp-server') {
      a.trust = { ...(a.trust ?? { level: 'unknown', notes: [] }), toolsChanged: list };
      f.add('TRUST-TOOLS-CHANGED', diff.changed.length ? 'medium' : 'low', {
        asset: a,
        location: loc,
        evidence: list.slice(0, 6).join(', '),
        detail: `Approved ${entry.approvedAt.slice(0, 10)}. ${OWNER_NOTE}`,
      });
    } else {
      const quiet = a.kind === 'instructions' || (!diff.changed.length && !diff.added.length);
      f.add('TRUST-CONTENT-CHANGED', quiet ? 'low' : 'medium', {
        asset: a,
        location: loc,
        evidence: list.slice(0, 6).join(', '),
        detail: `Approved ${entry.approvedAt.slice(0, 10)}. ${OWNER_NOTE}`,
      });
    }
  }

  // Forget approvals of assets that have been gone for a long time.
  for (const [id, e] of Object.entries(pins.pins)) {
    if (!seenIds.has(id) && Date.parse(e.lastSeen) < Date.parse(now) - FORGET_AFTER_DAYS * DAY) {
      delete pins.pins[id];
      dirty = true;
    }
  }
  if (fresh && summary.adopted) {
    const legacy = await fs.access(path.join(path.dirname(file), LEGACY_FILE)).then(() => true, () => false);
    summary.note = legacy
      ? 'AI-BOM now keeps an approved state for servers, skills, hooks and instruction files, and keeps reporting changes until you approve them with `ai-bom pin`. What you have now was taken as approved.'
      : 'First scan: everything found now was taken as approved. If a server, skill, hook or instruction file changes later, AI-BOM keeps telling you until you approve it with `ai-bom pin`.';
  }
  if (dirty) {
    try {
      await savePins(file, pins);
    } catch {
      /* read-only home: nothing is remembered, nothing is reported as changed */
    }
  }
  return summary;
}

export interface Approved {
  id: string;
  name: string;
  kind: AssetKind;
  /** How many parts are recorded. */
  parts: number;
  /** The new parts differed from the old approval. */
  changed: boolean;
}

/** Approve the current state of these assets (what `ai-bom pin` does). */
export async function approveAssets(file: string, assets: Asset[]): Promise<Approved[]> {
  const stored = await loadPins(file);
  const pins: PinFile = stored && stored.hashVersion === HASH_VERSION ? stored : { version: 2, hashVersion: HASH_VERSION, pins: {} };
  const now = new Date().toISOString();
  const done: Approved[] = [];
  for (const a of assets) {
    const parts = pinParts(a);
    const before = pins.pins[a.id];
    const d = before && !before.untracked ? compareParts(before.parts, parts) : undefined;
    const changed = !d || d.changed.length + d.added.length + d.removed.length > 0;
    pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts };
    done.push({ id: a.id, name: a.name, kind: a.kind, parts: Object.keys(parts).length, changed });
  }
  await savePins(file, pins);
  return done;
}

/** Stop tracking these assets: no approval is kept and nothing is reported about them until you pin them again. */
export async function untrackAssets(file: string, assets: Asset[]): Promise<Approved[]> {
  const stored = await loadPins(file);
  const pins: PinFile = stored && stored.hashVersion === HASH_VERSION ? stored : { version: 2, hashVersion: HASH_VERSION, pins: {} };
  const now = new Date().toISOString();
  const done: Approved[] = [];
  for (const a of assets) {
    pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts: {}, untracked: true };
    done.push({ id: a.id, name: a.name, kind: a.kind, parts: 0, changed: false });
  }
  await savePins(file, pins);
  return done;
}

/** Assets that have an approved state to compare with, for `ai-bom pin` with no argument. */
export function trackable(inv: Inventory): Asset[] {
  return inv.assets.filter((a) => Object.keys(pinParts(a)).length > 0 || a.approval);
}

/** Rules whose finding means "different from what you approved". */
export const APPROVAL_RULES = new Set(['TRUST-TOOLS-CHANGED', 'TRUST-CONTENT-CHANGED']);

/**
 * Accepting one of those findings (`ai-bom triage accept`, or the dashboard) also approves the current
 * version of the asset, so the notice goes away for good instead of coming back whenever the muting lapses.
 */
export async function approveOnAccept(file: string | undefined, inv: Inventory, finding: { ruleId: string; assetId?: string }): Promise<Approved | undefined> {
  if (!file || !APPROVAL_RULES.has(finding.ruleId) || !finding.assetId) return undefined;
  const a = inv.assets.find((x) => x.id === finding.assetId);
  return a ? (await approveAssets(file, [a]))[0] : undefined;
}
