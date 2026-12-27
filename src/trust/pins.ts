import path from 'node:path';
import { promises as fs } from 'node:fs';
import type { Collector } from '../collector.js';
import type { Findings } from '../checks/index.js';
import type { Approval, Asset, AssetKind, Inventory } from '../types.js';
import { dataDir, writeJsonFile } from '../util/store.js';
import { longHash } from '../util/hash.js';
import { ANALYZER_VERSION, HASH_VERSION, isJunkPart, isPinPart, sameHash } from './content.js';

/** Where an asset is configured, as a hash (set during the scan, while paths are still whole). */
const identityOf = (a: Asset): string | undefined => a.identity;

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
 * But an asset whose id changed because a field an attacker can edit is part of the id (a hook's command, an MCP
 * server's command, arguments or version) is not new: it is matched to its approval by what stays put (kind, name
 * and where it is configured) and reported as changed.
 *
 * A pins.json that cannot be read or parsed is an error, never "nothing approved": nothing is adopted or
 * overwritten until it is fixed. When the way parts are hashed changes (HASH_VERSION), old approvals are kept and
 * only the assets that are unchanged under the old scheme are re-recorded.
 */

export interface PinEntry {
  kind: AssetKind;
  name: string;
  approvedAt: string;
  lastSeen: string;
  /** Hash of each part at approval (see content.ts). Empty only for an asset you stopped tracking. */
  parts: Record<string, string>;
  /** Hash of where the asset is configured (kind, place, name): finds the approval again when its id changed. */
  identity?: string;
  /** How parts were hashed when this was recorded (HASH_VERSION). */
  hashVersion?: number;
  /** How tools were read out of a server's code when this was recorded (ANALYZER_VERSION). */
  analyzer?: number;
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
const HASH = /^[0-9a-z-]{1,40}$/;
const IDENTITY = /^[0-9a-f]{32}$/;
const KINDS: AssetKind[] = ['mcp-server', 'skill', 'plugin', 'extension', 'agent', 'command', 'hook', 'instructions', 'connector', 'telemetry', 'model', 'api-key', 'app', 'browser-extension'];

/**
 * Keep only well-formed entries from an untrusted file. `keepUntracked` is for the local file only: an import must not
 * be able to switch tracking off for an asset. Entries without parts are dropped for the same reason.
 */
export function cleanPins(raw: unknown, opts: { fileHashVersion?: number; keepUntracked?: boolean } = {}): Record<string, PinEntry> {
  const out: Record<string, PinEntry> = {};
  if (!raw || typeof raw !== 'object') return out;
  const date = (x: unknown) => (typeof x === 'string' && !Number.isNaN(Date.parse(x)) ? new Date(x).toISOString() : undefined);
  for (const [id, v] of Object.entries(raw).slice(0, MAX_PINS)) {
    const e = v as Partial<PinEntry> | null;
    if (!ID.test(id) || !e || typeof e !== 'object' || !KINDS.includes(e.kind as AssetKind)) continue;
    const untracked = !!e.untracked && !!opts.keepUntracked;
    const parts: Record<string, string> = {};
    for (const [k, h] of Object.entries(e.parts && typeof e.parts === 'object' ? e.parts : {}).slice(0, MAX_PARTS)) {
      if (isPinPart(k) && (k !== 'config' || e.kind === 'mcp-server') && k.length <= 300 && typeof h === 'string' && HASH.test(h)) parts[k] = h;
    }
    if (!untracked && !Object.keys(parts).length) continue;
    const at = date(e.approvedAt) ?? new Date().toISOString();
    out[id] = {
      kind: e.kind as AssetKind,
      name: typeof e.name === 'string' ? e.name.slice(0, 120) : id,
      approvedAt: at,
      lastSeen: date(e.lastSeen) ?? at,
      parts,
      ...(typeof e.identity === 'string' && IDENTITY.test(e.identity) ? { identity: e.identity } : {}),
      hashVersion: typeof e.hashVersion === 'number' ? e.hashVersion : opts.fileHashVersion ?? HASH_VERSION,
      ...(typeof e.analyzer === 'number' ? { analyzer: e.analyzer } : {}),
      ...(untracked ? { untracked: true as const } : {}),
    };
  }
  return out;
}

/** Read the approved-state file. A missing file is fine (first run); anything else wrong with it is an error, not "nothing approved". */
export async function readPins(file = defaultPinsFile()): Promise<{ pins?: PinFile; error?: string }> {
  let text: string;
  try {
    text = await fs.readFile(file, 'utf8');
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === 'ENOENT' ? {} : { error: `${file} could not be read (${code ?? 'error'})` };
  }
  let d: Partial<PinFile>;
  try {
    d = JSON.parse(text) as Partial<PinFile>;
  } catch {
    return { error: `${file} is not valid JSON` };
  }
  if (!d || typeof d !== 'object' || d.version !== 2 || !d.pins || typeof d.pins !== 'object') return { error: `${file} is not an approved-state file this version of AI-BOM understands` };
  const hashVersion = typeof d.hashVersion === 'number' ? d.hashVersion : 0;
  return { pins: { version: 2, hashVersion, pins: cleanPins(d.pins, { fileHashVersion: hashVersion, keepUntracked: true }) } };
}

export async function loadPins(file = defaultPinsFile()): Promise<PinFile | undefined> {
  return (await readPins(file)).pins;
}

async function savePins(file: string, pins: PinFile, opts: { backup?: boolean } = {}): Promise<void> {
  if (opts.backup) await fs.copyFile(file, `${file}.bak`).then(() => fs.chmod(`${file}.bak`, 0o600), () => undefined);
  await writeJsonFile(file, { ...pins, hashVersion: HASH_VERSION });
}

export const pinParts = (a: Asset): Record<string, string> => Object.fromEntries(Object.entries(a.hashes ?? {}).filter(([k]) => isPinPart(k) && (k !== 'config' || a.kind === 'mcp-server')));

/** Plain words for a part key. */
export function describePart(key: string): string {
  if (key.startsWith('tool:')) return key.slice(5);
  if (key.startsWith('live:')) return `${key.slice(5)} (as the running server describes it)`;
  if (key.startsWith('file:')) return key.slice(5);
  if (key.startsWith('script:')) return key.slice(7);
  if (key === 'config') return 'its setup (command, arguments, address or variable names)';
  return key === 'command' ? 'its command' : key;
}

export function compareParts(approved: Record<string, string>, now: Record<string, string>): { changed: string[]; added: string[]; removed: string[] } {
  const changed: string[] = [];
  const added: string[] = [];
  const removed: string[] = [];
  for (const [k, h] of Object.entries(now)) {
    if (!(k in approved)) added.push(k);
    else if (!sameHash(approved[k], h)) changed.push(k);
  }
  for (const k of Object.keys(approved)) if (!(k in now)) removed.push(k);
  return { changed, added, removed };
}

/** Text like "send_message (changed), fetch (new)" used as finding evidence, stable between scans. */
function evidenceOf(c: { changed: string[]; added: string[]; removed: string[] }): string[] {
  return [...c.changed.map((k) => `${describePart(k)} (changed)`), ...c.added.map((k) => `${describePart(k)} (new)`), ...c.removed.map((k) => `${describePart(k)} (removed)`)];
}

const OWNER_NOTE = 'You approved it earlier; this scan found it different.';
const UNREADABLE = 'tools no longer readable';
const isToolPart = (k: string) => k.startsWith('tool:') || k.startsWith('live:');

/**
 * Line up approvals recorded by an older hashing scheme with today's parts, so only real differences remain:
 * the setup of a server (`config`) did not exist, hook scripts were named by absolute path, operating-system
 * leftovers were hashed, and files that were too big or linked outside were recorded as a placeholder.
 */
function alignLegacy(approved: Record<string, string>, current: Record<string, string>): void {
  if (!('config' in approved) && current.config) approved.config = current.config;
  for (const k of Object.keys(approved)) {
    if (isJunkPart(k) && !(k in current)) delete approved[k];
    else if (k in current && /^(outside-link|large-\d+|capped)$/.test(approved[k])) approved[k] = current[k];
  }
  const free = Object.keys(current).filter((k) => k.startsWith('script:') && !(k in approved));
  for (const k of Object.keys(approved).filter((x) => x.startsWith('script:') && !(x in current))) {
    const match = free.find((c) => sameHash(approved[k], current[c]));
    if (match) {
      approved[match] = approved[k];
      delete approved[k];
      free.splice(free.indexOf(match), 1);
    }
  }
}

/**
 * Compare every asset with its approved state, report what changed, and adopt assets seen for the first time.
 * Never overwrites an existing approval (it only re-records one that is unchanged under an older hashing scheme).
 */
export async function checkApprovals(col: Collector, f: Findings, file: string, opts: { toolAnalysis?: boolean } = {}): Promise<NonNullable<Inventory['approvals']>> {
  const summary = { tracked: 0, changed: 0, untracked: 0, adopted: 0 } as NonNullable<Inventory['approvals']>;
  const read = await readPins(file);
  if (read.error) {
    summary.error = read.error;
    summary.note = `The approved state could not be used: ${read.error}. Nothing was compared, adopted or overwritten. Fix or move the file, then scan again.`;
    return summary;
  }
  const stored = read.pins;
  const fresh = !stored;
  const migrating = !!stored && stored.hashVersion !== HASH_VERSION;
  const pins: PinFile = stored ?? { version: 2, hashVersion: HASH_VERSION, pins: {} };
  const now = new Date().toISOString();
  const toolsOn = opts.toolAnalysis !== false;
  let dirty = fresh;
  let reread = false;
  let analyzerNote = false;
  const seenIds = new Set<string>();

  // Approvals whose asset is not in this scan under that id: candidates for "the same asset, edited".
  const orphans = new Map<string, string[]>();
  for (const [id, e] of Object.entries(pins.pins)) if (e.identity && !col.assets.has(id)) orphans.set(e.identity, [...(orphans.get(e.identity) ?? []), id]);

  for (const a of col.assets.values()) {
    const current = pinParts(a);
    if (!Object.keys(current).length) continue;
    const isServer = a.kind === 'mcp-server';
    const identity = identityOf(a);
    let entry: PinEntry | undefined = pins.pins[a.id];
    let predecessor: string | undefined;
    if (!entry && identity) {
      predecessor = orphans.get(identity)?.shift();
      entry = predecessor ? pins.pins[predecessor] : undefined;
    }
    if (!entry) {
      // With tool analysis off a server's tools are unknown; it is adopted when they can be read.
      if (isServer && !toolsOn) continue;
      seenIds.add(a.id);
      pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts: current, ...(identity ? { identity } : {}), hashVersion: HASH_VERSION, analyzer: ANALYZER_VERSION };
      summary.adopted++;
      summary.tracked++;
      dirty = true;
      continue;
    }
    seenIds.add(a.id);
    if (predecessor) seenIds.add(predecessor);
    if (Date.parse(entry.lastSeen) < Date.parse(now) - DAY) {
      entry.lastSeen = now;
      dirty = true;
    }
    if (entry.name !== a.name) {
      entry.name = a.name;
      dirty = true;
    }
    if (!entry.identity && identity) {
      entry.identity = identity;
      dirty = true;
    }
    if (entry.untracked) {
      summary.untracked++;
      a.approval = { status: 'untracked', since: entry.approvedAt, changed: [], added: [], removed: [] };
      continue;
    }
    summary.tracked++;
    const approved = { ...entry.parts };
    const legacy = (entry.hashVersion ?? HASH_VERSION) !== HASH_VERSION;
    if (legacy) alignLegacy(approved, current);
    let unreadable = false;
    if (isServer) {
      const hasTools = Object.keys(current).some(isToolPart);
      const hadTools = Object.keys(approved).some((k) => k.startsWith('tool:'));
      if (!toolsOn) {
        // Tool analysis is off: tools are unknown, not removed.
        for (const k of Object.keys(approved)) if (isToolPart(k)) delete approved[k];
      } else if (!hasTools && hadTools) {
        // The tools were readable when you approved them and are not now. A server that registers its tools at run
        // time looks exactly like this, so it is reported (and the approved tools kept) instead of ignored.
        unreadable = true;
        for (const k of Object.keys(approved)) if (isToolPart(k)) delete approved[k];
      } else if (hasTools && !hadTools) {
        // Approved before its tools could be read: the first time they can be read is the first time they are seen.
        for (const [k, h] of Object.entries(current)) if (isToolPart(k)) (entry.parts[k] = h), (approved[k] = h);
        dirty = true;
      }
      // Tool fingerprints depend on how tools are read from code; a newer reader re-records them (names added or removed are still reported).
      if (toolsOn && (entry.analyzer ?? 1) !== ANALYZER_VERSION) {
        for (const [k, h] of Object.entries(current)) if (k.startsWith('tool:') && k in approved && !sameHash(approved[k], h)) (entry.parts[k] = h), (approved[k] = h), (analyzerNote = true);
        if (!unreadable) entry.analyzer = ANALYZER_VERSION;
        dirty = true;
      }
    }
    // What the running server says about a tool is only known after `ai-bom inspect`; the first time it shows up it is adopted.
    for (const [k, h] of Object.entries(current)) {
      if (k.startsWith('live:') && !(k in approved) && !unreadable && toolsOn) {
        entry.parts[k] = h;
        approved[k] = h;
        dirty = true;
      }
    }
    const diff = compareParts(approved, current);
    // A server that was inspected earlier and not now still has its approved live parts: not a removal.
    diff.removed = diff.removed.filter((k) => !k.startsWith('live:'));
    if (isServer && !toolsOn) diff.added = diff.added.filter((k) => !isToolPart(k));
    const same = !diff.changed.length && !diff.added.length && !diff.removed.length && !unreadable;
    if (same) {
      if (predecessor || legacy) {
        // Same content under a new id, or unchanged under the old hashing: re-record under today's scheme, quietly.
        delete pins.pins[predecessor ?? a.id];
        pins.pins[a.id] = { ...entry, parts: { ...current, ...Object.fromEntries(Object.entries(entry.parts).filter(([k, h]) => k.startsWith('live:') && !(k in current) && h)) }, hashVersion: HASH_VERSION, ...(identity ? { identity } : {}) };
        if (legacy) reread = true;
        dirty = true;
      }
      a.approval = { status: 'approved', since: entry.approvedAt, changed: [], added: [], removed: [] };
      continue;
    }
    const approval: Approval = {
      status: 'changed',
      since: entry.approvedAt,
      changed: diff.changed.map(describePart),
      added: diff.added.map(describePart),
      removed: diff.removed.map(describePart),
      ...(unreadable ? { unreadable: true as const } : {}),
    };
    a.approval = approval;
    summary.changed++;
    const list = [...evidenceOf(diff), ...(unreadable ? [`${UNREADABLE} (${Object.keys(entry.parts).filter((k) => k.startsWith('tool:')).length} approved)`] : [])];
    const loc = a.occurrences[0]?.source;
    if (isServer) {
      a.trust = { ...(a.trust ?? { level: 'unknown', notes: [] }), toolsChanged: list };
      f.add('TRUST-TOOLS-CHANGED', diff.changed.length ? 'medium' : 'low', {
        asset: a,
        location: loc,
        evidence: list.slice(0, 6).join(', '),
        detail: `Approved ${entry.approvedAt.slice(0, 10)}. ${OWNER_NOTE}${unreadable ? ' A server whose tools cannot be read can still offer different ones when it runs, so this is reported until the tools can be read again or you approve it.' : ''}`,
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
    const legacyFile = await fs.access(path.join(path.dirname(file), LEGACY_FILE)).then(() => true, () => false);
    summary.note = legacyFile
      ? 'AI-BOM now keeps an approved state for servers, skills, hooks and instruction files, and keeps reporting changes until you approve them with `ai-bom pin`. What you have now was taken as approved.'
      : 'First scan: everything found now was taken as approved. If a server, skill, hook or instruction file changes later, AI-BOM keeps telling you until you approve it with `ai-bom pin`.';
  } else if (migrating && (reread || summary.changed)) {
    summary.note = 'AI-BOM now fingerprints more precisely. Your earlier approvals were kept: what is unchanged was re-recorded quietly, and anything different is reported as changed.';
  } else if (analyzerNote) {
    summary.note = 'AI-BOM now reads tools out of server code differently, so the recorded tool fingerprints were refreshed without reporting them. Tools added or removed are still reported.';
  }
  if (dirty) {
    try {
      await savePins(file, pins, { backup: migrating });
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

async function mustRead(file: string): Promise<PinFile> {
  const { pins, error } = await readPins(file);
  if (error) throw new Error(`The approved state could not be used: ${error}. Nothing was changed. Fix or move the file first.`);
  return pins ?? { version: 2, hashVersion: HASH_VERSION, pins: {} };
}

/** Drop the approvals left under an older id by assets that are now recorded under a new one. */
function dropPredecessors(pins: PinFile, a: Asset, current: Asset[]): void {
  const identity = identityOf(a);
  if (!identity) return;
  const live = new Set(current.map((x) => x.id));
  for (const [id, e] of Object.entries(pins.pins)) if (id !== a.id && e.identity === identity && !live.has(id)) delete pins.pins[id];
}

/**
 * Approve the current state of these assets (what `ai-bom pin` does). `current` is every asset of the scan, so an
 * approval that still belongs to another asset is never removed.
 */
export async function approveAssets(file: string, assets: Asset[], current: Asset[] = assets): Promise<Approved[]> {
  const pins = await mustRead(file);
  const now = new Date().toISOString();
  const done: Approved[] = [];
  for (const a of assets) {
    const parts = pinParts(a);
    // Nothing to fingerprint: do not write an empty approval.
    if (!Object.keys(parts).length) {
      done.push({ id: a.id, name: a.name, kind: a.kind, parts: 0, changed: false });
      continue;
    }
    const identity = identityOf(a);
    const before = pins.pins[a.id] ?? (identity ? Object.values(pins.pins).find((e) => e.identity === identity && !current.some((x) => pins.pins[x.id] === e)) : undefined);
    const d = before && !before.untracked ? compareParts(before.parts, parts) : undefined;
    const changed = !d || d.changed.length + d.added.length + d.removed.length > 0;
    dropPredecessors(pins, a, current);
    pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts, ...(identity ? { identity } : {}), hashVersion: HASH_VERSION, analyzer: ANALYZER_VERSION };
    done.push({ id: a.id, name: a.name, kind: a.kind, parts: Object.keys(parts).length, changed });
  }
  await savePins(file, pins, { backup: true });
  return done;
}

/** Stop tracking these assets: no approval is kept and nothing is reported about them until you pin them again. */
export async function untrackAssets(file: string, assets: Asset[], current: Asset[] = assets): Promise<Approved[]> {
  const pins = await mustRead(file);
  const now = new Date().toISOString();
  const done: Approved[] = [];
  for (const a of assets) {
    dropPredecessors(pins, a, current);
    pins.pins[a.id] = { kind: a.kind, name: a.name, approvedAt: now, lastSeen: now, parts: {}, ...(identityOf(a) ? { identity: identityOf(a) } : {}), hashVersion: HASH_VERSION, untracked: true };
    done.push({ id: a.id, name: a.name, kind: a.kind, parts: 0, changed: false });
  }
  await savePins(file, pins, { backup: true });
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
 * version of the whole asset (every part that changed, whatever the finding listed), so the notice goes away for
 * good instead of coming back whenever the muting lapses. A time limit (`--until`) does not apply to the approval.
 */
export async function approveOnAccept(file: string | undefined, inv: Inventory, finding: { ruleId: string; assetId?: string }): Promise<Approved | undefined> {
  if (!file || !APPROVAL_RULES.has(finding.ruleId) || !finding.assetId) return undefined;
  const a = inv.assets.find((x) => x.id === finding.assetId);
  return a ? (await approveAssets(file, [a], inv.assets))[0] : undefined;
}
