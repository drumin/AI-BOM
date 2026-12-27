/** `~` for the home folder, matched on a folder boundary so /Users/dru does not match /Users/drumin. */
export function tilde(p: string, home: string): string {
  if (!home || !p.startsWith(home)) return p;
  const next = p[home.length];
  return next === undefined ? '~' : next === '/' || next === '\\' ? `~${p.slice(home.length)}` : p;
}

/** Inverse of `tilde` for every string in a value: `~`, `~/x` and `~\x` (Windows) become real paths. */
export function untildeDeep<T>(value: T, home: string): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return v === '~' || /^~[\\/]/.test(v) ? home + v.slice(1) : v;
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    return v;
  };
  return walk(value) as T;
}

/**
 * Names and paths are shown with any secret-shaped part masked (a skill folder named after a token, a key used as a
 * file name). The real path is still needed to move, read or fix that item, so it is remembered here, by asset and
 * by the masked text that is shown.
 */
const realPaths = new Map<string, string>();
const realKey = (assetId: string, shown: string) => `${assetId}\u0000${shown}`;

export function rememberRealPath(assetId: string, shown: string, real: string): void {
  realPaths.set(realKey(assetId, shown), real);
}

/** The real path behind a path shown for this asset (the same text when nothing was masked). */
export function realPathOf(assetId: string, shown: string): string {
  return realPaths.get(realKey(assetId, shown)) ?? shown;
}
