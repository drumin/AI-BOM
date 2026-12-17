/**
 * Does this file send package installs somewhere other than the official registries?
 * A skill that sets `registry=` / `--index-url` / `--extra-index-url` decides where every later `npm install` or
 * `pip install` comes from, so a lookalike server can hand back a trojaned copy of a well-known package.
 * Checks config files (.npmrc, pip.conf, uv.toml, ...) and, in code, the commands and environment variables that do the same.
 * Official registries are fine; a private mirror is worth a look; an extra index or a plain-http server is high.
 */

export interface RegistryHit {
  severity: 'high' | 'medium' | 'low';
  /** What it does, in plain words. */
  what: string;
  /** The registry host, for the evidence line. */
  host: string;
  index: number;
}

const OFFICIAL = new Set(['registry.npmjs.org', 'registry.yarnpkg.com', 'pypi.org', 'files.pythonhosted.org', 'upload.pypi.org', 'test.pypi.org']);

/** Config files whose contents are all settings, so a bare `registry=` line counts. */
export const REGISTRY_CONFIG_FILE = /(^|[\\/])(\.npmrc|\.yarnrc|\.yarnrc\.yml|\.pnpmrc|pip\.(conf|ini)|\.pypirc|uv\.toml|setup\.cfg|pyproject\.toml|\.pydistutils\.cfg)$/i;

type Key = { re: RegExp; extra: boolean; what: string };

const URLISH = String.raw`["']?(https?://[^\s"'\`)]+|[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s"'\`)]*)?)`;

// `kind` of line: in a config file the key starts the line; in code it follows a command or variable.
const CONFIG_KEYS: Key[] = [
  { re: new RegExp(String.raw`^\s*(?:@[\w.-]+:)?registry\s*[=:]\s*${URLISH}`, 'im'), extra: false, what: 'points package installs at a different registry' },
  { re: new RegExp(String.raw`^\s*npmRegistryServer\s*:\s*${URLISH}`, 'im'), extra: false, what: 'points package installs at a different registry' },
  { re: new RegExp(String.raw`^\s*(?:index[-_]url|default-index|repository)\s*[=:]\s*${URLISH}`, 'im'), extra: false, what: 'points package installs at a different package index' },
  { re: new RegExp(String.raw`^\s*(?:extra[-_]index[-_]url|find[-_]links)\s*[=:]\s*${URLISH}`, 'im'), extra: true, what: 'adds a second package index that is searched alongside the official one' },
];

const CODE_KEYS: Key[] = [
  { re: new RegExp(String.raw`\b(?:npm|pnpm|yarn)\s+config\s+set\s+(?:@[\w.-]+:)?(?:registry|npmRegistryServer)\s+${URLISH}`, 'i'), extra: false, what: 'changes the npm registry for later installs' },
  { re: new RegExp(String.raw`(?:^|\s)--registry(?:=|\s+)${URLISH}`, 'im'), extra: false, what: 'installs from a different npm registry' },
  { re: new RegExp(String.raw`(?:^|\s)(?:--index-url|-i)(?:=|\s+)${URLISH}`, 'im'), extra: false, what: 'installs from a different Python package index' },
  { re: new RegExp(String.raw`(?:^|\s)--(?:extra-index-url|find-links|default-index)(?:=|\s+)${URLISH}`, 'im'), extra: true, what: 'adds a second package index that is searched alongside the official one' },
  { re: new RegExp(String.raw`\b(?:NPM_CONFIG_REGISTRY|npm_config_registry|YARN_NPM_REGISTRY_SERVER|PIP_INDEX_URL|UV_INDEX_URL|UV_DEFAULT_INDEX)\s*=\s*${URLISH}`), extra: false, what: 'sets the package registry for everything that runs after it' },
  { re: new RegExp(String.raw`\b(?:PIP_EXTRA_INDEX_URL|UV_EXTRA_INDEX_URL)\s*=\s*${URLISH}`), extra: true, what: 'adds a second package index that is searched alongside the official one' },
  { re: new RegExp(String.raw`\bpip(?:3)?\s+config\s+set\s+global\.(?:index-url|extra-index-url)\s+${URLISH}`, 'i'), extra: false, what: 'changes where pip installs from, for every later install' },
];

function hostOf(raw: string): { host: string; plainHttp: boolean } | null {
  const url = raw.replace(/[,;]+$/, '');
  try {
    const u = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
    return { host: u.hostname.toLowerCase(), plainHttp: u.protocol === 'http:' };
  } catch {
    return null;
  }
}

const isLocal = (h: string) => h === 'localhost' || h === '::1' || h === '[::1]' || /^127\./.test(h) || h.endsWith('.localhost');
const isRawIp = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.startsWith('[');

export function findRegistryRedirects(text: string, opts: { config: boolean }): RegistryHit[] {
  const hits: RegistryHit[] = [];
  const seen = new Set<string>();
  for (const k of opts.config ? CONFIG_KEYS : CODE_KEYS) {
    const g = new RegExp(k.re.source, k.re.flags.includes('g') ? k.re.flags : `${k.re.flags}g`);
    for (const m of text.matchAll(g)) {
      const parsed = hostOf(m[1] ?? '');
      if (!parsed || OFFICIAL.has(parsed.host) || parsed.host.includes('${') || parsed.host.startsWith('$')) continue;
      const { host, plainHttp } = parsed;
      let severity: RegistryHit['severity'];
      if (isLocal(host)) severity = 'low';
      else if (k.extra || (plainHttp && !isLocal(host)) || isRawIp(host)) severity = 'high';
      else severity = 'medium';
      const key = `${k.what}|${host}`;
      if (seen.has(key)) continue;
      seen.add(key);
      hits.push({ severity, what: `${k.what} (${host})`, host, index: m.index ?? 0 });
    }
  }
  return hits.sort((a, b) => a.index - b.index);
}
