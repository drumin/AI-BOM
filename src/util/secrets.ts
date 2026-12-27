import { createHash } from 'node:crypto';

/**
 * Secret detection and redaction. Everything that leaves the scanner
 * (JSON, CycloneDX, the dashboard API) passes through `redact*` first.
 */

/** Well-known credential formats. Kept conservative to avoid noise. */
const TOKEN_PATTERNS: { name: string; re: RegExp }[] = [
  // `sk-` keys must start at a token boundary and contain a digit, otherwise
  // hyphenated prose such as "task-management-workflow" would match.
  { name: 'Anthropic API key', re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/ },
  { name: 'OpenAI API key', re: /(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}/ },
  { name: 'GitHub token', re: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}/ },
  { name: 'Slack token', re: /xox[abposr]-[A-Za-z0-9-]{10,}/ },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { name: 'Google API key', re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/ },
  { name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,}/ },
  { name: 'GitLab token', re: /glpat-[A-Za-z0-9_-]{20,}/ },
  { name: 'Notion token', re: /\b(?:secret_|ntn_)[A-Za-z0-9]{40,}/ },
  { name: 'Linear API key', re: /lin_api_[A-Za-z0-9]{30,}/ },
  { name: 'Private key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
];

const SECRET_KEY_NAME = /(api[_-]?key|apikey|secret|token|passw(or)?d|pwd|credential|private[_-]?key|auth|bearer|access[_-]?key|client[_-]?secret|cookie|session)/i;

/** Names that match the pattern above but hold no secret. */
const NON_SECRET_KEY_NAME = /(_URL|_URI|_HOST|_PATH|_FILE|_DIR|_ENDPOINT|_REGION|_MODE|_ID|_TYPE|_NAME|_VERSION|_TIMEOUT|_ENABLED|_PORT)$/i;

/** Values that are references to the environment / secret stores, not literals. */
export function isReference(value: string): boolean {
  const v = value.trim();
  return (
    /^\$\{[^}]+\}$/.test(v) ||
    /^\$[A-Z_][A-Z0-9_]*$/i.test(v) ||
    /^\$\{(env|input|secret):[^}]+\}$/i.test(v) ||
    /^\{\{[^}]+\}\}$/.test(v) ||
    /^op:\/\//.test(v) || // 1Password
    /^(env|keychain):/i.test(v)
  );
}

const PLACEHOLDER = /^(|x+|\*+|<[^>]*>|your[-_ ].*|changeme|todo|placeholder|none|null|true|false|\d{1,6}|<redacted>)$/i;

export function findTokenPattern(value: string): string | undefined {
  for (const p of TOKEN_PATTERNS) if (p.re.test(value)) return p.name;
  return undefined;
}

export interface TokenMatch {
  /** Which format matched ("GitHub token"); never the value. */
  kind: string;
  index: number;
  length: number;
  /** Short hash of the value, to tell "the same key seen 40 times" from "40 different keys". Not reversible in practice. */
  fingerprint: string;
}

/**
 * Every well-known credential in `text`, as positions and a fingerprint, so a caller can count them without ever
 * holding the value in a place that gets printed. Documentation placeholders (AWS's `...EXAMPLE` keys, tokens
 * made of a few repeated characters) are skipped.
 */
export function tokenMatches(text: string): TokenMatch[] {
  const out: TokenMatch[] = [];
  for (const p of TOKEN_PATTERNS) {
    for (const m of text.matchAll(new RegExp(p.re.source, 'g'))) {
      const v = m[0];
      if (p.name !== 'Private key' && (new Set(v).size < 10 || /EXAMPLE$/.test(v))) continue;
      // A private key's header is the same for every key: fingerprint the start of its body too.
      const whole = p.name === 'Private key' ? text.slice(m.index!, m.index! + v.length + 60) : v;
      out.push({ kind: p.name, index: m.index!, length: v.length, fingerprint: createHash('sha256').update(whole).digest('hex').slice(0, 16) });
    }
  }
  return withoutOverlaps(out);
}

/** Matches in position order; one that starts inside an earlier (more specific) one is the same credential, seen by a broader pattern. */
function withoutOverlaps(list: TokenMatch[]): TokenMatch[] {
  const out: TokenMatch[] = [];
  let end = -1;
  // Stable sort: at the same position the earlier pattern in TOKEN_PATTERNS (the more specific one) wins.
  for (const m of [...list].sort((a, b) => a.index - b.index)) {
    if (m.index < end) continue;
    out.push(m);
    end = m.index + m.length;
  }
  return out;
}

/** Known token formats first, then command-line shapes, where the second kind is not just the first seen from outside. */
export function allSecretMatches(text: string): TokenMatch[] {
  const tokens = tokenMatches(text);
  const inside = (m: TokenMatch) => tokens.some((t) => m.index < t.index + t.length && t.index < m.index + m.length);
  return withoutOverlaps([...tokens, ...commandMatches(text).filter((m) => !inside(m))]);
}

const fp = (v: string) => createHash('sha256').update(v).digest('hex').slice(0, 16);
const unquote = (v: string) => (/^(["']).*\1$/.test(v) ? v.slice(1, -1) : v);
/** Values that name another place the secret comes from, or that are plainly placeholders. */
const indirect = (v: string) => /^[$<{*~./-]/.test(v) || /\$\(|\$\{|`/.test(v) || isReference(v) || /^(x+|\*+|password|passwd|secret|token|changeme|redacted)$/i.test(v);

const ASSIGN = /(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{2,60})=("[^"\n]{8,200}"|'[^'\n]{8,200}'|[^\s"'`;&|<>()\\]{8,200})/g;
const BEARER = /\b(?:Bearer|Basic)\s+(["']?)([A-Za-z0-9._~+/=-]{20,})\1/g;
const SECRET_FLAG = /(?<![A-Za-z0-9])--?[a-z][a-z0-9-]{0,40}?(?:token|secret|password|passwd|pwd|api-?key|access-?key)(?:=|\s+)("[^"\n]{8,200}"|'[^'\n]{8,200}'|[^\s"'`;&|<>()]{8,200})/gi;
const URL_PASSWORD = /\b[a-z][a-z0-9+.-]{1,12}:\/\/[^\s:@/'"]+:([^\s@/'"]{6,})@/gi;

/** Credentials typed on a command line: `KEY=value`, `Authorization: Bearer …`, `--password …`, `https://user:pw@host`. */
export function commandMatches(text: string): TokenMatch[] {
  const out: TokenMatch[] = [];
  const add = (kind: string, m: RegExpMatchArray, value: string) => out.push({ kind, index: m.index!, length: m[0].length, fingerprint: fp(value) });
  for (const m of text.matchAll(ASSIGN)) {
    const v = unquote(m[2]);
    // Known token formats are tokenMatches' job (it also skips documentation placeholders); this is the name-based guess.
    if (!indirect(v) && classifySecret(m[1], v)?.startsWith('literal value')) add('Secret in a variable assignment', m, v);
  }
  for (const m of text.matchAll(BEARER)) if (!indirect(m[2])) add('Credential in an authorization header', m, m[2]);
  for (const m of text.matchAll(SECRET_FLAG)) {
    const v = unquote(m[1]);
    if (!indirect(v)) add('Secret passed as an option', m, v);
  }
  for (const m of text.matchAll(URL_PASSWORD)) if (!indirect(m[1])) add('Password in a URL', m, m[1]);
  return out;
}


/** Mask every credential typed on a command line (see `commandMatches`) and every known token format. */
export function redactCommands(text: string): string {
  const spans = [...tokenMatches(text), ...commandMatches(text)].sort((x, y) => x.index - y.index);
  let out = '';
  let at = 0;
  for (const m of spans) {
    if (m.index < at) continue;
    out += text.slice(at, m.index) + '<redacted>';
    at = m.index + m.length;
  }
  return out + text.slice(at);
}

/**
 * Decide whether a key/value pair (env var, header, settings entry) is a
 * literal secret. Returns a label describing why, or undefined.
 */
export function classifySecret(key: string, value: string): string | undefined {
  if (typeof value !== 'string') return undefined;
  const v = value.trim();
  if (isReference(v)) return undefined;
  const token = findTokenPattern(v);
  if (token) return token;
  if (PLACEHOLDER.test(v)) return undefined;
  if (SECRET_KEY_NAME.test(key) && !NON_SECRET_KEY_NAME.test(key) && v.length >= 8 && !/^https?:\/\//.test(v) && !v.includes(' ')) {
    return `literal value for ${key}`;
  }
  // Authorization: Bearer <literal>
  if (/^(bearer|basic|token)\s+\S{8,}$/i.test(v) && !/\$\{/.test(v)) return 'literal authorization header';
  return undefined;
}

export function maskValue(value: string): string {
  const v = value.trim();
  if (v.length <= 8) return '<redacted>';
  return `${v.slice(0, 4)}…<redacted:${v.length} chars>`;
}

/** Redact a record of env vars / headers. References are kept verbatim. */
export function redactRecord(rec: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!rec) return rec;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    out[k] = isReference(v) ? v : maskValue(v);
  }
  return out;
}

/** Replace any recognizable token inside free text. */
export function redactText(text: string): string {
  let out = text;
  for (const p of TOKEN_PATTERNS) {
    out = out.replace(new RegExp(p.re.source, 'g'), (m) => maskValue(m));
  }
  // --api-key=xxx / --token xxx style flags and key=value pairs
  out = out.replace(/((?:api[_-]?key|token|secret|password|passwd)\s*[=:]\s*)(["']?)([^\s"'&]{8,})\2/gi, (_m, pre, q, val) =>
    isReference(val) || /redacted/i.test(val) ? `${pre}${q}${val}${q}` : `${pre}${q}${maskValue(val)}${q}`,
  );
  out = out.replace(/\b(bearer|basic|token)(\s+)([A-Za-z0-9._~+/=-]{8,})/gi, (_m, scheme, sp, val) =>
    isReference(val) || /redacted/i.test(val) ? `${scheme}${sp}${val}` : `${scheme}${sp}${maskValue(val)}`,
  );
  return out;
}

/** Redact secrets carried in a URL (query string tokens, basic-auth credentials). */
export function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    if (u.password) u.password = 'redacted';
    for (const [k, v] of u.searchParams) {
      if (classifySecret(k, v) || SECRET_KEY_NAME.test(k)) u.searchParams.set(k, 'redacted');
    }
    return redactText(u.toString());
  } catch {
    return redactText(url);
  }
}

/** Redact CLI args: the value after a secret-looking flag, and any token. */
export function redactArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const prev = args[i - 1];
    if (prev && /^--?[\w-]*(key|token|secret|password)[\w-]*$/i.test(prev) && !isReference(a)) {
      out.push(maskValue(a));
    } else if (/^https?:\/\//.test(a)) {
      out.push(redactUrl(a));
    } else {
      out.push(redactText(a));
    }
  }
  return out;
}
