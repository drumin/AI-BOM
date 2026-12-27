import { createHash } from 'node:crypto';

/**
 * Secret detection and redaction. Everything that leaves the scanner
 * (JSON, CycloneDX, the dashboard API) passes through `redact*` first.
 */

/**
 * Well-known credential formats. Kept conservative to avoid noise. Every quantifier is bounded: these run over
 * transcripts and pages an attacker can fill with hostile text, so none may backtrack without limit (see the
 * timing tests in test/secrets-hardening.test.ts).
 */
const PEM_NAME = '(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY';
const TOKEN_PATTERNS: { name: string; re: RegExp }[] = [
  // `sk-` keys must start at a token boundary and contain a digit, otherwise
  // hyphenated prose such as "task-management-workflow" would match.
  { name: 'Anthropic API key', re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,1024}/ },
  { name: 'OpenAI API key', re: /(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?(?=[A-Za-z0-9_-]{0,200}\d)[A-Za-z0-9_-]{20,1024}/ },
  { name: 'GitHub token', re: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,1024}|github_pat_[A-Za-z0-9_]{40,1024}/ },
  { name: 'Slack token', re: /xox[abposr]-[A-Za-z0-9-]{10,1024}/ },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { name: 'Google API key', re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,1024}/ },
  { name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,1024}/ },
  { name: 'GitLab token', re: /glpat-[A-Za-z0-9_-]{20,1024}/ },
  { name: 'Notion token', re: /\b(?:secret_|ntn_)[A-Za-z0-9]{40,1024}/ },
  { name: 'Linear API key', re: /lin_api_[A-Za-z0-9]{30,1024}/ },
  // A header on its own (a documentation example, a grep pattern) is not a key: it needs the start of a base64 body
  // (or the legacy "Proc-Type" header) right after it. The body may be wrapped at any width (64 columns is usual,
  // 60 and 76 are common, some tools write one long line); the last line is short and has to be taken too, or a few
  // characters of the key would be left behind. The match takes the whole body so a mask hides all of it.
  {
    name: 'Private key',
    re: new RegExp(`-----BEGIN ${PEM_NAME}-----(?=(?:\\s|\\\\[nr]){0,8}(?:[A-Za-z0-9+/]{40}|Proc-Type:))(?:(?:\\s|\\\\[nr]){0,8}(?:[A-Za-z0-9+/=]{16,200}|(?:Proc-Type|DEK-Info):[^\\n\\r\\\\]{1,200})){0,400}(?:(?:\\s|\\\\[nr]){0,8}[A-Za-z0-9+/=]{1,200}(?=(?:\\s|\\\\[nr]){0,8}-----END))?(?:(?:\\s|\\\\[nr]){0,8}-----END ${PEM_NAME}-----)?`),
  },
  { name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,1024}/ },
];
/** The same patterns as global regexes, built once. */
const TOKEN_GLOBAL = TOKEN_PATTERNS.map((p) => ({ name: p.name, re: new RegExp(p.re.source, 'g') }));

/**
 * Does a variable, header or settings key NAME say "this holds a secret"? Judged word by word, so `AUTHOR`,
 * `GIT_AUTHOR_EMAIL` and `AUTH0_DOMAIN` do not count as "auth", while `apiKey`, `GITHUB_TOKEN` and `db_password` do.
 */
const nameWords = (name: string): string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
const SECRET_WORD = /(?:token|secret|passw(?:or)?d|passphrase|apikey|accesskey|privatekey|credential)s?$|^(?:pwd|bearer|cookie|creds?|auth|apitoken)$/;
const SECRET_PAIR = new Set(['api key', 'api token', 'access key', 'private key', 'secret key', 'auth key', 'auth token', 'auth header', 'auth secret', 'auth password', 'session key', 'session secret', 'client secret', 'signing key', 'encryption key']);
/** A last word that says the value is a name, place, size or switch, whatever comes before it. */
const NON_SECRET_LAST = new Set(['url', 'uri', 'host', 'hostname', 'path', 'file', 'dir', 'endpoint', 'region', 'mode', 'id', 'type', 'name', 'version', 'timeout', 'enabled', 'disabled', 'port', 'email', 'domain', 'length', 'prefix', 'suffix', 'strategy', 'label', 'provider', 'scheme', 'method', 'issuer', 'audience', 'algorithm', 'lifetime', 'ttl', 'min', 'max', 'count', 'size', 'description', 'level', 'policy', 'backend', 'scope', 'scopes', 'required', 'username', 'user', 'expiry', 'expires', 'format', 'location', 'source', 'dir', 'directory', 'command', 'cmd', 'script', 'url']);
export function looksLikeSecretName(key: string): boolean {
  const w = nameWords(key);
  if (!w.length || NON_SECRET_LAST.has(w[w.length - 1])) return false;
  // "auth" alone is "who you are", not a credential, unless it ends the name or is paired with key/token/secret.
  return w.some((x, i) => SECRET_WORD.test(x) && !(x === 'auth' && i < w.length - 1 && !SECRET_PAIR.has(`${x} ${w[i + 1]}`))) || w.some((x, i) => i > 0 && SECRET_PAIR.has(`${w[i - 1]} ${x}`));
}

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
  for (const p of TOKEN_GLOBAL) {
    for (const m of text.matchAll(p.re)) {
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
/** Takes off one pair of quotes, plain or JSON-escaped (`\"value\"`). */
const unquote = (v: string) => v.replace(/^\\?["']/, '').replace(/\\?["']$/, '');
/** Values that name another place the secret comes from, or that are plainly placeholders. */
const indirect = (v: string) => /^[$<{*~./-]/.test(v) || /\$\(|\$\{|`/.test(v) || isReference(v) || /^(x+|\*+|password|passwd|secret|token|changeme|redacted|apikey|api[_-]?key)$/i.test(v);

// Quoted values come in three spellings: "x", 'x' and, inside a JSON string, \"x\". Every length is bounded.
const quoted = (min: number) => `\\\\"[^"\\\\\\n]{${min},200}\\\\"|\\\\'[^'\\\\\\n]{${min},200}\\\\'|"[^"\\n]{${min},200}"|'[^'\\n]{${min},200}'`;
const bare = (min: number) => `[^\\s"'\`;&|<>()\\\\]{${min},200}`;
const ASSIGN = new RegExp(`(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{2,60})=(${quoted(8)}|${bare(8)})`, 'g');
const BEARER = /\b(?:Bearer|Basic)\s{1,20}(\\?["']?)([A-Za-z0-9._~+/=-]{20,2048})\1/g;
const SECRET_FLAG = new RegExp(`(?<![A-Za-z0-9-])--?([a-z0-9_-]{0,40}?(?:token|secret|password|passwd|pwd|api-?key|api_?key|access-?key|private-?key))(=|\\s{1,8})(${quoted(4)}|${bare(4)})`, 'gi');
/** `-p` is a password only for a few tools: sshpass takes it as the next word, mysql glued on (`-psecret`). */
const SSHPASS = new RegExp(`(?<![A-Za-z0-9_-])sshpass\\s{1,8}-p\\s{0,8}(${quoted(1)}|${bare(1)})`, 'gi');
const MYSQL_P = new RegExp(`(?<![A-Za-z0-9_-])(?:mysql|mysqldump|mysqladmin|mysqlcheck|mariadb)(?![A-Za-z0-9_])[^\\n;|&]{0,200}?\\s-p(${quoted(1)}|${bare(1)})`, 'gi');
/** `curl -u user:password` (and `--user`, `--proxy-user`). */
const BASIC_USER = new RegExp(`(?<![A-Za-z0-9_-])(?:curl|wget|https?|xh|aria2c)(?![A-Za-z0-9_])[^\\n;|]{0,300}?\\s(?:-u|-U|--user|--proxy-user|--http-password|--ftp-password)\\s{1,8}(?:\\\\?["'])?([^\\s:"'\\\\$<{]{1,64}):(${bare(4)})`, 'gi');
/** `Authorization: …`, `X-Api-Key: …`, in a curl -H, a config file or a JSON object. */
const HEADER = /(?<![A-Za-z0-9-])(?:proxy-)?authorization\\?["']?\s{0,3}:\s{0,3}(?:(?:Bearer|Basic|Token|ApiKey|Digest)\s{1,8})?\\?["']?([A-Za-z0-9._~+/=%-]{8,2048})|(?<![A-Za-z0-9-])(?:x-[a-z0-9-]{0,30}?(?:api-?key|token|secret|auth|password)|x-api-key|api-?key)\\?["']?\s{0,3}:\s{0,3}\\?["']?([A-Za-z0-9._~+/=%-]{8,2048})/gi;
const AWS_SPACE = /(?<![A-Za-z0-9_])aws_(?:secret_access_key|session_token)(?:\s{0,8}=\s{0,8}|\s{1,8})(?:\\?["'])?([A-Za-z0-9/+=]{20,2048})/gi;
const URL_PASSWORD = /\b[a-z][a-z0-9+.-]{1,12}:\/\/[^\s:@/'"\\]{1,128}:([^\s@/'"\\]{6,256})@/gi;
const NOT_A_FLAG_VALUE = /^(?:no|skip|use|with|ask|prompt|read|has|show|print|get|set)-/i;
const STRONG_NAME = /(?:token|secret|passw(?:or)?d|passphrase|pwd|apikey|api_?key)s?$/i;

/** Credentials typed on a command line: `KEY=value`, `Authorization: Bearer …`, `--password …`, `-u user:pw`, `https://user:pw@host`. */
export function commandMatches(text: string): TokenMatch[] {
  const out: TokenMatch[] = [];
  const add = (kind: string, m: RegExpMatchArray, value: string) => out.push({ kind, index: m.index!, length: m[0].length, fingerprint: fp(value) });
  for (const m of text.matchAll(ASSIGN)) {
    const v = unquote(m[2]);
    if (indirect(v)) continue;
    // Known token formats are tokenMatches' job (it also skips documentation placeholders); this is the name-based guess.
    const why = classifySecret(m[1], v);
    if (why?.startsWith('literal value')) add('Secret in a variable assignment', m, v);
    // PASSWORD="two words": a quoted phrase under a name that plainly holds a secret.
    else if (!why && /[ \t]/.test(v) && STRONG_NAME.test(m[1]) && !PLACEHOLDER.test(v)) add('Secret in a variable assignment', m, v);
  }
  for (const m of text.matchAll(BEARER)) if (!indirect(m[2])) add('Credential in an authorization header', m, m[2]);
  for (const m of text.matchAll(HEADER)) {
    const v = m[1] ?? m[2];
    // Without a scheme ("Bearer", "Token") a bare word such as "Authorization: Required" is prose, not a key: want a digit in it.
    if (v && !indirect(v) && (/\d/.test(v) || /(?:Bearer|Basic|Token|ApiKey|Digest)\s/i.test(m[0])) && !/^(?:Bearer|Basic|Digest)$/i.test(v)) add('Credential in an authorization header', m, v);
  }
  for (const m of text.matchAll(SECRET_FLAG)) {
    const v = unquote(m[3]);
    if (indirect(v) || NOT_A_FLAG_VALUE.test(m[1]) || (m[2] !== '=' && v.length < 6)) continue;
    add('Secret passed as an option', m, v);
  }
  // Where the value is the last thing matched, only the value is masked, so the command around it stays readable.
  const addTail = (m: RegExpMatchArray, raw: string, value: string) => out.push({ kind: 'Secret passed as an option', index: m.index! + m[0].length - raw.length, length: raw.length, fingerprint: fp(value) });
  for (const re of [SSHPASS, MYSQL_P]) {
    for (const m of text.matchAll(re)) {
      const v = unquote(m[1]);
      if (!indirect(v)) addTail(m, m[1], v);
    }
  }
  for (const m of text.matchAll(BASIC_USER)) {
    const [, user, pw] = m;
    if (!indirect(unquote(pw)) && !(/^\d+$/.test(user) && /^\d+$/.test(pw))) addTail(m, `${user}:${pw}`, pw);
  }
  for (const m of text.matchAll(AWS_SPACE)) if (!indirect(m[1])) add('Secret passed as an option', m, m[1]);
  for (const m of text.matchAll(URL_PASSWORD)) if (!indirect(m[1])) add('Password in a URL', m, m[1]);
  return out;
}

/** Replace the given spans (first one wins where they overlap) with a placeholder. */
function maskSpans(text: string, spans: TokenMatch[]): string {
  let out = '';
  let at = 0;
  for (const m of [...spans].sort((x, y) => x.index - y.index)) {
    if (m.index < at) continue;
    out += text.slice(at, m.index) + '<redacted>';
    at = m.index + m.length;
  }
  return out + text.slice(at);
}

/**
 * Mask only the well-known credential formats (`ghp_…`, `AKIA…`, `sk-…`), nothing else. For text that is not a
 * command or a config value but a name or a path, where a secret-shaped file or folder name must not be shown.
 */
export function redactTokens(text: string): string {
  // Every format is at least 20 characters long.
  if (text.length < 20) return text;
  let out = text;
  for (const p of TOKEN_GLOBAL) out = out.replace(p.re, '<redacted>');
  return out;
}

/** Mask every credential typed on a command line (see `commandMatches`) and every known token format. */
export function redactCommands(text: string): string {
  return maskSpans(text, [...tokenMatches(text), ...commandMatches(text)]);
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
  if (looksLikeSecretName(key) && v.length >= 8 && !/^https?:\/\//.test(v) && !v.includes(' ')) {
    return `literal value for ${key}`;
  }
  // Authorization: Bearer <literal>
  if (/^(bearer|basic|token)\s+\S{8,}$/i.test(v) && !/\$\{/.test(v)) return 'literal authorization header';
  return undefined;
}

/** What stands in for a secret. Nothing of the value is kept, not even its first characters or its length. */
export function maskValue(_value?: string): string {
  return '<redacted>';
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

/**
 * Redact anything in free text that looks like a credential: known token formats, credentials typed on a command
 * line (`--password x`, `API_TOKEN=x`, `curl -u user:pw`, `Authorization: …`, `https://user:pw@host`) and
 * `key: value` pairs. Everything that is printed, saved or sent goes through here.
 */
export function redactText(text: string): string {
  let out = text;
  for (const p of TOKEN_GLOBAL) out = out.replace(p.re, '<redacted>');
  out = maskSpans(out, commandMatches(out));
  // key=value / key: value pairs that are not caught above
  out = out.replace(/((?:api[_-]?key|token|secret|password|passwd)\s{0,20}[=:]\s{0,20})(\\?["']?)([^\s"'&\\]{8,})\2/gi, (_m, pre, q, val) =>
    isReference(val) || /redacted/i.test(val) ? `${pre}${q}${val}${q}` : `${pre}${q}<redacted>${q}`,
  );
  out = out.replace(/\b(bearer|basic|token)(\s{1,20})([A-Za-z0-9._~+/=-]{8,2048})/gi, (_m, scheme, sp, val) =>
    isReference(val) || /redacted/i.test(val) ? `${scheme}${sp}${val}` : `${scheme}${sp}<redacted>`,
  );
  return out;
}

/** Redact secrets carried in a URL (query string tokens, basic-auth credentials). */
export function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    if (u.password) u.password = 'redacted';
    for (const [k, v] of u.searchParams) {
      if (classifySecret(k, v) || looksLikeSecretName(k)) u.searchParams.set(k, 'redacted');
    }
    return redactText(u.toString());
  } catch {
    return redactText(url);
  }
}

/** The value after a secret-looking flag (`--password`, `--api-key`, `-u user:pw`) is its own word in an argument list. */
const isSecretFlag = (a: string | undefined): boolean => !!a && /^--?[\w-]*(key|token|secret|password|passwd|pwd)[\w-]*$/i.test(a);
const isUserFlag = (a: string | undefined): boolean => !!a && /^(?:-u|-U|--user|--proxy-user)$/.test(a);
const isUserPassword = (a: string): boolean => /^[^:\s]{1,64}:(?!\d+$)\S{4,}$/.test(a) && !isReference(a.split(':')[1] ?? '');

/**
 * Mask the words of an argument list that are secret values because of the word before them, or because the
 * command line they form holds a credential (`curl -u user:pw`, `sshpass -p x`, `Authorization:`, `Bearer`, `x` as
 * three words). Everything else is returned as it was, so a caller can use it where the text must stay as written
 * (a diff of a config file).
 */
export function maskArgWords(args: string[]): string[] {
  const out = args.map((a, i) => {
    const prev = args[i - 1];
    if (!a || isReference(a)) return a;
    if (isSecretFlag(prev)) return maskValue(a);
    if (isUserFlag(prev) && isUserPassword(a)) return maskValue(a);
    return a;
  });
  // The words read as one command line: a credential that spans words is masked word by word, flags and names kept.
  const starts: number[] = [];
  let at = 0;
  for (const a of out) {
    starts.push(at);
    at += a.length + 1;
  }
  const line = out.join(' ');
  for (const m of [...tokenMatches(line), ...commandMatches(line)]) {
    const hit = out.map((_, i) => i).filter((i) => out[i] && m.index < starts[i] + out[i].length && starts[i] < m.index + m.length);
    const maskable = (i: number) => !/^--?[A-Za-z]/.test(out[i]) && out[i] !== maskValue();
    for (const i of hit) {
      // A credential across several words masks each of them; inside one word, only a word that is wholly the value (and that a text pass would leave alone).
      const whole = m.index <= starts[i] && m.index + m.length >= starts[i] + out[i].length && redactText(out[i]) === out[i];
      if (maskable(i) && (hit.length > 1 || whole)) out[i] = maskValue(out[i]);
    }
  }
  return out;
}

/** Redact CLI args: the value after a secret-looking flag, and any token. */
export function redactArgs(args: string[]): string[] {
  const masked = maskArgWords(args);
  return masked.map((a, i) => {
    if (a !== args[i]) return a;
    return /^https?:\/\//.test(a) ? redactUrl(a) : redactText(a);
  });
}
