/**
 * Small, dependency-free helpers for reading JS/TS and Python source
 * statically: bracket matching that skips strings and comments, Python
 * blocks by indentation, and extraction of function bodies by name.
 * Heuristic by design: good enough to find a tool's handler, never executed.
 */

export type Lang = 'js' | 'py';

export const langOf = (file: string): Lang | undefined =>
  /\.(m|c)?[jt]sx?$/i.test(file) && !/\.d\.ts$/i.test(file) ? 'js' : /\.py$/i.test(file) ? 'py' : undefined;

export const MAX_REGION = 40_000;
/** What a tool registration may span before it is read only at its start and end (see `matchBracket`'s `limit`). */
export const BIG_REGION = 1_000_000;

/** A shared allowance of characters that bracket matching may read, so one huge file cannot make a scan crawl. */
export interface WorkMeter {
  left: number;
  /** Set when the allowance ran out. */
  exhausted?: boolean;
}

/**
 * Index just past the bracket matching the one at `open` (JS-ish syntax), or -1. Stops at once when `meter` is used up.
 * Reads at most `limit` characters; a caller that must not lose a region retries with a larger one when the first
 * attempt used up its whole allowance.
 */
export function matchBracket(text: string, open: number, meter?: WorkMeter, limit = MAX_REGION): number {
  if (meter && meter.left <= 0) {
    meter.exhausted = true;
    return -1;
  }
  const pairs: Record<string, string> = { '(': ')', '{': '}', '[': ']' };
  const stack: string[] = [];
  const end = Math.min(text.length, open + limit);
  for (let i = open; i < end; i++) {
    const c = text[i];
    const n = text[i + 1];
    if (c === '/' && n === '/') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? end : nl;
      continue;
    }
    if (c === '/' && n === '*') {
      const close = text.indexOf('*/', i + 2);
      i = close < 0 ? end : close + 1;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      i++;
      while (i < end && text[i] !== c) {
        if (text[i] === '\\') i++;
        else if (c !== '`' && text[i] === '\n') break;
        i++;
      }
      continue;
    }
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === ')' || c === '}' || c === ']') {
      if (stack.pop() !== c) return charge(meter, i - open, -1);
      if (!stack.length) return charge(meter, i - open, i + 1);
    }
  }
  return charge(meter, end - open, -1);
}

function charge(meter: WorkMeter | undefined, used: number, result: number): number {
  if (meter) meter.left -= Math.max(used, 1);
  return result;
}

/** The indented block following the line at `index` (Python). Reads line by line, so a huge file costs only what the block needs. */
export function pyBlock(text: string, index: number): string {
  const lineStart = text.lastIndexOf('\n', index) + 1;
  const indentOf = (l: string) => (l.match(/^[ \t]*/)?.[0] ?? '').length;
  let pos = lineStart;
  const nextLine = (): string | undefined => {
    if (pos > text.length) return undefined;
    const nl = text.indexOf('\n', pos);
    const line = text.slice(pos, nl < 0 ? undefined : nl);
    pos = nl < 0 ? text.length + 1 : nl + 1;
    return line;
  };
  const first = nextLine() ?? '';
  const indent = indentOf(first);
  const out = [first];
  let size = first.length;
  // The def line may continue over several lines until the colon.
  let headerDone = /:\s*(#.*)?$/.test(first);
  for (let guard = 0; !headerDone && guard < 200; guard++) {
    const l = nextLine();
    if (l === undefined) break;
    out.push(l);
    size += l.length + 1;
    headerDone = /:\s*(#.*)?$/.test(l);
  }
  for (let l = nextLine(); l !== undefined; l = nextLine()) {
    if (l.trim() && indentOf(l) <= indent) break;
    out.push(l);
    size += l.length + 1;
    if (size > MAX_REGION) break;
  }
  return out.join('\n');
}

/** First string literal in `s` (quotes, backticks, Python triple quotes). */
export function firstString(s: string): string | undefined {
  const m = s.match(/^\s*(?:[rbuf]{0,2})("""|'''|"|'|`)([\s\S]*?)(?<!\\)\1/);
  return m ? unescape(m[2]) : undefined;
}

/** A concatenation of adjacent string literals (`"a" + "b"`, or Python implicit concat). Names are looked up with `resolve` when given. */
export function stringExpr(s: string, resolve?: (id: string) => string | undefined): string | undefined {
  const parts: string[] = [];
  let rest = s;
  for (let k = 0; k < 20; k++) {
    const m = rest.match(/^\s*(?:[rbuf]{0,2})("""|'''|"|'|`)([\s\S]*?)(?<!\\)\1/);
    if (!m) {
      // A constant: `"Read " + NOTE`, or just `NOTE`.
      const id = resolve ? rest.match(/^\s*([A-Za-z_$][\w$]*)\s*(?=\+|$|[,)\]}])/) : null;
      const v = id ? resolve!(id[1]) : undefined;
      if (v === undefined) break;
      parts.push(v);
      rest = rest.slice(id![0].length);
    } else {
      parts.push(unescape(m[2]));
      rest = rest.slice(m[0].length);
    }
    const plus = rest.match(/^\s*\+?\s*(?=["'`]|[rbuf]{1,2}["'])/) ?? (resolve ? rest.match(/^\s*\+\s*(?=[A-Za-z_$])/) : null);
    if (!plus) break;
    rest = rest.slice(plus[0].length);
  }
  return parts.length ? parts.join('') : undefined;
}

function unescape(s: string): string {
  return s.replace(/\\n/g, '\n').replace(/\\(["'`\\])/g, '$1').trim();
}

/** Map of function/method name -> body, for following calls one or two levels deep. */
export function functionBodies(text: string, lang: Lang, meter?: WorkMeter): Map<string, string> {
  const out = new Map<string, string>();
  if (lang === 'py') {
    for (const m of text.matchAll(/^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(/gm)) {
      if (!out.has(m[1])) out.set(m[1], pyBlock(text, m.index!));
    }
    return out;
  }
  const patterns = [
    /\bfunction\s*\*?\s*(\w+)\s*\([^)]{0,500}\)\s*(?::[^{\n]{1,200})?\{/g,
    /\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\s*\w*\s*)?\([^)]{0,500}\)\s*(?::[^=\n]{1,200})?(?:=>)?\s*\{/g,
    /\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\w+\s*=>\s*\{/g,
    /^[ \t]+(?:(?:public|private|protected|static|async)\s+)*(\w+)\s*\([^)]{0,500}\)\s*(?::[^{\n]{1,200})?\{/gm,
  ];
  for (const re of patterns) {
    for (const m of text.matchAll(re)) {
      if (['if', 'for', 'while', 'switch', 'catch', 'function', 'return'].includes(m[1]) || out.has(m[1])) continue;
      const open = m.index! + m[0].length - 1;
      const close = matchBracket(text, open, meter);
      if (close > 0) out.set(m[1], text.slice(m.index!, close));
      if (meter?.exhausted) return out;
    }
  }
  return out;
}

/** Module-level string constants (`const API = "https://…"`, `API_BASE = "…"`). */
export function stringConstants(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of text.matchAll(/(?:^|\n)[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?([A-Za-z_]\w*)[ \t]*(?::[ \t]*\w+[ \t]*)?=[ \t]*([rbuf]{0,2}["'`][^\n]{0,400})/g)) {
    const v = stringExpr(m[2]);
    if (v && !out.has(m[1])) out.set(m[1], v);
  }
  return out;
}

/** Names called in a region: `foo(`, `this.foo(`, `self.foo(`, `await foo(`. */
export function calledNames(region: string): Set<string> {
  const out = new Set<string>();
  for (const m of region.matchAll(/(?:\b|this\.|self\.)([A-Za-z_]\w*)\s*\(/g)) out.add(m[1]);
  return out;
}

/** Identifiers referenced in a region. */
export function identifiers(region: string): Set<string> {
  return new Set(region.match(/\b[A-Za-z_]\w*\b/g) ?? []);
}
