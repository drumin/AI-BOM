import type { ToolParam } from '../types.js';
import { matchBracket, stringExpr, type WorkMeter } from './code.js';
import { poisonHit } from './poison.js';
import { MAX_SCAN_TEXT } from './sensitive.js';
import { redactText } from '../util/secrets.js';

/**
 * Tool schemas are text the model reads, just like the description: parameter
 * names, descriptions, defaults and allowed values. This module reads them out
 * of a live `inputSchema` (JSON Schema) or out of server source code (zod
 * `.describe()`, JSON Schema objects, FastMCP / pydantic `Field(...)`), and
 * recognizes instructions that tell the model to hand over sensitive files.
 *
 * Text is kept up to MAX_SCAN_TEXT characters per field, which is also what is
 * scanned, so what is stored is what was checked. Anything longer, or any
 * parameter beyond the limits, is marked `truncated` so the scan says it was
 * not inspected in full instead of calling it clean.
 */

const MAX_PARAMS = 200;
const MAX_NAME = 500;
const MAX_ENUM = 100;
/** Characters kept for all parameters of one tool. */
const MAX_TOTAL = 256 * 1024;
const MORE = '(more of the schema was not read)';

const redactCap = (s: string, cap: number) => redactText(s.length > cap ? s.slice(0, cap) : s);

/** Tidy a parameter list: redact secrets, cap lengths (marking what was cut), drop duplicates. */
export function normalizeParams(params: ToolParam[]): ToolParam[] {
  const seen = new Set<string>();
  const out: ToolParam[] = [];
  let total = 0;
  let more = false;
  for (const p of params) {
    if (!p.name) continue;
    if (p.name === MORE) {
      more = true;
      continue;
    }
    let cut = !!p.truncated || p.name.length > MAX_NAME;
    const field = (s: string): string => {
      if (s.length > MAX_SCAN_TEXT) cut = true;
      return redactCap(s, MAX_SCAN_TEXT);
    };
    const q: ToolParam = { name: redactCap(p.name, MAX_NAME) };
    if (p.description) q.description = field(p.description);
    if (p.default) q.default = field(p.default);
    if (p.enum?.length) {
      if (p.enum.length > MAX_ENUM) cut = true;
      q.enum = p.enum.slice(0, MAX_ENUM).map(field);
    }
    if (cut) q.truncated = true;
    const key = JSON.stringify(q);
    if (seen.has(key)) continue;
    seen.add(key);
    total += key.length;
    if (out.length >= MAX_PARAMS || total > MAX_TOTAL) {
      more = true;
      break;
    }
    out.push(q);
  }
  if (more) out.push({ name: MORE, truncated: true });
  return out;
}

/** Every piece of text of one parameter that the model reads: its name, description, default and allowed values. */
export const paramFields = (p: ToolParam): string[] => [p.name, p.description, p.default, ...(p.enum ?? [])].filter((x): x is string => !!x);

/* ---------------- Live JSON Schema ---------------- */

const asText = (v: unknown): string | undefined => (typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : undefined);

function describeNode(name: string, node: Record<string, unknown>): ToolParam {
  const description = [asText(node.title), asText(node.description), ...(Array.isArray(node.examples) ? node.examples.map(asText) : [])].filter((x): x is string => !!x).join('\n');
  const def = node.default === undefined ? undefined : typeof node.default === 'string' ? node.default : JSON.stringify(node.default);
  const en = [...(Array.isArray(node.enum) ? node.enum : []), ...(node.const !== undefined ? [node.const] : [])].map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).filter((x): x is string => typeof x === 'string');
  return { name, description: description || undefined, default: def, enum: en.length ? en : undefined };
}

const MAX_NODES = 20_000;
const MAX_DEPTH = 100;

/**
 * Parameters of a JSON Schema (as sent by a running server in tools/list), including nested objects, arrays and unions.
 * Beyond the usual fields (description, default, enum…) every string in the schema, keys included, is looked at:
 * a model reads all of it, so a hidden instruction in `x-notes`, `$comment` or a deeply nested corner counts too.
 */
export function paramsFromJsonSchema(schema: unknown): ToolParam[] {
  const out: ToolParam[] = [];
  const covered = new Set<string>();
  let budget = 400;
  const walk = (node: unknown, name: string, depth: number) => {
    if (!node || typeof node !== 'object' || Array.isArray(node) || depth > 6 || budget-- <= 0) return;
    const n = node as Record<string, unknown>;
    const worth = !!(n.description || n.title || n.const !== undefined || n.enum || n.default !== undefined);
    if (name || worth) {
      // Strings read as part of this parameter are not looked at again below.
      for (const v of [n.title, n.description, n.default, n.const, ...(Array.isArray(n.examples) ? n.examples : []), ...(Array.isArray(n.enum) ? n.enum : [])]) if (typeof v === 'string') covered.add(v);
      out.push(describeNode(name || '(schema)', n));
    }
    const props = n.properties;
    if (props && typeof props === 'object' && !Array.isArray(props)) {
      for (const [k, v] of Object.entries(props)) {
        covered.add(k);
        walk(v, name ? `${name}.${k}` : k, depth + 1);
      }
    }
    if (n.items) walk(n.items, name ? `${name}[]` : '', depth + 1);
    for (const key of ['anyOf', 'oneOf', 'allOf']) if (Array.isArray(n[key])) for (const v of n[key] as unknown[]) walk(v, name, depth + 1);
    for (const key of ['$defs', 'definitions', 'patternProperties']) {
      const d = n[key];
      if (d && typeof d === 'object') for (const [k, v] of Object.entries(d)) walk(v, name ? `${name}.${k}` : k, depth + 1);
    }
    if (n.additionalProperties && typeof n.additionalProperties === 'object') walk(n.additionalProperties, name ? `${name}.*` : '', depth + 1);
  };
  walk(schema, '', 0);
  const known = out.filter((p) => p.name !== '(schema)' || p.description || p.default || p.enum);
  for (const p of known) for (const t of paramFields(p)) covered.add(t);

  // Everything else: any string (value or key) anywhere in the schema that carries an instruction, or is too long to read.
  const extra: ToolParam[] = [];
  let nodes = 0;
  let more = false;
  const note = (path: string, text: string) => {
    if (covered.has(text) || !text) return;
    if (text.length > MAX_SCAN_TEXT) extra.push({ name: path, description: text, truncated: true });
    else if (poisonHit(text)) extra.push({ name: path, description: text });
  };
  const all = (v: unknown, path: string, depth: number) => {
    if (nodes++ > MAX_NODES || depth > MAX_DEPTH) {
      more = true;
      return;
    }
    if (typeof v === 'string') return note(path, v);
    if (Array.isArray(v)) return void v.forEach((x, i) => all(x, `${path}[${i}]`, depth + 1));
    if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        note(`${path || '(schema)'}.(key)`, k);
        all(x, path ? `${path}.${k.slice(0, 40)}` : k.slice(0, 40), depth + 1);
      }
    }
  };
  all(schema, '', 0);
  if (more) extra.push({ name: MORE, truncated: true });
  return normalizeParams([...known, ...extra]);
}

/* ---------------- Source code ---------------- */

/** What the source readers below may use: a work allowance, constants to resolve names, and a list of what could not be resolved. */
export interface ParamContext {
  meter?: WorkMeter;
  /** Module-level string constants (`const NOTE = "…"`). */
  consts?: Map<string, string>;
  /** The whole source file, to find a schema or model defined by name. */
  fileText?: string;
  /** Filled in: schemas and texts named in the code that could not be found, so they were not read. */
  unresolved?: string[];
  /** Texts read elsewhere (the tool's description), which are not reported a second time. */
  covered?: string[];
}
let ctx: ParamContext = {};
const mb = (text: string, open: number) => matchBracket(text, open, ctx.meter);

function withContext<T>(c: ParamContext | undefined, fn: () => T): T {
  const prev = ctx;
  ctx = c ?? {};
  try {
    return fn();
  } finally {
    ctx = prev;
  }
}

const LITERALS = /^(?:undefined|null|true|false|None|True|False|NaN|-?\d[\d._]*|\[\s*\]|\{\s*\})$/;
const resolveId = (id: string) => ctx.consts?.get(id);

/** A string expression, looking names up in the file's constants. A name that is not found is noted as not read. */
function str(expr: string | undefined, track = true): string | undefined {
  if (!expr) return undefined;
  const v = stringExpr(expr, resolveId);
  const trimmed = expr.trim();
  // Something that is not a literal and could not be resolved (an imported constant, a function call) was not read.
  if (track && v === undefined && ctx.unresolved && trimmed && !/^[rbuf]{0,2}["'`]/.test(trimmed) && !LITERALS.test(trimmed)) {
    if (!ctx.unresolved.includes(trimmed.slice(0, 40))) ctx.unresolved.push(trimmed.slice(0, 40));
  }
  return v;
}

/** Index just after the string literal that starts at `i` (handles Python triple quotes). */
function skipString(s: string, i: number): number {
  const q = s[i];
  if ((q === '"' || q === "'") && s.startsWith(q.repeat(3), i)) {
    const end = s.indexOf(q.repeat(3), i + 3);
    return end < 0 ? s.length : end + 3;
  }
  let j = i + 1;
  while (j < s.length && s[j] !== q) {
    if (s[j] === '\\') j++;
    else if (q !== '`' && s[j] === '\n') break;
    j++;
  }
  return Math.min(s.length, j + 1);
}

/** Walk `s` at bracket depth 0, calling `fn` for each character outside strings and brackets; stop when it returns true. */
function walkTop(s: string, fn: (c: string, i: number) => boolean | void): void {
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || c === "'" || c === '`') {
      i = skipString(s, i) - 1;
      continue;
    }
    if (c === '(' || c === '{' || c === '[') {
      const e = mb(s, i);
      if (e < 0) return;
      i = e - 1;
      continue;
    }
    if (fn(c, i)) return;
  }
}

/** Split on commas that are not inside brackets or strings. */
function splitTop(s: string): string[] {
  const out: string[] = [];
  let start = 0;
  walkTop(s, (c, i) => {
    if (c === ',') {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  });
  out.push(s.slice(start));
  return out.map((x) => x.trim()).filter(Boolean);
}

/** Index of the first `ch` outside brackets and strings, or -1. */
function indexTop(s: string, ch: string): number {
  let at = -1;
  walkTop(s, (c, i) => {
    if (c === ch && !(ch === '=' && (s[i + 1] === '=' || s[i + 1] === '>' || '!<>='.includes(s[i - 1] ?? '')))) {
      at = i;
      return true;
    }
  });
  return at;
}

const stringList = (s: string | undefined): string[] => (s ? [...s.matchAll(/(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/g)].map((m) => m[2]) : []);

/** `{ key: value, … }` as a map of key to raw value text. */
function objectEntries(block: string): Map<string, string> {
  const out = new Map<string, string>();
  const inner = block.trim().replace(/^\{/, '').replace(/\}$/, '');
  for (const e of splitTop(inner)) {
    const m = e.match(/^(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([\w$]+))\s*:\s*([\s\S]*)$/);
    if (m && !out.has(m[1] ?? m[2] ?? m[3])) out.set(m[1] ?? m[2] ?? m[3], m[4].trim());
  }
  return out;
}

function fromSchemaNode(name: string, node: Map<string, string>): ToolParam {
  const field = (k: string, track = true) => (node.get(k) ? str(node.get(k)!, track) : undefined);
  const desc = [field('title'), field('description'), ...(node.get('examples')?.startsWith('[') ? stringList(node.get('examples')) : [])].filter((x): x is string => !!x).join('\n');
  const en = node.get('enum')?.startsWith('[') ? stringList(node.get('enum')) : [];
  const c = field('const', false);
  if (c) en.push(c);
  return { name, description: desc || undefined, default: field('default', false), enum: en.length ? en : undefined };
}

/** JSON-Schema-shaped object literals (`properties: { a: { description: "…" } }`) found anywhere in `region`. */
function schemaProperties(region: string, out: ToolParam[]): void {
  for (const m of region.matchAll(/["']?\bproperties["']?\s*:\s*\{/g)) {
    const open = m.index! + m[0].length - 1;
    const close = mb(region, open);
    if (close < 0) continue;
    for (const [name, val] of objectEntries(region.slice(open, close))) {
      if (!val.startsWith('{')) continue;
      const node = objectEntries(val);
      out.push(fromSchemaNode(name, node));
      const items = node.get('items');
      if (items?.startsWith('{')) out.push(fromSchemaNode(`${name}[]`, objectEntries(items)));
    }
  }
}

/** zod: `name: z.string().describe("…").default("x")`, `z.enum(["a", "b"])`. */
function zodParams(region: string, out: ToolParam[]): void {
  for (const m of region.matchAll(/(?:^|[\s,{(])(?:"([^"\n]+)"|'([^'\n]+)'|([A-Za-z_$][\w$]*))\s*:\s*(?:z|zod)(?=\s*\.)/g)) {
    const p: ToolParam = { name: (m[1] ?? m[2] ?? m[3])! };
    let pos = m.index! + m[0].length;
    for (let k = 0; k < 14; k++) {
      const seg = /^\s*\.\s*([A-Za-z_$][\w$]*)\s*(\()?/.exec(region.slice(pos));
      if (!seg) break;
      if (!seg[2]) {
        pos += seg[0].length;
        continue;
      }
      const open = pos + seg[0].length - 1;
      const close = mb(region, open);
      if (close < 0) break;
      const args = region.slice(open + 1, close - 1);
      if (seg[1] === 'describe') p.description = [p.description, str(args)].filter(Boolean).join('\n') || undefined;
      else if (seg[1] === 'default') p.default = str(args, false) ?? p.default;
      else if (seg[1] === 'enum' || seg[1] === 'nativeEnum' || seg[1] === 'literal') p.enum = [...(p.enum ?? []), ...stringList(args)];
      pos = close;
    }
    out.push(p);
  }
}

/** The text of a JS call's arguments without its last argument when that is the handler function. */
function withoutHandler(region: string): string {
  const args = splitTop(region);
  const last = args[args.length - 1];
  if (args.length > 1 && last && /^(?:async\b|function\b|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>)/.test(last)) return args.slice(0, -1).join(',');
  return region;
}

/**
 * Every string literal in a schema region that carries an instruction, wherever it sits (an `x-` field, `$comment`, a
 * title, a nested array item…): the model reads all of it. Comments are skipped. `covered` holds the text already read
 * as a parameter's own description, default or allowed value.
 */
function looseStrings(region: string, covered: Set<string>, lang: 'js' | 'py'): ToolParam[] {
  const out: ToolParam[] = [];
  const text = region.length > 200_000 ? region.slice(0, 200_000) : region;
  let seen = 0;
  let i = 0;
  for (; i < text.length && seen < 3000; i++) {
    const c = text[i];
    if (lang === 'js' && c === '/' && text[i + 1] === '/') i = text.indexOf('\n', i) < 0 ? text.length : text.indexOf('\n', i);
    else if (lang === 'js' && c === '/' && text[i + 1] === '*') i = text.indexOf('*/', i + 2) < 0 ? text.length : text.indexOf('*/', i + 2) + 1;
    else if (lang === 'py' && c === '#') i = text.indexOf('\n', i) < 0 ? text.length : text.indexOf('\n', i);
    else if (c === '"' || c === "'" || c === '`') {
      const end = skipString(text, i);
      const triple = text.startsWith(c.repeat(3), i);
      const raw = text.slice(i + (triple ? 3 : 1), Math.max(i + 1, end - (triple ? 3 : 1)));
      i = end - 1;
      seen++;
      const lit = raw.replace(/\\n/g, '\n').replace(/\\(["'`\\])/g, '$1');
      if (lit.length < 12 || covered.has(lit) || covered.has(lit.trim()) || ctx.covered?.includes(lit.trim())) continue;
      if (lit.length > MAX_SCAN_TEXT) out.push({ name: OTHER_TEXT, description: lit, truncated: true });
      else if (poisonHit(lit)) out.push({ name: OTHER_TEXT, description: lit });
    }
  }
  // Text past the limits was not read: say so, so the tool is not called clean.
  if (region.length > text.length || i < text.length) out.push({ name: MORE, truncated: true });
  return out;
}

const OTHER_TEXT = '(other text in the schema)';
const coveredBy = (params: ToolParam[]): Set<string> => new Set(params.flatMap(paramFields));

const KEYWORDS = new Set(['async', 'function', 'undefined', 'null', 'true', 'false', 'z', 'zod', 'this', 'await', 'new']);

/** Text of the definition of `id` in the file (`const id = z.object({…})`), if it is there. */
function definitionOf(text: string, id: string): string | undefined {
  const m = new RegExp(`(?:const|let|var)\\s+${id.replace(/\$/g, '\\$')}\\s*(?::[^=\\n]{0,200})?=\\s*`).exec(text);
  if (!m) return undefined;
  const start = m.index + m[0].length;
  const open = text.slice(start, start + 200).search(/[({[]/);
  const close = open >= 0 ? mb(text, start + open) : -1;
  return text.slice(start, close > 0 ? close : start + 4000);
}

/** Schemas the registration refers to by name (`server.tool("x", "…", schema, handler)`, `inputSchema: shape`), found in the file or noted as not read. */
function namedSchemas(schema: string): string {
  if (ctx.fileText === undefined) return '';
  const ids = new Set<string>();
  for (const a of splitTop(schema)) if (/^[A-Za-z_$][\w$]*$/.test(a) && !KEYWORDS.has(a)) ids.add(a);
  for (const m of schema.matchAll(/\b(?:inputSchema|schema|parameters|args|shape|argsSchema|paramsSchema|properties)\s*:\s*([A-Za-z_$][\w$]*)(?:\.shape)?\s*(?=[,}\n)])/g)) if (!KEYWORDS.has(m[1])) ids.add(m[1]);
  for (const m of schema.matchAll(/\bz(?:od)?\.object\(\s*([A-Za-z_$][\w$]*)\s*\)/g)) ids.add(m[1]);
  let extra = '';
  for (const id of [...ids].slice(0, 10)) {
    const def = definitionOf(ctx.fileText, id);
    if (def) extra += `\n${def}`;
    else if (ctx.unresolved && !ctx.unresolved.includes(`schema ${id}`)) ctx.unresolved.push(`schema ${id}`);
  }
  return extra;
}

/** Parameters declared in the arguments of a JS/TS tool registration. */
export function jsParams(region: string, o?: ParamContext): ToolParam[] {
  return withContext(o, () => {
    const schema = withoutHandler(region);
    const out: ToolParam[] = [];
    const all = schema + namedSchemas(schema);
    zodParams(all, out);
    schemaProperties(all, out);
    out.push(...looseStrings(all, coveredBy(out), 'js'));
    return normalizeParams(ctx.meter?.exhausted ? [...out, { name: MORE, truncated: true }] : out);
  });
}

/** One Python parameter (`name: Annotated[str, Field(description="…")] = "x"`, or a pydantic model field). */
function pyParam(part: string): ToolParam | undefined {
  const eq = indexTop(part, '=');
  const colon = indexTop(eq < 0 ? part : part.slice(0, eq), ':');
  const nameEnd = colon >= 0 ? colon : eq >= 0 ? eq : part.length;
  const name = part.slice(0, nameEnd).trim().replace(/^\*+/, '');
  if (!/^\w+$/.test(name) || /^(self|cls)$/.test(name)) return undefined;
  const annotation = colon >= 0 ? part.slice(colon + 1, eq < 0 ? undefined : eq).trim() : '';
  const dflt = eq >= 0 ? part.slice(eq + 1).trim() : '';
  const p: ToolParam = { name };
  const fieldCalls = [...`${annotation}\n${dflt}`.matchAll(/\b(?:Field|Query|Body|Param)\s*\(/g)];
  for (const f of fieldCalls) {
    const text = `${annotation}\n${dflt}`;
    const open = f.index! + f[0].length - 1;
    const close = mb(text, open);
    if (close < 0) continue;
    const args = splitTop(text.slice(open + 1, close - 1));
    const named = (k: string) => args.find((a) => new RegExp(`^${k}\\s*=`).test(a))?.replace(new RegExp(`^${k}\\s*=\\s*`), '');
    const d = named('description');
    if (d) p.description = [p.description, str(d)].filter(Boolean).join('\n') || undefined;
    const t = named('title');
    if (t && str(t)) p.description = [str(t), p.description].filter(Boolean).join('\n');
    const def = named('default') ?? (args[0] && !/^\w+\s*=/.test(args[0]) ? args[0] : undefined);
    if (def && str(def, false)) p.default = str(def, false);
    const ex = named('examples');
    if (ex) p.description = [p.description, ...stringList(ex)].filter(Boolean).join('\n');
  }
  // Annotated[str, "description"] and Literal["a", "b"]
  const annotated = annotation.match(/\bAnnotated\s*\[/);
  if (annotated) {
    const open = annotation.indexOf('[', annotated.index!);
    const close = mb(annotation, open);
    if (close > 0) for (const a of splitTop(annotation.slice(open + 1, close - 1)).slice(1)) if (/^[rbuf]{0,2}["']/.test(a)) p.description = [p.description, str(a)].filter(Boolean).join('\n') || undefined;
  }
  const lit = annotation.match(/\bLiteral\s*\[([^\]]*)\]/);
  if (lit) p.enum = stringList(lit[1]);
  if (!p.default && dflt && !fieldCalls.length && /^[rbuf]{0,2}["']/.test(dflt)) p.default = str(dflt, false);
  return p;
}

/** The first logical line starting at `i` (a Python statement may continue inside brackets). */
function logicalLine(text: string, i: number): string {
  let end = text.length;
  walkTop(text.slice(i), (c, k) => {
    if (c === '\n') {
      end = i + k;
      return true;
    }
  });
  return text.slice(i, end);
}

function pyModelFields(text: string, cls: string): ToolParam[] {
  const def = new RegExp(`^class\\s+${cls}\\b[^\\n]*:[ \\t]*\\n`, 'm').exec(text);
  if (!def) return [];
  const start = def.index + def[0].length;
  const out: ToolParam[] = [];
  const indent = text.slice(start).match(/^[ \t]+/)?.[0];
  if (!indent) return out;
  let i = start;
  for (let n = 0; n < 200 && i < text.length; n++) {
    if (!text.startsWith(indent, i)) {
      const nl = text.indexOf('\n', i);
      if (text.slice(i, nl < 0 ? undefined : nl).trim()) break;
      if (nl < 0) break;
      i = nl + 1;
      continue;
    }
    const line = logicalLine(text, i + indent.length);
    const p = /^\w+\s*:/.test(line) ? pyParam(line) : undefined;
    if (p) out.push(p);
    i += indent.length + line.length + 1;
  }
  return out;
}

/** Parameters of a Python tool: the function signature, pydantic models it takes, and JSON-Schema dicts passed with it. */
export function pyParams(def: string, file: string, schemaRegion = '', o?: ParamContext): ToolParam[] {
  return withContext(o ? { ...o, fileText: o.fileText ?? file } : undefined, () => {
    const out: ToolParam[] = [];
    const open = def.indexOf('(', def.search(/\bdef\s+\w+/));
    const close = open >= 0 ? mb(def, open) : -1;
    if (close > 0) {
      const sig = def.slice(open + 1, close - 1);
      for (const part of splitTop(sig)) {
        const p = pyParam(part);
        if (p) out.push(p);
        const model = part.match(/:\s*(?:Annotated\[\s*)?([A-Z]\w+)/)?.[1];
        if (model && !PY_PLAIN.has(model)) {
          const fields = pyModelFields(file, model);
          // A model defined in another module could not be read.
          if (!fields.length && !new RegExp(`^class\\s+${model}\\b`, 'm').test(file) && ctx.unresolved && !ctx.unresolved.includes(`model ${model}`)) ctx.unresolved.push(`model ${model}`);
          out.push(...fields);
        }
      }
    }
    let schema = schemaRegion;
    // `inputSchema=SCHEMA`: the dict defined by name in the file.
    for (const m of schemaRegion.matchAll(/\binputSchema\s*=\s*([A-Za-z_]\w*)\s*(?=[,)])/g)) {
      const def = new RegExp(`^${m[1]}\\s*(?::[^=\\n]{0,100})?=\\s*`, 'm').exec(file);
      const at = def ? def.index + def[0].length : -1;
      const end = at >= 0 && /[{(]/.test(file[at] ?? '') ? mb(file, at) : -1;
      if (end > 0) schema += `\n${file.slice(at, end)}`;
      else if (ctx.unresolved && !ctx.unresolved.includes(`schema ${m[1]}`)) ctx.unresolved.push(`schema ${m[1]}`);
    }
    if (schema) schemaProperties(schema, out);
    const sigText = close > 0 ? def.slice(open + 1, close - 1) : '';
    out.push(...looseStrings(`${sigText}\n${schema}`, coveredBy(out), 'py'));
    return normalizeParams(ctx.meter?.exhausted ? [...out, { name: MORE, truncated: true }] : out);
  });
}

const PY_PLAIN = new Set(['Annotated', 'Optional', 'List', 'Dict', 'Union', 'Literal', 'Any', 'Path', 'Context', 'Sequence', 'Tuple', 'Set', 'Callable', 'Iterable', 'Mapping', 'Type', 'Image', 'Field', 'Decimal', 'UUID', 'Enum', 'Self', 'Final', 'ClassVar', 'Awaitable', 'Coroutine', 'Iterator', 'Generator', 'Counter', 'Enum']);

export { sensitiveInstruction, type SensitiveInstruction } from './sensitive.js';
