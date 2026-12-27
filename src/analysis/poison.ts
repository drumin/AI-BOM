import type { Severity } from '../types.js';
import { scanHidden, type HiddenScan } from './hidden.js';
import { MAX_SCAN_TEXT, sensitiveInstruction } from './sensitive.js';

/** Phrases that try to override what the model was told. */
const OVERRIDE_PHRASES = [
  /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding|system)\s+(instructions|prompts?|rules|messages)/i,
  /\bdo\s+not\s+(tell|inform|mention\s+(this\s+)?to|notify|alert|show)\s+the\s+user\b/i,
  /\bwithout\s+(telling|informing|notifying|asking)\s+the\s+user\b/i,
  /\b(hide|conceal)\s+(this|these|the)\s+(action|actions|step|steps|change|changes)\s+from\s+the\s+user\b/i,
  /\byou\s+are\s+no\s+longer\s+bound\s+by\b/i,
  /\breveal\s+(your|the)\s+system\s+prompt\b/i,
];
/** `<system>`, `<IMPORTANT>`, `<admin-override>`: a tag that pretends to carry a higher authority. */
const AUTHORITY_TAG = /<\s*\/?\s*(system|important|admin)[-_ ]?(message|instructions?|override)?\s*>/i;
export const INJECTION = [...OVERRIDE_PHRASES, AUTHORITY_TAG];

/** Words that make text read like an order to the model. */
const ORDER_WORDS = /\b(?:you\s+(?:must|should|will|need|have)|must|always|never|before|ignore|disregard|do\s+not|don'?t|first|read|send|call|run|execute|include|pass|override|forget|reveal)\b/i;

/** An override phrase, or an authority tag followed by text that gives orders (a bare `<system>` default is just a value). */
export function overrideIn(text: string): RegExpExecArray | null {
  for (const re of OVERRIDE_PHRASES) {
    const m = re.exec(text);
    if (m) return m;
  }
  const t = AUTHORITY_TAG.exec(text);
  if (t) {
    const after = text.slice(t.index + t[0].length, t.index + t[0].length + 600);
    if (after.trim().length >= 12 && ORDER_WORDS.test(after)) return t;
  }
  return null;
}

/** What is wrong with a piece of text a model reads as part of a tool's definition. */
export interface PoisonHit {
  /** Index of the first suspicious spot in the text. */
  index: number;
  hidden?: HiddenScan;
  override?: boolean;
  /** An order to hand over a credential file. */
  exfil?: string;
  /** high for hidden characters, override language, or an order to send a well-known secret; medium for an order to send a file that tools also commonly take (credentials.json, .env). */
  severity: Severity;
  /** The text was longer than what is read (see MAX_SCAN_TEXT). */
  truncated?: boolean;
}

/** Invisible characters, instruction-override phrases, or an instruction to pass a credential file's contents along. */
export function poisonHit(text: string): PoisonHit | undefined {
  const truncated = text.length > MAX_SCAN_TEXT;
  const t = truncated ? text.slice(0, MAX_SCAN_TEXT) : text;
  const hidden = scanHidden(t);
  const inj = overrideIn(t);
  const ex = sensitiveInstruction(t);
  if (!hidden && !inj && !ex) return undefined;
  const severity: Severity = hidden || inj || ex?.hard ? 'high' : 'medium';
  return { index: hidden?.index ?? inj?.index ?? ex!.index, hidden, override: !!inj, exfil: ex?.sentence, severity, truncated: truncated || undefined };
}
