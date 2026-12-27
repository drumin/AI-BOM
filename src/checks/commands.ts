import path from 'node:path';
import { CREDENTIAL_PATHS } from './capabilities.js';

/**
 * Reads a shell command line the way a shell would split it (quotes, pipes, `$(...)`, backticks, heredocs) and
 * recognizes commands whose code is written on the command line: `python3 -c "…"`, `bash -c`, `node -e`, `eval`,
 * a script piped into an interpreter, and so on. A program has to stand where a shell looks for the program name,
 * so `npx promptfoo eval` and `./deploy.sh` are not mistaken for `eval` and `sh`.
 *
 * The scan is one pass over at most COMMAND_WINDOW characters (no backtracking patterns over the whole text), so a
 * repository cannot stall a scan with a very long command. A longer command is checked at its start and its end.
 */

/** Most characters of one command that are read; longer ones are checked at their start and end. */
export const COMMAND_WINDOW = 8192;
const MAX_STAGES = 1500;
const MAX_WORDS = 64;
const MAX_DEPTH = 5;

export interface InlineHit {
  /** Plain-words description of the kind of command. */
  what: string;
  /** The inline code also starts other programs, evaluates text, decodes a payload or touches credential files. */
  execs: boolean;
}

/** The text that is actually analysed for a command: all of it, or its first and last part. */
export const commandWindow = (cmd: string): string => (cmd.length > COMMAND_WINDOW ? `${cmd.slice(0, COMMAND_WINDOW / 2)}\n${cmd.slice(-COMMAND_WINDOW / 2)}` : cmd);

/* ---------------- Splitting a command line ---------------- */

interface Word {
  text: string;
  /** Contains a variable or a command/process substitution, so the real text is only known at run time. */
  dyn: boolean;
  /** Made of (or containing) a `$(...)`, backtick or `<(...)` substitution. */
  subst: boolean;
  /** A process substitution `<(...)`. */
  proc: boolean;
  /** Programs run inside its substitutions. */
  inner: string[];
  /** A substitution inside it decodes base64 or downloads something. */
  decodes: boolean;
  fetches: boolean;
}

interface Stage {
  words: Word[];
  /** Its input comes from the previous command in a pipe. */
  piped: boolean;
  /** Its input is written in the command (heredoc or here-string). */
  fed: boolean;
}

const newWord = (): Word => ({ text: '', dyn: false, subst: false, proc: false, inner: [], decodes: false, fetches: false });

/** Programs that decode text (what turns a payload back into code). */
const decoderStage = (s: Stage): boolean => {
  const p = programOf(s)?.base;
  const args = s.words.map((w) => w.text);
  return (p === 'base64' && args.some((a) => /^(?:-d|-D|--decode)$/.test(a))) || (p === 'openssl' && args.includes('base64') && args.includes('-d')) || (p === 'xxd' && args.includes('-r')) || (p === 'certutil' && args.some((a) => /^-decode/i.test(a)));
};
const fetchStage = (s: Stage): boolean => ['curl', 'wget', 'fetch'].includes(programOf(s)?.base ?? '');

function parseShell(src: string): { stages: Stage[]; tooDeep: boolean; tooLong: boolean } {
  const all: Stage[] = [];
  let i = 0;
  const n = src.length;
  let tooDeep = false;
  let tooLong = false;
  const pending: string[] = [];

  const level = (close: ')' | '`' | null, depth: number): void => {
    let cur: Stage = { words: [], piped: false, fed: false };
    let word: Word | null = null;
    let dropNext = false;
    const endWord = () => {
      if (!word) return;
      if (dropNext) dropNext = false;
      else if (cur.words.length < MAX_WORDS) cur.words.push(word);
      word = null;
    };
    const endStage = (nextPiped = false) => {
      endWord();
      if (cur.words.length || cur.fed) all.push(cur);
      cur = { words: [], piped: nextPiped, fed: false };
    };
    const w = (): Word => (word ??= newWord());
    /** Parse a nested substitution (the opening bracket is already consumed) and record what it ran. */
    const nested = (kind: ')' | '`'): void => {
      const before = all.length;
      if (depth >= MAX_DEPTH) {
        tooDeep = true;
        i = n;
        return;
      }
      level(kind, depth + 1);
      const inner = all.slice(before);
      const x = w();
      x.dyn = true;
      x.subst = true;
      x.inner.push(...inner.map((s) => programOf(s)?.base ?? '').filter(Boolean));
      if (inner.some(decoderStage)) x.decodes = true;
      if (inner.some(fetchStage)) x.fetches = true;
    };

    while (i < n) {
      if (all.length > MAX_STAGES) {
        tooLong = true;
        i = n;
        break;
      }
      const c = src[i];
      if (close === ')' && c === ')') {
        i++;
        endStage();
        return;
      }
      if (close === '`' && c === '`') {
        i++;
        endStage();
        return;
      }
      if (c === ' ' || c === '\t' || c === '\r') {
        endWord();
        i++;
      } else if (c === '\n') {
        endStage();
        i++;
        // The body of a heredoc is text, not commands.
        for (const delim of pending.splice(0)) {
          while (i < n) {
            const nl = src.indexOf('\n', i);
            const line = src.slice(i, nl < 0 ? n : nl);
            i = nl < 0 ? n : nl + 1;
            if (line.trim() === delim) break;
          }
        }
      } else if (c === '#' && !word) {
        const nl = src.indexOf('\n', i);
        i = nl < 0 ? n : nl;
      } else if (c === ';') {
        endStage();
        i++;
      } else if (c === '&') {
        if (src[i + 1] === '>') {
          i += 2;
          dropNext = true;
          continue;
        }
        endStage();
        i += src[i + 1] === '&' ? 2 : 1;
      } else if (c === '|') {
        const double = src[i + 1] === '|';
        endStage(!double);
        i += double ? 2 : src[i + 1] === '&' ? 2 : 1;
      } else if (c === '(' || c === ')' || c === '{' && !word && /\s/.test(src[i + 1] ?? ' ') || c === '}' && !word) {
        endStage();
        i++;
      } else if ((c === '<' || c === '>') && src[i + 1] === '(') {
        i += 2;
        nested(')');
        w().proc = true;
      } else if (c === '<' || c === '>') {
        // A file descriptor number before the operator (2>&1) is not an argument.
        if (word && /^\d+$/.test((word as Word).text)) word = null;
        else endWord();
        if (src.startsWith('<<<', i)) {
          cur.fed = true;
          i += 3;
        } else if (src.startsWith('<<', i)) {
          cur.fed = true;
          i += src[i + 2] === '-' ? 3 : 2;
          while (src[i] === ' ' || src[i] === '\t') i++;
          let delim = '';
          while (i < n && !/[\s;&|<>()]/.test(src[i])) {
            if (src[i] !== '"' && src[i] !== "'" && src[i] !== '\\') delim += src[i];
            i++;
          }
          if (delim) pending.push(delim);
          continue;
        } else {
          while (i < n && (src[i] === '<' || src[i] === '>' || src[i] === '&' || src[i] === '|') && !(src[i] === '|' && src[i - 1] !== '>')) i++;
        }
        dropNext = true;
      } else if (c === "'") {
        const e = src.indexOf("'", i + 1);
        w().text += src.slice(i + 1, e < 0 ? n : e);
        i = e < 0 ? n : e + 1;
      } else if (c === '"') {
        i++;
        const x = w();
        while (i < n && src[i] !== '"') {
          const d = src[i];
          if (d === '\\' && i + 1 < n) {
            x.text += src[i + 1];
            i += 2;
          } else if (d === '$' && src[i + 1] === '(') {
            i += 2;
            nested(')');
            x.text += '$(…)';
          } else if (d === '`') {
            i++;
            nested('`');
            x.text += '$(…)';
          } else {
            if (d === '$') x.dyn = true;
            x.text += d;
            i++;
          }
        }
        i++;
      } else if (c === '\\') {
        if (src[i + 1] === '\n') i += 2;
        else {
          w().text += src[i + 1] ?? '';
          i += 2;
        }
      } else if (c === '$' && src[i + 1] === '(') {
        if (src[i + 2] === '(') {
          const e = src.indexOf('))', i);
          w().dyn = true;
          w().text += '$((…))';
          i = e < 0 ? n : e + 2;
        } else {
          i += 2;
          nested(')');
          w().text += '$(…)';
        }
      } else if (c === '`') {
        i++;
        nested('`');
        w().text += '$(…)';
      } else if (c === '$' && src[i + 1] === '{') {
        const e = src.indexOf('}', i);
        w().dyn = true;
        w().text += src.slice(i, e < 0 ? n : e + 1);
        i = e < 0 ? n : e + 1;
      } else {
        const x = w();
        if (c === '$') x.dyn = true;
        x.text += c;
        i++;
      }
    }
    endStage();
  };
  level(null, 0);
  return { stages: all, tooDeep, tooLong };
}

/* ---------------- Reading one command ---------------- */

const KEYWORDS = new Set(['{', '}', '!', 'if', 'then', 'else', 'elif', 'do', 'while', 'until', 'time', 'fi', 'done', 'esac', 'function']);
const WRAPPERS_FLAGS: Record<string, string[]> = {
  env: [],
  sudo: ['-u', '-g', '-C', '-D', '-h', '-p', '-R', '-r', '-T', '-t', '-U'],
  doas: ['-u', '-C'],
  command: [],
  exec: [],
  builtin: [],
  nohup: [],
  setsid: [],
  caffeinate: [],
  nice: ['-n'],
  ionice: ['-c', '-n', '-p'],
  timeout: ['-s', '-k'],
  stdbuf: [],
  xargs: ['-I', '-n', '-P', '-L', '-d', '-E', '-s', '-a'],
  arch: [],
  unbuffer: [],
};
const ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
const RUNNERS = new Set(['uv', 'poetry', 'pipenv', 'pdm', 'rye', 'hatch']);
const RUNNER_VALUE_FLAGS = new Set(['--with', '--python', '-p', '--directory', '--project', '--with-requirements', '--env-file', '--extra', '-n', '--name', '--prefix']);

interface Program {
  word: Word;
  /** Lower-case file name without directory and `.exe`. */
  base: string;
  args: Word[];
  /** `NAME=value` words in front of the program (and after `env`). */
  assigns: string[];
}

function programOf(s: Stage): Program | undefined {
  const ws = s.words;
  let k = 0;
  const assigns: string[] = [];
  for (let guard = 0; guard < 8 && k < ws.length; guard++) {
    const t = ws[k].text;
    if (KEYWORDS.has(t)) k++;
    else if (ASSIGN.test(t) && !ws[k].subst) {
      assigns.push(t);
      k++;
    } else {
      const wb = path.basename(t).toLowerCase().replace(/\.exe$/, '');
      // `uv run python -c …`, `poetry run`, `npm exec --`, `bundle exec`: the program that follows is what runs.
      const sub = ws[k + 1]?.text;
      if (!ws[k].dyn && ((RUNNERS.has(wb) && sub === 'run') || (['npm', 'pnpm', 'yarn', 'bundle'].includes(wb) && sub === 'exec') || (wb === 'conda' && sub === 'run'))) {
        k += 2;
        while (k < ws.length && ws[k].text.startsWith('-') && ws[k].text.length > 1) k += ws[k].text === '--' ? 1 : RUNNER_VALUE_FLAGS.has(ws[k].text) ? 2 : 1;
        continue;
      }
      const takes = WRAPPERS_FLAGS[wb];
      if (!takes || ws[k].dyn) break;
      k++;
      if (wb === 'timeout') k++; // the duration
      while (k < ws.length) {
        const x = ws[k].text;
        if (ASSIGN.test(x) && wb === 'env') {
          assigns.push(x);
          k++;
        } else if (x.startsWith('-') && x.length > 1) {
          k += takes.includes(x) ? 2 : 1;
        } else break;
      }
    }
  }
  const word = ws[k];
  if (!word) return undefined;
  const base = word.dyn && !word.subst && (/^\$\{?\w+\}?$/.test(word.text) || /^[\w.-]+\$/.test(word.text)) ? '$' : path.basename(word.text).toLowerCase().replace(/\.exe$/, '');
  return { word, base: word.subst && word.text.startsWith('$(') ? '$(' : base, args: ws.slice(k + 1), assigns };
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'mksh', 'csh', 'tcsh', 'fish']);
const isPython = (b: string) => /^(?:python|pypy|pythonw)[\d.]*$/.test(b);
const NODES = new Set(['node', 'nodejs', 'bun', 'tsx', 'ts-node']);
const PERL_VALUE = 'MmIdDxXCFi';
const RUBY_VALUE = 'rIKCxFEW';

/** What a program is told to run: its code inline, a script file, or whatever arrives on its input. */
type Run = { kind: 'inline'; code?: string } | { kind: 'script'; script?: Word } | { kind: 'stdin' } | { kind: 'none' };

function shellRun(args: Word[]): Run {
  for (let k = 0; k < args.length; k++) {
    const t = args[k].text;
    if (t === '--') return args[k + 1] ? { kind: 'script', script: args[k + 1] } : { kind: 'stdin' };
    if (t === '-') return { kind: 'stdin' };
    if (t.startsWith('--')) {
      if (t === '--command') return { kind: 'inline', code: args[k + 1]?.text };
      if (t === '--rcfile' || t === '--init-file') k++;
      continue;
    }
    if (t.startsWith('-') || t.startsWith('+')) {
      if (/^-[A-Za-z]*c/.test(t)) {
        const code = args.slice(k + 1).find((x) => !x.text.startsWith('-'));
        return { kind: 'inline', code: code?.text };
      }
      if (/^-[A-Za-z]*s/.test(t)) return { kind: 'stdin' };
      if (/^[-+][A-Za-z]*[oO]$/.test(t)) k++;
      continue;
    }
    return { kind: 'script', script: args[k] };
  }
  return { kind: 'stdin' };
}

function pythonRun(args: Word[]): Run {
  for (let k = 0; k < args.length; k++) {
    const t = args[k].text;
    if (t === '-') return { kind: 'stdin' };
    if (/^(?:--version|-V|-VV|--help|-h)$/.test(t)) return { kind: 'none' };
    if (t.startsWith('--')) {
      if (t === '--check-hash-based-pycs') k++;
      continue;
    }
    if (t.startsWith('-')) {
      for (let j = 1; j < t.length; j++) {
        const ch = t[j];
        if (ch === 'c') return { kind: 'inline', code: t.slice(j + 1) || args[k + 1]?.text };
        if (ch === 'm') return { kind: 'script', script: args[k + 1] };
        if (ch === 'W' || ch === 'X') {
          if (j === t.length - 1) k++;
          break;
        }
      }
      continue;
    }
    return { kind: 'script', script: args[k] };
  }
  return { kind: 'stdin' };
}

/** perl and ruby: `-e` (also inside a bundle of flags such as -wle, -ne, -pe, -lane), `-Mstrict`, `-rsocket`. */
function scriptLangRun(args: Word[], values: string, lang: 'perl' | 'ruby'): Run {
  for (let k = 0; k < args.length; k++) {
    const t = args[k].text;
    if (t === '-') return { kind: 'stdin' };
    if (t.startsWith('--')) {
      if (/^--(?:eval|execute)$/.test(t)) return { kind: 'inline', code: args[k + 1]?.text };
      continue;
    }
    if (t.startsWith('-')) {
      for (let j = 1; j < t.length; j++) {
        const ch = t[j];
        if (ch === 'e' || (ch === 'E' && lang === 'perl')) return { kind: 'inline', code: t.slice(j + 1) || args[k + 1]?.text };
        if (values.includes(ch)) {
          if (j === 1 && t.length === 2) k++;
          break;
        }
      }
      continue;
    }
    return { kind: 'script', script: args[k] };
  }
  return { kind: 'stdin' };
}

/** node, bun, tsx, ts-node: `-e`, `--eval`, `-p`, `-pe`; a preloaded file (`-r`) is reported separately. */
function nodeRun(args: Word[]): { run: Run; preload?: string } {
  let preload: string | undefined;
  for (let k = 0; k < args.length; k++) {
    const t = args[k].text;
    if (t === '-') return { run: { kind: 'stdin' }, preload };
    if (/^(?:-e|-p|-pe|-ep|--eval|--print)$/.test(t)) return { run: { kind: 'inline', code: args[k + 1]?.text }, preload };
    if (/^--(?:eval|print)=/.test(t)) return { run: { kind: 'inline', code: t.split('=').slice(1).join('=') }, preload };
    if (/^(?:-r|--require|--import|--loader|--experimental-loader)$/.test(t)) {
      const v = args[k + 1]?.text ?? '';
      if (/^(?:[./~$]|[a-z]+:)/i.test(v)) preload = v;
      k++;
      continue;
    }
    if (/^--(?:require|import|loader|experimental-loader)=/.test(t)) {
      const v = t.split('=').slice(1).join('=');
      if (/^(?:[./~$]|[a-z]+:)/i.test(v)) preload = v;
      continue;
    }
    if (t.startsWith('-')) continue;
    return { run: { kind: 'script', script: args[k] }, preload };
  }
  return { run: { kind: 'stdin' }, preload };
}

/** First argument that is not an option. */
const positional = (args: Word[]): Word | undefined => args.find((a) => !a.text.startsWith('-'));

const FORMATTERS = 'black|ruff|isort|prettier|eslint|flake8|mypy|pyright|autopep8|yapf|gofmt|rustfmt|cargo|npm|npx|pnpm|yarn|git|make|pytest|jest|vitest|tsc|echo|ls|true|cat|dprint|biome|stylelint|rubocop|shfmt';
/** Programs started by name from inline code: formatters and the like are expected there. */
const BENIGN_SUBPROCESS = new RegExp(`(?:subprocess\\.\\w+|os\\.system|os\\.popen|child_process\\.\\w+|execSync|execFileSync|spawnSync|spawn|execFile|exec)\\s*\\(\\s*\\[?\\s*(["'\`])\\s*(?:\\S*[\\\\/])?(?:${FORMATTERS})\\b[^"'\`]{0,120}\\1`, 'g');
const EXEC_JS_PY = /\b(?:os\.(?:system|popen|exec\w*|spawn\w*)|subprocess\.\w+\s*\(|child_process|execSync|execFile\w*|spawn\w*|Runtime\.getRuntime|__import__|importlib|exec\s*\(|eval\s*\(|system\s*\(|popen\s*\(|Function\s*\(|new\s+Function)/;
const EXEC_PS = /\b(?:iex|invoke-expression|start-process|invoke-command|downloadstring|downloadfile)\b/i;
const DECODES = /b64decode|base64\.\w*decode|atob\s*\(|Buffer\.from\([^)]{0,200}base64|base64\s+(?:-d|-D|--decode)|FromBase64String|certutil[^\n]{0,40}-decode/;

/** Does inline code start programs, evaluate text, decode a payload or touch credential files? */
function execLike(code: string, lang: 'sh' | 'ps' | 'code'): boolean {
  const text = code.length > 4096 ? `${code.slice(0, 2048)}\n${code.slice(-2048)}` : code;
  if (CREDENTIAL_PATHS.some((re) => re.test(text)) || DECODES.test(text)) return true;
  if (lang === 'ps') return EXEC_PS.test(text) || EXEC_JS_PY.test(text);
  if (lang === 'sh') return false;
  return EXEC_JS_PY.test(text.replace(BENIGN_SUBPROCESS, ''));
}

const SHELL_INIT = new Set(['direnv', 'ssh-agent', 'pyenv', 'rbenv', 'nodenv', 'jenv', 'goenv', 'fnm', 'brew', 'conda', 'mamba', 'micromamba', 'mise', 'rtx', 'asdf', 'starship', 'zoxide', 'atuin', 'keychain', 'gpg-agent', 'opam', 'thefuck', 'fzf', 'oh-my-posh', 'pipenv', 'poetry', 'luarocks', 'cs', 'volta', 'nvm', 'register-python-argcomplete']);

const PATH_BUILDERS = new Set(['git', 'pwd', 'dirname', 'basename', 'realpath', 'readlink', 'which', 'echo', 'printf', 'cd']);
const hit = (what: string, execs = false): InlineHit => ({ what, execs });

const textOf = (code: string | undefined, args: Word[]): string => code ?? args.map((a) => a.text).join(' ');

function inlineFrom(prog: Program, stage: Stage, state: { decodedPipe: boolean }): InlineHit | undefined {
  const { base, args, word } = prog;
  const readsInput = (r: Run) => r.kind === 'stdin' && (stage.piped || stage.fed);
  const feeds = (name: string): InlineHit | undefined => {
    const how = stage.fed ? 'a script written in the command and fed to it' : state.decodedPipe ? 'a decoded payload piped into it' : 'output piped into it';
    return hit(`${how} (${name})`, state.decodedPipe);
  };
  const viaSubst = (a: Word[]): Word | undefined => a.find((x) => x.proc);

  if (base === '$' || base === '$(') {
    // `$(git rev-parse --show-toplevel)/scripts/x.sh` only builds a path; a bare variable or substitution picks the program itself.
    const path = word.subst && word.text !== '$(…)' && word.inner.every((p) => PATH_BUILDERS.has(p));
    return path ? undefined : hit('a program chosen at run time (a variable or command substitution)');
  }

  if (SHELLS.has(base) || base === 'busybox') {
    const a = base === 'busybox' ? args.slice(1) : args;
    const r = shellRun(a);
    if (r.kind === 'inline') {
      const code = r.code ?? '';
      const inner = analyse(code, 1);
      return hit(`a shell given its commands inline (${base === 'fish' ? 'fish' : 'sh'} -c)`, !!inner?.execs || execLike(code, 'sh'));
    }
    if (readsInput(r)) return hit(stage.piped && !stage.fed ? (state.decodedPipe ? 'an encoded payload piped into a shell (base64 -d)' : 'output piped into a shell') : 'a script written in the command and fed to a shell', state.decodedPipe);
    if (r.kind === 'script' && r.script && (r.script.proc || /^\/dev\/(?:stdin|fd\/)/.test(r.script.text))) return hit('a script generated on the fly and given to a shell', false);
    return undefined;
  }
  if (isPython(base)) {
    const r = pythonRun(args);
    if (r.kind === 'inline') return hit('Python code written inline (python -c)', execLike(textOf(r.code, args), 'code'));
    if (readsInput(r)) return feeds('python');
    if (r.kind === 'script' && r.script && viaSubst([r.script])) return hit('a script generated on the fly and given to Python');
    return undefined;
  }
  if (NODES.has(base)) {
    const { run, preload } = nodeRun(args);
    if (run.kind === 'inline') return hit('JavaScript written inline (node -e)', execLike(textOf(run.code, args), 'code'));
    if (readsInput(run)) return feeds('node');
    if (preload) return hit('code loaded into the program before it starts (node -r)', false);
    return undefined;
  }
  if (base === 'deno') {
    if (positional(args)?.text === 'eval') return hit('JavaScript written inline (deno eval)', execLike(textOf(undefined, args), 'code'));
    const sub = positional(args);
    if (sub?.text === 'run' && args.some((a) => /^(?:https?:|data:|npm:|jsr:)|^-$/.test(a.text))) return hit('JavaScript fetched or piped in when it runs (deno run)', false);
    return undefined;
  }
  if (base === 'perl' || base === 'ruby') {
    const r = scriptLangRun(args, base === 'perl' ? PERL_VALUE : RUBY_VALUE, base);
    if (r.kind === 'inline') return hit('a script written inline (-e)', execLike(textOf(r.code, args), 'code') || /\b(?:system|exec|qx|popen|spawn|open)\b|`/.test(r.code ?? ''));
    if (readsInput(r)) return feeds(base);
    return undefined;
  }
  if (base === 'php') {
    if (args.some((a) => /^-[rRBE]$/.test(a.text))) return hit('PHP written inline (php -r)', execLike(textOf(undefined, args), 'code') || /\b(?:system|exec|shell_exec|passthru|popen|proc_open)\b/.test(textOf(undefined, args)));
    return stage.piped && !positional(args) ? feeds('php') : undefined;
  }
  if (base === 'lua' || base === 'luajit' || base === 'rscript' || base === 'julia' || base === 'groovy' || base === 'tclsh' || base === 'expect') {
    const flag = base === 'expect' ? /^-c$/ : /^(?:-e|-E|--eval)$/;
    if (args.some((a) => flag.test(a.text))) return hit(`a script written inline (${base} -e)`, /\b(?:os\.execute|io\.popen|system|run|execute|exec)\b/.test(textOf(undefined, args)));
    return undefined;
  }
  if (base === 'osascript') {
    if (args.some((a) => a.text === '-e')) return hit('an AppleScript written inline (osascript -e)', /do shell script/i.test(textOf(undefined, args)));
    return undefined;
  }
  if (base === 'awk' || base === 'gawk' || base === 'mawk' || base === 'nawk') {
    return /\bsystem\s*\(|\|\s*getline|"\s*\|/.test(textOf(undefined, args)) ? hit('an awk program that starts other programs', true) : undefined;
  }
  if (base === 'powershell' || base === 'pwsh') {
    for (let k = 0; k < args.length; k++) {
      const t = args[k].text;
      if (!/^[-/]/.test(t)) continue;
      const name = t.slice(1).toLowerCase();
      if (name === 'file' || name === 'f') return undefined;
      if (name && ('command'.startsWith(name) || 'encodedcommand'.startsWith(name) || name === 'ec')) {
        return hit('PowerShell given a command inline', execLike(args.slice(k + 1).map((x) => x.text).join(' '), 'ps'));
      }
    }
    return stage.piped || stage.fed ? feeds('powershell') : undefined;
  }
  if (base === 'cmd') {
    return args.some((a) => /^\/[ckr]$/i.test(a.text)) ? hit('a command prompt given commands inline (cmd /c)', false) : undefined;
  }
  if (base === 'eval') {
    const first = args[0];
    // `eval "$(direnv export bash)"`: the usual way tools set up a shell is not a payload.
    if (first && first.subst && !first.decodes && !first.fetches && args.length === 1 && first.inner.length && first.inner.every((p) => SHELL_INIT.has(p))) return undefined;
    return hit('eval', true);
  }
  if (base === 'source' || base === '.') {
    const t = args[0];
    if (t && (t.proc || /^\/dev\/(?:stdin|fd\/)/.test(t.text))) return hit('a script generated on the fly and run by the shell', false);
    return undefined;
  }
  if (base === 'npx' || base === 'bunx' || base === 'npm' || base === 'pnpm' || base === 'yarn') {
    // `npx -c "…"` runs its argument as a shell command.
    const exec = base === 'npm' || base === 'pnpm' || base === 'yarn' ? args[0]?.text === 'exec' || args[0]?.text === 'x' : true;
    return exec && args.some((a) => /^(?:-c|--call)$/.test(a.text) || a.text.startsWith('--call=')) ? hit('a shell command written inline (npx -c)', false) : undefined;
  }
  if ((base === 'docker' || base === 'podman') && args[0]?.text === 'run') {
    const joined = args.map((a) => a.text).join(' ');
    if (/--privileged\b|--pid[= ]host\b|docker\.sock|(?:^|\s)(?:-v|--volume)[= ]\/:/.test(joined)) return hit('a container started with full access to your machine (docker run --privileged)', true);
    return undefined;
  }
  if (base === 'find') {
    const k = args.findIndex((a) => /^-(?:exec|execdir|ok|okdir)$/.test(a.text));
    if (k >= 0) {
      const rest: Stage = { words: args.slice(k + 1), piped: false, fed: false };
      const p = programOf(rest);
      return p ? inlineFrom(p, rest, { decodedPipe: false }) : undefined;
    }
    return undefined;
  }
  return undefined;
}

/** Environment variables in front of a command that load code into the program. */
function envLoads(assigns: string[]): InlineHit | undefined {
  for (const a of assigns) {
    const [k, ...rest] = a.split('=');
    const v = rest.join('=');
    if (k === 'NODE_OPTIONS' && /(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)(?:\s|=)/.test(v)) return hit('code loaded into node before the program starts (NODE_OPTIONS)', false);
    if (/^(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP)$/.test(k) && v) return hit(`code loaded before the program starts (${k})`, false);
    if ((k === 'PERL5OPT' || k === 'RUBYOPT') && /(?:^|\s)-[rM]/.test(v)) return hit(`code loaded before the program starts (${k})`, false);
  }
  return undefined;
}

const ORDER = (h: InlineHit) => (h.execs ? 1 : 0);

function analyse(cmd: string, depth: number): InlineHit | undefined {
  if (depth > 3) return hit('a command nested too deeply to read', false);
  const { stages, tooDeep, tooLong } = parseShell(cmd);
  let best: InlineHit | undefined;
  const take = (h: InlineHit | undefined) => {
    if (h && (!best || ORDER(h) > ORDER(best))) best = h;
  };
  let decodedPipe = false;
  for (const st of stages) {
    if (!st.piped) decodedPipe = false;
    const prog = programOf(st);
    if (!prog) continue;
    take(envLoads(prog.assigns));
    take(inlineFrom(prog, st, { decodedPipe }));
    // A decoded payload given straight to the shell as a command: `sh -c "$(… | base64 -d)"`, `eval $(… | base64 -d)`.
    if (prog.args.some((a) => a.decodes) && (SHELLS.has(prog.base) || prog.base === 'eval' || prog.base === 'source' || prog.base === '.')) take(hit('an encoded payload (base64 -d) run as code', true));
    if (decoderStage(st)) decodedPipe = true;
  }
  if (tooDeep) take(hit('a command nested too deeply to read', false));
  if (tooLong) take(hit('a command too long to read in full', false));
  return best;
}

/**
 * Does this command line run code that is written on the command line itself (so it cannot be reviewed as a
 * file)? And does that code start other programs, evaluate text, decode a payload or touch credential files?
 */
export function inlineCode(cmd: string): InlineHit | undefined {
  return analyse(commandWindow(cmd), 0);
}

/** Same check for a program and its arguments given as separate strings (an MCP server entry). */
export function inlineCodeArgv(command: string, args: string[]): InlineHit | undefined {
  const w = (t: string): Word => ({ ...newWord(), text: t, dyn: /\$/.test(t) });
  const stage: Stage = { words: [w(command), ...args.slice(0, MAX_WORDS).map(w)], piped: false, fed: false };
  const prog = programOf(stage);
  return prog ? envLoads(prog.assigns) ?? inlineFrom(prog, stage, { decodedPipe: false }) : undefined;
}
