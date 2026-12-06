import React from 'react';

/**
 * A small syntax highlighter for the code shown on the site, with editor-style
 * colours. It covers the languages the site shows (Python, shell, JSON,
 * TypeScript and JavaScript, Go, Rust, TOML and YAML) and leaves anything else
 * as plain text. The colours live in globals.css under `.tok-*`, so every code
 * block on the site looks the same.
 *
 * Copy buttons copy the raw code, never this output.
 */

type Kind =
  | 'comment'
  | 'string'
  | 'number'
  | 'keyword'
  | 'builtin'
  | 'function'
  | 'property'
  | 'variable'
  | 'flag'
  | 'command'
  | 'decorator'
  | 'constant'
  | 'punct';

interface Rule {
  kind: Kind | ((match: RegExpExecArray, source: string) => Kind | null);
  re: RegExp;
}

const PY_KEYWORDS =
  'and|as|assert|async|await|break|class|continue|def|del|elif|else|except|finally|for|from|global|if|import|in|is|lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield|match|case';
const PY_BUILTINS =
  'print|len|range|dict|list|set|tuple|str|int|float|bool|bytes|open|isinstance|sorted|enumerate|zip|map|filter|any|all|min|max|sum|type|super|self|cls';
const JS_KEYWORDS =
  'const|let|var|function|return|if|else|for|while|do|break|continue|new|class|extends|import|from|export|default|async|await|try|catch|finally|throw|typeof|instanceof|in|of|switch|case|interface|type|implements|as|void|yield|static|public|private|protected|readonly|enum';
const GO_KEYWORDS =
  'package|import|func|return|if|else|for|range|var|const|type|struct|interface|map|chan|go|defer|select|switch|case|default|break|continue|nil|err';
const RUST_KEYWORDS =
  'fn|let|mut|pub|use|mod|struct|enum|impl|trait|for|in|if|else|match|return|loop|while|as|ref|crate|self|Self|super|where|async|await|move|const|static|unsafe|dyn';

const word = (list: string) => new RegExp(`\\b(?:${list})\\b`, 'y');

const STRINGS_DQ = /"(?:[^"\\\n]|\\.)*"/y;
const STRINGS_SQ = /'(?:[^'\\\n]|\\.)*'/y;
const NUMBER = /\b\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?\b/y;
const FUNC_CALL = /\b[A-Za-z_][A-Za-z0-9_]*(?=\s*\()/y;
const CONSTANTS = /\b(?:True|False|None|true|false|null|undefined)\b/y;

const RULES: Record<string, Rule[]> = {
  python: [
    { kind: 'string', re: /(?:[rbfu]|rb|br|fr|rf)?"""[\s\S]*?"""/iy },
    { kind: 'string', re: /(?:[rbfu]|rb|br|fr|rf)?'''[\s\S]*?'''/iy },
    { kind: 'comment', re: /#.*/y },
    { kind: 'string', re: /(?:[rbfu]|rb|br|fr|rf)?"(?:[^"\\\n]|\\.)*"/iy },
    { kind: 'string', re: /(?:[rbfu]|rb|br|fr|rf)?'(?:[^'\\\n]|\\.)*'/iy },
    { kind: 'decorator', re: /@[A-Za-z_][\w.]*/y },
    { kind: 'constant', re: CONSTANTS },
    { kind: 'keyword', re: word(PY_KEYWORDS) },
    { kind: 'builtin', re: word(PY_BUILTINS) },
    { kind: 'function', re: FUNC_CALL },
    { kind: 'number', re: NUMBER },
  ],
  shell: [
    { kind: 'comment', re: /(?:^|(?<=\s))#.*/y },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'string', re: STRINGS_SQ },
    { kind: 'variable', re: /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\(/y },
    { kind: 'flag', re: /(?<=\s)--?[A-Za-z][\w-]*/y },
    { kind: 'keyword', re: word('if|then|else|elif|fi|for|in|do|done|while|case|esac|export|function|exit|echo|cd|set') },
    {
      // The first word of a command: at the start of a line, or after a pipe,
      // && or ;, possibly after VAR=value assignments.
      kind: (m, src) => {
        if (src[m.index + m[0].length] === '=') return 'variable';
        const before = src.slice(0, m.index).replace(/[A-Za-z_][A-Za-z0-9_]*=\S*\s+$/, '');
        return /(?:^|\n|\||&&|;|\$\()\s*$/.test(before) ? 'command' : null;
      },
      re: /[A-Za-z_./][\w./-]*/y,
    },
    { kind: 'number', re: NUMBER },
  ],
  json: [
    { kind: 'property', re: /"(?:[^"\\\n]|\\.)*"(?=\s*:)/y },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'constant', re: /\b(?:true|false|null)\b/y },
    { kind: 'number', re: /-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/y },
  ],
  js: [
    { kind: 'comment', re: /\/\/.*|\/\*[\s\S]*?\*\//y },
    { kind: 'string', re: /`(?:[^`\\]|\\.)*`/y },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'string', re: STRINGS_SQ },
    { kind: 'constant', re: CONSTANTS },
    { kind: 'keyword', re: word(JS_KEYWORDS) },
    { kind: 'builtin', re: /\b[A-Z][A-Za-z0-9_]*\b/y },
    { kind: 'function', re: FUNC_CALL },
    { kind: 'number', re: NUMBER },
  ],
  go: [
    { kind: 'comment', re: /\/\/.*|\/\*[\s\S]*?\*\//y },
    { kind: 'string', re: /`[^`]*`/y },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'constant', re: /\b(?:true|false|nil|iota)\b/y },
    { kind: 'keyword', re: word(GO_KEYWORDS) },
    { kind: 'builtin', re: word('string|int|int64|uint8|byte|bool|error|float64|any|make|len|append|new|panic') },
    { kind: 'function', re: FUNC_CALL },
    { kind: 'number', re: NUMBER },
  ],
  rust: [
    { kind: 'comment', re: /\/\/.*|\/\*[\s\S]*?\*\//y },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'constant', re: /\b(?:true|false|None|Some|Ok|Err)\b/y },
    { kind: 'keyword', re: word(RUST_KEYWORDS) },
    { kind: 'decorator', re: /#!?\[[^\]]*\]/y },
    { kind: 'builtin', re: /\b[A-Z][A-Za-z0-9_]*\b/y },
    { kind: 'function', re: /\b[a-z_][a-z0-9_]*!?(?=\s*\()/y },
    { kind: 'number', re: NUMBER },
  ],
  toml: [
    { kind: 'comment', re: /#.*/y },
    { kind: 'keyword', re: /^\s*\[[^\]\n]*\]/my },
    { kind: 'property', re: /^\s*[A-Za-z0-9_.-]+(?=\s*[=:])/my },
    { kind: 'string', re: STRINGS_DQ },
    { kind: 'string', re: STRINGS_SQ },
    { kind: 'constant', re: /\b(?:true|false|null)\b/y },
    { kind: 'number', re: NUMBER },
  ],
};

const ALIASES: Record<string, string> = {
  python: 'python',
  py: 'python',
  bash: 'shell',
  sh: 'shell',
  shell: 'shell',
  zsh: 'shell',
  console: 'shell',
  install: 'shell',
  powershell: 'shell',
  pwsh: 'shell',
  ps1: 'shell',
  json: 'json',
  jsonc: 'json',
  js: 'js',
  javascript: 'js',
  ts: 'js',
  typescript: 'js',
  tsx: 'js',
  jsx: 'js',
  mjs: 'js',
  go: 'go',
  golang: 'go',
  rust: 'rust',
  rs: 'rust',
  toml: 'toml',
  yaml: 'toml',
  yml: 'toml',
};

/** Pick a language when the block does not name one. */
function guess(code: string): string | null {
  const t = code.trimStart();
  if (/^[{[]/.test(t)) return 'json';
  if (/^(?:from \S+ import|import \w|def |class \w|async def |@\w)/m.test(t)) return 'python';
  if (/^(?:package \w|func \w)/m.test(t)) return 'go';
  if (/^(?:use \w+::|fn \w|let mut )/m.test(t)) return 'rust';
  if (/^(?:import .* from |const |let |export |await )/m.test(t)) return 'js';
  if (/^(?:\$ |#!|vouch |pip |npm |npx |curl |cargo |go |docker |git |cd |export |echo )/m.test(t)) return 'shell';
  return null;
}

export function resolveLanguage(language?: string, code = ''): string | null {
  const named = language ? ALIASES[language.toLowerCase()] : undefined;
  return named ?? guess(code);
}

/** Split code into coloured spans. Unknown languages come back as plain text. */
export function highlight(code: string, language?: string): React.ReactNode {
  const lang = resolveLanguage(language, code);
  const rules = lang ? RULES[lang] : undefined;
  if (!rules) return code;

  const out: React.ReactNode[] = [];
  let plain = '';
  let i = 0;
  let key = 0;
  const flush = () => {
    if (plain) {
      out.push(plain);
      plain = '';
    }
  };
  outer: while (i < code.length) {
    for (const rule of rules) {
      rule.re.lastIndex = i;
      const m = rule.re.exec(code);
      if (!m || m.index !== i || m[0].length === 0) continue;
      const kind = typeof rule.kind === 'function' ? rule.kind(m, code) : rule.kind;
      if (!kind) continue;
      flush();
      out.push(
        <span key={key++} className={`tok-${kind}`}>
          {m[0]}
        </span>
      );
      i += m[0].length;
      continue outer;
    }
    // No rule matched here: take one character, or a whole word so a rule
    // never starts in the middle of an identifier.
    const w = /[A-Za-z0-9_]+/y;
    w.lastIndex = i;
    const wm = w.exec(code);
    const step = wm && wm.index === i ? wm[0].length : 1;
    plain += code.slice(i, i + step);
    i += step;
  }
  flush();
  return out;
}
