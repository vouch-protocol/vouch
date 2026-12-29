"""List the params members each robotics JSON facade reads, and check that
each facade refuses every other member.

Every facade in core/vouch-core/src/robotics_json.rs that parses a
`params_json` must call `known_params(&p, "<name>", &[...])` right after
the parse, and that list must hold every member the facade reads from its
params, directly or through a helper in the same file. A misspelt member then
stops the call instead of being skipped.

Usage:
    python3 scripts/check_robotics_params.py core/vouch-core/src/robotics_json.rs
        prints every facade whose list is missing or short, and exits 1 if any.
    python3 scripts/check_robotics_params.py --write core/vouch-core/src/robotics_json.rs
        adds or rewrites the lists in place (run cargo fmt after).
"""

import re
import sys
from typing import Dict, List, Optional, Set, Tuple

# Members every params facade accepts: the clock the vector runners add.
ALWAYS = ("now",)
# Facades whose params object arrives under another name; each must call
# known_params itself (the scan does not list their members).
NAMED = ("verify_access_grant", "check_conformance")
# Helpers that take a builder's params but are not facades: signed_both takes
# the signer members (the ML-DSA key pair, postQuantum) out of the params and
# hands the rest to the builder's Ed25519 part, `<facade>_ed25519`, which the
# scan checks under the facade's name.
HELPERS = ("signed_both",)
ED25519_PART = "_ed25519"
# Members a facade reads through a closure the scan does not follow.
EXTRA = {"verify_validity_witness": {"maxEpochGap", "seenEpoch"}}

#: Members a facade reads through a helper the scan cannot follow, by facade:
#: the members, and the reads the scan then reports that they account for.
#: hybrid::record_signer reads the two ML-DSA key members and postQuantum;
#: root_of_trust::post_quantum_of reads requirePostQuantum and mldsaKeys.
FOLLOWED = {
    "build_robot_identity": (
        {"mldsaPublicKey", "mldsaSecretKey", "postQuantum"},
        ("crate::hybrid::record_signer(&p, true)",),
    ),
    "verify_robot_identity_chain": (
        {"mldsaKeys", "requirePostQuantum"},
        ("crate::root_of_trust::post_quantum_of(&p)",),
    ),
}


def strip_strings(s: str) -> str:
    """Blank out string and char literals so braces inside them are ignored."""
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "/" and s.startswith("//", i):
            j = s.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            out.append('"' + " " * (j - i - 1) + '"')
            i = j + 1
            continue
        if c == "'" and i + 2 < n and (s[i + 2] == "'" or (s[i + 1] == "\\" and s[i + 3] == "'")):
            k = 3 if s[i + 2] == "'" else 4
            out.append(" " * k)
            i += k
            continue
        out.append(c)
        i += 1
    return "".join(out)


class Fn:
    def __init__(
        self,
        name: str,
        qual: str,
        params: List[Tuple[str, str]],
        body: str,
        start: int,
        bstart: int,
    ):
        self.name = name
        self.qual = qual  # "Type::name" for impl methods, else name
        self.params = params
        self.body = body
        self.start = start
        self.bstart = bstart


def split_args(s: str) -> List[str]:
    args, depth, cur, i = [], 0, [], 0
    while i < len(s):
        c = s[i]
        if c == '"':
            j = i + 1
            while j < len(s) and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            cur.append(s[i : j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if "".join(cur).strip():
        args.append("".join(cur).strip())
    return args


def parse_fns(src: str) -> List[Fn]:
    blank = strip_strings(src)
    fns = []
    impl_stack: List[Tuple[str, int, int]] = []
    for m in re.finditer(r"\bimpl(?:<[^>]*>)?\s+(\w+)[^{;]*\{", blank):
        # find impl end
        depth, j = 1, m.end()
        while depth and j < len(blank):
            if blank[j] == "{":
                depth += 1
            elif blank[j] == "}":
                depth -= 1
            j += 1
        impl_stack.append((m.group(1), m.start(), j))
    for m in re.finditer(r"\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(", blank):
        name = m.group(1)
        # params
        depth, j = 1, m.end()
        while depth:
            if blank[j] == "(":
                depth += 1
            elif blank[j] == ")":
                depth -= 1
            j += 1
        raw_params = src[m.end() : j - 1]
        params = []
        for a in split_args(raw_params):
            if ":" in a:
                pn, t = a.split(":", 1)
                params.append((pn.strip(), t.strip()))
            elif a.endswith("self"):
                params.append((a, "Self"))
        k = blank.find("{", j)
        head = re.sub(r"\[[^\]]*\]", "", blank[j:k])
        if ";" in head:
            continue
        depth, e = 1, k + 1
        while depth:
            if blank[e] == "{":
                depth += 1
            elif blank[e] == "}":
                depth -= 1
            e += 1
        qual = name
        for t, s0, s1 in impl_stack:
            if s0 < m.start() < s1:
                qual = t + "::" + name
        fns.append(Fn(name, qual, params, src[k:e], m.start(), k))
    return fns


LIT = re.compile(r'^"((?:[^"\\]|\\.)*)"$')


class Scanner:
    def __init__(self, src: str):
        self.fns = parse_fns(src)
        self.by_qual: Dict[str, Fn] = {}
        for f in self.fns:
            self.by_qual.setdefault(f.qual, f)
        self.memo: Dict[Tuple[str, int], Tuple[Set[str], Set[int], List[str]]] = {}

    def reads(self, f: Fn, var: str) -> Tuple[Set[str], Set[int], List[str]]:
        """Members `f` reads from `var`: (literal keys, indexes of its own
        params used as keys, uses that cannot be followed)."""
        keys: Set[str] = set()
        idx: Set[int] = set()
        odd: List[str] = []
        pnames = [p for p, _ in f.params]
        body = f.body
        pat = re.compile(r"(?<![\w.])&?" + re.escape(var) + r"\b(?!_)")
        for m in pat.finditer(body):
            s, e = m.start(), m.end()
            # skip the binding itself: `let p = ...` / `let mut p`
            pre = body[max(0, s - 12) : s]
            if re.search(r"let\s+(mut\s+)?$", pre):
                continue
            if re.search(r"let\s+_\s*=\s*\(?[\w, ]*$", body[max(0, s - 20) : s]):
                continue
            after = body[e:]
            # p.get("k") / p["k"]
            g = re.match(r'\s*\.get\(\s*("(?:[^"\\]|\\.)*")\s*\)', after) or re.match(
                r'\s*\[\s*("(?:[^"\\]|\\.)*")\s*\]', after
            )
            if g:
                keys.add(LIT.match(g.group(1)).group(1))
                continue
            g = re.match(r"\s*\.get\(\s*(\w+)\s*\)", after) or re.match(
                r"\s*\[\s*(\w+)\s*\]", after
            )
            if g and g.group(1) in pnames:
                idx.add(pnames.index(g.group(1)))
                continue
            # call argument: find enclosing call
            call = self.enclosing_call(body, s)
            if call is None:
                odd.append(body[max(0, s - 30) : e + 30].replace("\n", " "))
                continue
            callee, args, pos = call
            if callee == "known_params":
                continue
            target = self.resolve(callee, f)
            if target is None:
                odd.append(callee + "(" + ", ".join(args) + ")")
                continue
            tf, shift = target
            tpos = pos + shift
            if tpos >= len(tf.params):
                odd.append(callee)
                continue
            tvar = tf.params[tpos][0]
            k2, i2, o2 = self.reads_memo(tf, tvar, tpos)
            keys |= k2
            odd += o2
            for ii in i2:
                ai = ii - shift
                if 0 <= ai < len(args):
                    lm = LIT.match(args[ai])
                    if lm:
                        keys.add(lm.group(1))
                    elif args[ai] in pnames:
                        idx.add(pnames.index(args[ai]))
                    else:
                        odd.append(callee + " key " + args[ai])
        return keys, idx, odd

    def reads_memo(self, f: Fn, var: str, pos: int):
        key = (f.qual, pos)
        if key not in self.memo:
            self.memo[key] = (set(), set(), [])  # recursion guard
            self.memo[key] = self.reads(f, var)
        return self.memo[key]

    def resolve(self, callee: str, caller: Fn) -> Optional[Tuple[Fn, int]]:
        if callee.startswith("Self::") and "::" in caller.qual:
            callee = caller.qual.split("::")[0] + "::" + callee[6:]
        if callee in self.by_qual:
            f = self.by_qual[callee]
            shift = 1 if f.params and f.params[0][0] in ("&self", "self", "&mut self") else 0
            return f, shift
        return None

    @staticmethod
    def enclosing_call(body: str, s: int) -> Optional[Tuple[str, List[str], int]]:
        blank = strip_strings(body)
        depth = 0
        j = s - 1
        while j >= 0:
            c = blank[j]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    if c != "(":
                        return None
                    break
                depth -= 1
            elif c == ";" and depth == 0:
                return None
            j -= 1
        if j < 0:
            return None
        m = re.search(r"([\w:]+)\s*(?:::<[^>]*>)?\s*$", body[:j])
        if not m:
            return None
        callee = m.group(1)
        depth, e = 1, j + 1
        while depth:
            if blank[e] in "([{":
                depth += 1
            elif blank[e] in ")]}":
                depth -= 1
            e += 1
        args = split_args(body[j + 1 : e - 1])
        # which argument holds position s
        pos = 0
        depth = 0
        for k in range(j + 1, s):
            c = blank[k]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                pos += 1
        return callee, args, pos


PARSE = re.compile(
    r"let\s+(?:mut\s+)?(\w+)(?:\s*:\s*Value)?\s*=\s*(parse|parse_long_with)\(\s*params_json\b[^;]*;"
)
KNOWN = re.compile(
    r"\n\s*known_params\(\s*&(\w+)\s*,\s*\"(\w+)\"\s*,\s*&\[(.*?)\]\s*,?\s*\)\?;", re.S
)


def facades(src: str):
    sc = Scanner(src)
    out = []
    for f in sc.fns:
        if f.qual != f.name or not any(p == "params_json" for p, _ in f.params):
            continue
        if f.name in HELPERS:
            continue
        if f.name.endswith(ED25519_PART):
            f.name = f.name[: -len(ED25519_PART)]
        m = PARSE.search(f.body)
        if not m:
            continue
        var = m.group(1)
        keys, idx, odd = sc.reads(f, var)
        if f.name in EXTRA:
            keys = keys | EXTRA[f.name]
            odd = [o for o in odd if not o.startswith("present key k")]
        if f.name in FOLLOWED:
            members, notes = FOLLOWED[f.name]
            keys = keys | members
            odd = [o for o in odd if o not in notes]
        k = KNOWN.search(f.body)
        listed = None
        if k:
            listed = set(re.findall(r'"([^"]+)"', k.group(3)))
        out.append((f, var, m, keys, odd, k, listed))
    return out


def main(argv: List[str]) -> int:
    write = "--write" in argv
    path = [a for a in argv[1:] if not a.startswith("--")][0]
    src = open(path).read()
    bad = 0
    edits = []
    for f, var, m, keys, odd, k, listed in facades(src):
        want = sorted(keys | set(ALWAYS), key=lambda x: (x == "now", x))
        if odd:
            print(f"{f.name}: cannot follow: {odd}")
            bad += 1
        if listed is None or not (keys <= listed):
            missing = sorted(keys - (listed or set()))
            print(
                f"{f.name}: known_params {'missing' if listed is None else 'short ' + str(missing)}"
            )
            bad += 1
            if write:
                lst = ", ".join('"' + x + '"' for x in want)
                line = f'\n    known_params(&{var}, "{f.name}", &[{lst}])?;'
                if k:
                    a, b = f.bstart + k.start(), f.bstart + k.end()
                    edits.append((a, b, line))
                else:
                    pos = f.bstart + m.end()
                    edits.append((pos, pos, line))
    for f in parse_fns(src):
        if f.name in NAMED and "known_params(" not in f.body:
            print(f"{f.name}: known_params missing")
            bad += 1
    if write:
        for a, b, line in sorted(edits, reverse=True):
            src = src[:a] + line + src[b:]
        open(path, "w").write(src)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
