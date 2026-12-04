"""
Generate the trusted-roots-list vector (test-vectors/trusted-roots-list/vector.json).

A verifier that is given no trusted roots uses VOUCH_TRUSTED_ROOTS when it is
set (even to nothing), else the list saved with `vouch trust`
(~/.vouch/trusted_roots). Each case is the variable's value (null: not set)
and the saved file's text (null: no usable file), and the roots the Python
reference vouch.trusted_roots.default_roots gives (null: none). The host reads
the variable and the file; turning their text into roots is shared.

Run from the repository root:

    PYTHONPATH=. python test-vectors/trusted-roots-list/generate.py
"""

import json
import os
import sys
from pathlib import Path
from unittest import mock

OUT = Path(__file__).resolve().parent / "vector.json"

CASES = [
    ("nothing set", None, None),
    ("saved list", None, "example.com\ndid:web:other.example\n"),
    ("saved list with comments and blanks", None, "# my roots\n\n  example.com  \n#x.example\n"),
    ("saved list keeps each root once", None, "example.com\ndid:web:example.com\nexample.com\n"),
    (
        "saved list skips lines that are not roots",
        None,
        "example.com.\nhttps://x.example\nok.example\n",
    ),
    ("saved list with Windows line ends", None, "a.example\r\nb.example\r\n"),
    ("saved list with old Mac line ends", None, "a.example\rb.example"),
    ("saved list with Unicode line breaks", None, "a.example b.example\x1cc.example\x85d.example"),
    ("saved list with a port", None, "example.com:8443\n"),
    (
        "saved list of did:key and did:webvh",
        None,
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\n"
        "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com\n",
    ),
    ("saved list with tabs and information separators", None, "\texample.com\x1f\n"),
    ("variable wins over the saved list", "env.example", "saved.example"),
    ("variable set to nothing wins over the saved list", "", "saved.example"),
    ("variable with commas", "a.example,b.example, c.example", None),
    ("variable with commas and lines", "a.example,\nb.example", None),
    ("variable with only refused roots", "127.0.0.1,https://x.example", "saved.example"),
    ("empty saved list", None, ""),
]


def default_roots(env, saved):
    from vouch import trusted_roots

    parsed = ([] if saved is None else trusted_roots._parse_lines(saved), None)
    environ = {k: v for k, v in os.environ.items() if k != trusted_roots.ENV_VAR}
    if env is not None:
        environ[trusted_roots.ENV_VAR] = env
    with (
        mock.patch.dict(os.environ, environ, clear=True),
        mock.patch.object(trusted_roots, "_read_saved", lambda: parsed),
    ):
        return trusted_roots.default_roots()


def main() -> None:
    cases = [
        {"name": name, "env": env, "saved": saved, "roots": default_roots(env, saved)}
        for name, env, saved in CASES
    ]
    vector = {
        "description": (
            "The trusted roots a verifier uses when the caller names none: VOUCH_TRUSTED_ROOTS "
            "(env; commas and line breaks separate roots) when it is set, even to nothing, else "
            "the saved list (saved; one root per line, '#' comments and blank lines skipped, "
            "lines that are not a DID or domain ignored, each root once). roots is null when "
            "neither names any root. Line breaks and surrounding spaces are Python's "
            "str.splitlines and str.strip."
        ),
        "version": "1.0",
        "cases": cases,
    }
    OUT.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    main()
