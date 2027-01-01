"""Write vector.json: how `AgentIdentity.load()` finds, opens and refuses a
saved identity, as the Python reference does it.

    PYTHONPATH=. python test-vectors/saved-identity/generate.py            # write it
    PYTHONPATH=. python test-vectors/saved-identity/generate.py --check    # is it up to date?

The saved files are made once and kept in the vector, so a run makes no new
keys. A scenario runs in a new folder that stands for HOME.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTOR = HERE / "vector.json"
PASSPHRASE = "correct horse battery staple"
HOME = "{HOME}"


def _bases() -> dict:
    """The saved files, made with the reference's own writer. They are kept
    from the last run; ``--new-keys`` makes them again."""
    if VECTOR.exists() and "--new-keys" not in sys.argv:
        return json.loads(VECTOR.read_text(encoding="utf-8"))["bases"]
    from vouch.keys import KeyManager, generate_identity
    from vouch.keys.keyfile import dumps, from_key_pair
    from vouch.keys.source import private_jwk_to_multikey

    bases = {}
    with tempfile.TemporaryDirectory() as folder:
        km = KeyManager(folder)
        for name, password, pq in (
            ("alpha", None, True),
            ("beta", None, False),
            ("locked", PASSPHRASE, True),
        ):
            pair = generate_identity(post_quantum=pq)
            km.save_identity(pair, password=password)
            path = Path(km._get_filename(pair.did))
            bases[name] = {
                "did": pair.did,
                "name": path.name,
                "text": path.read_text(encoding="utf-8"),
                "privateJwk": pair.private_key_jwk,
                "multikey": private_jwk_to_multikey(pair.private_key_jwk),
                "keyFile": dumps(from_key_pair(pair)),
                "mldsa": pq,
            }
    web = generate_identity(domain="agent.example", post_quantum=False)
    bases["web"] = {"did": web.did, "keyFile": dumps(from_key_pair(web, web.did))}
    return bases


def scenarios(bases: dict) -> list:
    a, b, lock = bases["alpha"], bases["beta"], bases["locked"]

    def saved(*names, mode=0o600, **changes):
        out = []
        for n in names:
            base = bases[n]
            out.append(
                {"path": ".vouch/keys/" + base["name"], "text": base["text"], "mode": mode}
                | changes
            )
        return out

    def key_file(text, mode=0o600):
        return [{"path": "key.json", "text": text, "mode": mode}]

    altered = json.loads(lock["text"])
    cipher = altered["cipher"]["ciphertext"]
    altered["cipher"]["ciphertext"] = ("A" if cipher[0] != "A" else "B") + cipher[1:]
    other_name = ".vouch/keys/" + b["name"]

    s = []

    def add(name, files=(), env=None, did=None):
        s.append({"name": name, "files": list(files), "env": env or {}, "did": did})

    add("nothing saved")
    add("one saved identity, with its post-quantum key", saved("alpha"))
    add("one saved identity without a post-quantum key", saved("beta"))
    add("locked, no passphrase", saved("locked"))
    add("locked, empty passphrase", saved("locked"), {"VOUCH_KEY_PASSPHRASE": ""})
    add("locked, wrong passphrase", saved("locked"), {"VOUCH_KEY_PASSPHRASE": "wrong"})
    add("locked, the passphrase", saved("locked"), {"VOUCH_KEY_PASSPHRASE": PASSPHRASE})
    add("several saved, none chosen", saved("alpha", "beta"))
    add("several saved, VOUCH_DID chooses", saved("alpha", "beta"), {"VOUCH_DID": b["did"]})
    add("several saved, did chooses", saved("alpha", "beta"), did=b["did"])
    add(
        "did goes before VOUCH_DID",
        saved("alpha", "beta"),
        {"VOUCH_DID": a["did"]},
        did=b["did"],
    )
    add("VOUCH_DID names one not saved", saved("alpha"), {"VOUCH_DID": b["did"]})
    add("did names one not saved", saved("alpha"), did=b["did"])
    add("a damaged file", saved("alpha", text="{not json"))
    add("a damaged file beside a good one", saved("alpha") + saved("beta", text="{"))
    add(
        "a locked file that was changed",
        saved("locked", text=json.dumps(altered)),
        {"VOUCH_KEY_PASSPHRASE": PASSPHRASE},
    )
    add("an identity file others can read", saved("alpha", mode=0o644))
    add("an identity file others can change", saved("alpha", mode=0o620))
    add(
        "a link in place of a file",
        [{"path": other_name, "link": "../../elsewhere.json"}]
        + [{"path": "elsewhere.json", "text": b["text"], "mode": 0o600}],
    )
    add(
        "a link to nothing beside a good one",
        saved("alpha") + [{"path": other_name, "link": "gone"}],
    )
    add(
        "VOUCH_DIR names another folder",
        [{"path": "elsewhere/keys/" + a["name"], "text": a["text"], "mode": 0o600}],
        {"VOUCH_DIR": "~/elsewhere"},
    )
    add("VOUCH_KEY is a private Multikey", env={"VOUCH_KEY": a["multikey"]})
    add(
        "VOUCH_KEY is a key that is saved, so its post-quantum key comes with it",
        saved("alpha"),
        {"VOUCH_KEY": a["multikey"]},
    )
    add(
        "VOUCH_KEY is a saved locked identity, with the passphrase",
        saved("locked"),
        {"VOUCH_KEY": lock["multikey"], "VOUCH_KEY_PASSPHRASE": PASSPHRASE},
    )
    add(
        "VOUCH_KEY is a saved locked identity, without it",
        saved("locked"),
        {"VOUCH_KEY": lock["multikey"]},
    )
    add("VOUCH_KEY is a private JWK", env={"VOUCH_KEY": a["privateJwk"]})
    add(
        "VOUCH_KEY is a key file's text, and its post-quantum key comes with it",
        env={"VOUCH_KEY": a["keyFile"]},
    )
    add(
        "VOUCH_KEY is a key file's text with no post-quantum key",
        env={"VOUCH_KEY": b["keyFile"]},
    )
    add(
        "VOUCH_KEY is a key file's text, with space around it",
        env={"VOUCH_KEY": "\n  " + a["keyFile"] + "\n"},
    )
    add(
        "VOUCH_KEY is a key file's text for a did:web",
        env={"VOUCH_KEY": bases["web"]["keyFile"]},
    )
    add(
        "VOUCH_KEY is a key file's text, cut short",
        env={"VOUCH_KEY": a["keyFile"][:200]},
    )
    add("VOUCH_KEY names a key file", key_file(a["keyFile"]), {"VOUCH_KEY": "~/key.json"})
    add(
        "the key file names a did:web",
        key_file(bases["web"]["keyFile"]),
        {"VOUCH_KEY": "~/key.json"},
    )
    add("the key file others can read", key_file(a["keyFile"], 0o644), {"VOUCH_KEY": "~/key.json"})
    add(
        "the key file others can change", key_file(a["keyFile"], 0o622), {"VOUCH_KEY": "~/key.json"}
    )
    add(
        "the key file holds a Multikey", key_file(a["multikey"] + "\n"), {"VOUCH_KEY": "~/key.json"}
    )
    add("the key file holds no key", key_file("hello"), {"VOUCH_KEY": "~/key.json"})
    add("the key file is not there", env={"VOUCH_KEY": "~/gone.json"})
    add(
        "VOUCH_KEY and VOUCH_DID of another key",
        env={"VOUCH_KEY": a["multikey"], "VOUCH_DID": b["did"]},
    )
    add(
        "VOUCH_KEY signs as a did:web of VOUCH_DID",
        env={"VOUCH_KEY": a["multikey"], "VOUCH_DID": "did:web:agent.example"},
    )
    add(
        "did names another saved identity than VOUCH_KEY",
        saved("beta"),
        {"VOUCH_KEY": a["multikey"]},
        b["did"],
    )
    add("VOUCH_KEY is a hex seed", env={"VOUCH_KEY": "ab" * 32})
    add("VOUCH_KEY is a broken Multikey", env={"VOUCH_KEY": "zNotAKey"})
    add("VOUCH_KEY is a broken JWK", env={"VOUCH_KEY": '{"kty": "OKP"'})
    add("VOUCH_KEY is a public JWK", env={"VOUCH_KEY": '{"kty":"OKP","x":"AA"}'})
    add("VOUCH_KEY is ephemeral", saved("alpha"), {"VOUCH_KEY": "ephemeral"})
    add(
        "VOUCH_KEY is ephemeral and did chooses",
        saved("alpha"),
        {"VOUCH_KEY": "ephemeral"},
        a["did"],
    )
    add("VOUCH_KEY is a cloud key", saved("alpha"), {"VOUCH_KEY": "kms:aws:arn:aws:kms:x"})
    add("VOUCH_KEY is a cloud key with no name", env={"VOUCH_KEY": "kms:aws:"})
    add("VOUCH_KEY names the OS keyring, which is gone", env={"VOUCH_KEY": "keyring:x"})
    add("a removed setting", saved("alpha"), {"VOUCH_PRIVATE_KEY": "x"})
    return s


def lay_out(root: Path, files: list) -> None:
    for f in files:
        path = root / f["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        if "link" in f:
            path.symlink_to(f["link"])
        else:
            path.write_text(f["text"], encoding="utf-8")
            path.chmod(f["mode"])


def run(scenario: dict) -> dict:
    """What AgentIdentity.load() does, in a new HOME."""
    import vouch.keys
    from vouch.agent import AgentIdentity
    from vouch.keys import IdentityError, KeyManager

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        lay_out(root, scenario["files"])
        before = dict(os.environ)
        keys_dir, defaults = vouch.keys.KEYS_DIR, KeyManager.__init__.__defaults__
        try:
            for name in [n for n in os.environ if n.startswith("VOUCH_")]:
                del os.environ[name]
            os.environ["HOME"] = str(root)
            os.environ.update(scenario["env"])
            chosen = os.path.expanduser(os.environ.get("VOUCH_DIR", "").strip() or "~/.vouch")
            vouch.keys.KEYS_DIR = os.path.join(chosen, "keys")
            KeyManager.__init__.__defaults__ = (vouch.keys.KEYS_DIR,)
            try:
                agent = AgentIdentity.load(did=scenario["did"], allow_key_export=True)
            except (IdentityError, ValueError, TypeError) as e:
                return {"refusal": str(e).replace(str(root), HOME)}
            signer = agent.signer
            return {
                "did": agent.did,
                "publicKeyJwk": agent.public_key_jwk,
                "mldsa": bool(agent.keypair.mldsa_keypair() or signer.has_saved_mldsa_key()),
            }
        finally:
            vouch.keys.KEYS_DIR, KeyManager.__init__.__defaults__ = keys_dir, defaults
            os.environ.clear()
            os.environ.update(before)


def from_sdks() -> list:
    """One scenario for each file in from-sdks/, saved by that SDK with no
    passphrase. They are kept as written, so Python shows it opens them."""
    return [
        {
            "name": f"a file saved by the {path.parent.name} SDK",
            "files": [
                {
                    "path": f".vouch/keys/{path.name}",
                    "text": path.read_text(encoding="utf-8"),
                    "mode": 0o600,
                }
            ],
            "env": {},
            "did": None,
        }
        for path in sorted(VECTOR.parent.glob("from-sdks/*/*.json"))
    ]


def build() -> dict:
    bases = _bases()
    return {
        "description": "How AgentIdentity.load() finds, opens and refuses a saved identity.",
        "version": "1.0",
        "bases": bases,
        "scenarios": [s | {"expect": run(s)} for s in scenarios(bases) + from_sdks()],
    }


if __name__ == "__main__":
    text = json.dumps(build(), indent=1, ensure_ascii=True) + "\n"
    if "--check" in sys.argv:
        sys.exit(0 if VECTOR.read_text(encoding="utf-8") == text else 1)
    VECTOR.write_text(text, encoding="utf-8")
