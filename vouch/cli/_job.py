"""``vouch job``: give an agent one job card for a whole job.

    vouch job "Fix the login bug and email Asha when done" --tools tools.json -- python agent.py

The prompt and the agent's tools become a card (no model: the core's
suggester). The card is shown; on Yes it is signed with your own saved
identity, a fresh identity is made for the agent, a counter is made on this
computer, and the command runs with that identity and the card as its grant.
Every helper the agent makes works under the same card.

On Linux with Landlock the agent runs inside the ``vouch run`` fence, so it
can never reach your key store or the job counters: your key may then be a
plain file. Elsewhere your key must be locked with a passphrase, which is
asked for each time (never read from the environment, where the agent could
read it too), or you pass ``--unlocked-owner-key`` and the card says so. Tool
servers that guard the agent's calls run outside the fence, where they reach
the counter.

While a job runs, or after:

    vouch job                     the jobs on this computer, their counts and requests
    vouch job approve 7           say yes to request 7, once, for that exact call
    vouch revoke <card file>      stop a job: every call under its card is refused
"""

from __future__ import annotations

import gc
import getpass
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from vouch.job import FileJobStore, approve_request
from vouch.job._rules import issue_card, jobs_folder, job_of, rule
from vouch.job.store import CARD_FILE


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _read_json(path: str, what: str) -> Any:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit(f"vouch job: the {what} file {path} could not be read ({e})") from None


def _tools(path: Optional[str]) -> List[Dict[str, Any]]:
    """The agent's tools: a JSON list of names or of ``{name, label?, group?,
    arguments?, hints?}``."""
    if path is None:
        raise SystemExit(
            "vouch job: give the agent's tools with --tools FILE, a JSON list such as "
            '[{"name": "read_file", "arguments": ["path"]}, {"name": "send_email"}]'
        )
    listed = _read_json(path, "tools")
    if not isinstance(listed, list) or not listed:
        raise SystemExit(f"vouch job: {path} must hold a JSON list of tools")
    return [{"name": t} if isinstance(t, str) else t for t in listed]


def _can_fence() -> bool:
    """Whether this computer runs the agent inside the fence (Linux with
    Landlock), where it cannot reach your key store."""
    from vouch.tools import fence

    return sys.platform.startswith("linux") and fence.landlock_abi() > 0


def _owner(unlocked_ok: bool, fenced: bool = False) -> Tuple[Any, bool]:
    """Your own saved identity, opened to sign the card, and whether its key
    is locked with a passphrase.

    The owner key is never the agent's. When the agent runs inside the fence
    (``fenced``), it cannot reach the key store, so a key that is not locked
    is used, and the card says so. Otherwise a key that is not locked is used
    only with ``--unlocked-owner-key``: an agent that can read the file could
    sign as you. Without the fence the passphrase is always asked for:
    ``VOUCH_KEY_PASSPHRASE`` is ignored, because an agent running as you can
    read the environment you set it in.
    """
    from vouch.keys import KeyManager
    from vouch.signer import Signer

    km = KeyManager()
    saved = sorted({entry["did"] for entry in km.list_identities()})
    wanted = os.environ.get("VOUCH_DID") or (saved[0] if len(saved) == 1 else None)
    if not saved:
        raise SystemExit("vouch job: no identity is saved. Run: vouch init")
    if wanted is None:
        raise SystemExit(
            "vouch job: several identities are saved. Set VOUCH_DID to the one that is you"
        )
    locked = km.is_locked(wanted)
    if not locked and not unlocked_ok and not fenced:
        raise SystemExit(
            f"vouch job: your key ({wanted}) is not locked with a passphrase, and this computer "
            "cannot fence the agent away from it, so an agent that reads its file could sign as "
            "you. To get a locked one, run vouch init in a terminal with VOUCH_DIR set to a new "
            "folder, and choose a passphrase when asked. Or run again with --unlocked-owner-key, "
            "and the card will say so"
        )
    passphrase = None
    if locked:
        given = os.environ.get("VOUCH_KEY_PASSPHRASE") if fenced else None
        passphrase = given or getpass.getpass(f"Passphrase for {wanted}: ")
    try:
        keypair = km.load_identity(wanted, passphrase)
    except Exception as e:  # noqa: BLE001 - every failure is told the same plain way
        raise SystemExit(f"vouch job: your identity {wanted} could not be opened ({e})") from None
    return Signer.from_keypair(keypair), locked


def _forget(signer: Any) -> None:
    """Let go of the owner key before the agent starts, so it does not sit in
    this process's memory for the whole run. Python cannot wipe the bytes, so
    every reference is dropped and the memory is collected."""
    for name in ("_key", "_raw_priv", "_mldsa44_secret", "_slhdsa128_secret"):
        if hasattr(signer, name):
            setattr(signer, name, None)
    gc.collect()


def _edit(body: Dict[str, Any], target: str) -> Tuple[Dict[str, Any], str]:
    """Open the card's YAML in $EDITOR, and read it back."""
    text = rule("job.toText", body=body, target=target)["text"]
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(text)
        path = f.name
    try:
        while True:
            subprocess.call([*shlex.split(editor), path])
            with open(path, encoding="utf-8") as f:
                edited = f.read()
            try:
                back = rule("job.fromText", text=edited)
                return back["body"], back.get("target", target)
            except ValueError as e:
                _say(f"vouch job: the card could not be read: {e}")
                if input("Edit it again? [Y/n] ").strip().lower() in ("n", "no"):
                    raise SystemExit("vouch job: nothing was signed") from None
    finally:
        os.unlink(path)


def _screen(
    body: Dict[str, Any], agent_did: str, tools: List[Dict[str, Any]], locked: bool, fenced: bool
) -> str:
    labels = {t["name"]: t["label"] for t in tools if t.get("label")}
    return rule(
        "job.show",
        body=body,
        agentDid=agent_did,
        labels=labels,
        fence="on" if fenced else "off",
        keyLocked=locked,
    )["text"]


def _run_agent(
    args: Any, command: List[str], card: Dict[str, Any], agent: Any, fenced: bool
) -> int:
    """Start the agent with its own identity and the card as its grant.

    On Linux with Landlock it runs inside the fence: it reaches its workspace,
    the system folders and the paths given with --ro, --rx and --rw, and
    never your key store or the job counters. Its key, its DID and a copy of
    the card reach it after the fence removes every secret setting, because
    they are its own. Elsewhere it runs as you, and the card said so.
    """
    agent_env = {"VOUCH_KEY": agent.private_key_jwk, "VOUCH_DID": agent.did}
    if not fenced:
        from vouch.tools import fence

        # Your secret settings stay with you, as the fence leaves them out.
        env = {k: v for k, v in os.environ.items() if not fence._is_vouch_secret(k)}
        env.update(agent_env, VOUCH_GRANT=args.card_path)
        try:
            return subprocess.call(command, env=env)
        except OSError as e:
            _say(f"vouch job: {command[0]} could not be started ({e})")
            return 127
    from vouch.tools import fence

    # The agent cannot reach the counter's folder, so it reads a copy of the
    # card. A card is signed: a changed copy is a card nobody signed.
    shown = tempfile.mkdtemp(prefix="vouch-job-card-")
    copy = os.path.join(shown, CARD_FILE)
    try:
        with open(copy, "w", encoding="utf-8") as f:
            json.dump(card, f, indent=2)
        os.chmod(copy, 0o400)
        policy = fence.FencePolicy(
            workspace=args.workspace or ".",
            read_only=(shown, *args.ro),
            read_execute=tuple(args.rx),
            read_write=tuple(args.rw),
        )
        return fence.run_fenced(
            command,
            policy,
            agent_env={**agent_env, "VOUCH_GRANT": copy},
            notice=lambda message: _say(f"vouch job: {message}"),
        )
    except fence.FenceCommandNotFoundError as e:
        _say(f"vouch job: {e}")
        return fence.EXIT_NOT_FOUND
    except fence.FenceStartError as e:
        _say(f"vouch job: could not start the agent: {e}")
        if "Permission denied" in str(e):
            _say(
                "vouch job: if the program or its interpreter lives outside the fence, allow "
                "its folder with --rx"
            )
        return fence.EXIT_CANNOT_START
    except fence.FenceError as e:
        _say(f"vouch job: the fence could not be set up: {e}")
        return fence.EXIT_LAUNCHER_ERROR
    finally:
        shutil.rmtree(shown, ignore_errors=True)


def cmd_job_start(args: Any) -> int:
    """``vouch job "<prompt>" -- command``."""
    from vouch.agent import AgentIdentity

    command: List[str] = list(args.agent_command or [])
    if not command:
        raise SystemExit("vouch job: give the agent's command after --, as in: -- python agent.py")
    tools = _tools(args.tools)
    request: Dict[str, Any] = {"prompt": args.prompt, "tools": tools}
    if args.contacts:
        request["contacts"] = _read_json(args.contacts, "contacts")
    if args.workspace:
        request["workspace"] = args.workspace
    suggested = rule("job.suggest", **request)
    body, target = suggested["body"], args.target
    fenced = _can_fence()
    owner, locked = _owner(args.unlocked_owner_key, fenced)
    agent = AgentIdentity(persist=False, allow_key_export=True)
    while True:
        print(_screen(body, agent.did, tools, locked, fenced))
        answer = input("[Y]es  [C]hange  [N]o: ").strip().lower()
        if answer in ("y", "yes"):
            break
        if answer in ("c", "change"):
            body, target = _edit(body, target)
            continue
        _say("vouch job: nothing was signed")
        return 1
    ids = rule("job.newIds")
    store = FileJobStore(ids["storeId"], create=True)
    card = issue_card(owner, agent.did, body, store_id=store.store_id, target=target)
    _forget(owner)
    del owner
    card_path = store.keep_card(card)
    _say(f"vouch job: signed. The job is {store.store_id}; its card is {card_path}")
    _say(f"vouch job: to stop it: vouch revoke {shlex.quote(card_path)}")
    args.card_path = card_path
    return _run_agent(args, command, card, agent, fenced)


def _stores() -> List[str]:
    folder = jobs_folder()
    try:
        return sorted(n for n in os.listdir(folder) if n.startswith("st_"))
    except OSError:
        return []


def _yours() -> List[str]:
    """The identities saved on this computer: the owners whose cards count."""
    from vouch.keys import KeyManager

    try:
        return sorted({entry["did"] for entry in KeyManager().list_identities()})
    except Exception:  # noqa: BLE001 - no key store: nobody's cards count
        return []


def _card_of(store_id: str) -> Optional[Dict[str, Any]]:
    """The signed card kept beside a job's counts, or None. An agent running
    as you could change that file, so a card counts only when its proof
    holds and it was signed by an identity saved here, and it names this
    job's store."""
    from vouch.crypto.data_integrity import verify_proof
    from vouch.verifier import _resolve_did_key

    path = os.path.join(jobs_folder(), store_id, CARD_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            card = json.load(f)
        issuer = card.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        key = _resolve_did_key(issuer) if issuer in _yours() else None
        if key is None or not verify_proof(card, key):
            return None
        job = job_of(card) or {}
        if (job.get("countedAt") or {}).get("store") != store_id:
            return None
        return card
    except Exception:  # noqa: BLE001 - a card that cannot be read and checked is no card
        return None


def cmd_job_show(args: Any) -> int:
    """``vouch job``: each job on this computer, its counts, family and
    requests."""
    stores = [args.job] if getattr(args, "job", None) else _stores()
    if not stores:
        print('No jobs on this computer. Start one: vouch job "<prompt>" --tools FILE -- <command>')
        return 0
    for store_id in stores:
        store = FileJobStore(store_id)
        try:
            state = store.read()
        except ValueError as e:
            print(f"{store_id}: cannot be read ({e})")
            continue
        card = _card_of(store_id)
        title = (job_of(card) or {}).get("title", "") if card else "(its card cannot be checked)"
        print(f"{store_id}  {title}" + ("  (stopped)" if state.get("stopped") else ""))
        family = rule("job.family", members=state.get("members") or [])
        for line in _family_lines(family):
            print("  " + line)
        counted = {line["keyHex"]: line for line in state.get("lines") or []}
        for line in rule("job.lines", card=card)["lines"] if card else []:
            if "max" not in line and "total" not in line:
                continue
            got = counted.get(line["keyHex"], {})
            limit = line.get("max") or (line.get("total") or {}).get("max")
            used = got.get("total", 0) if "total" in line else got.get("n", 0)
            print(f"  {line['action']}: {used} of {limit} {line['counts']} used")
        for r in state.get("requests") or []:
            if r.get("used"):
                continue
            mark = "approved" if r.get("approved") else "waiting"
            args_text = json.dumps(r.get("arguments"), ensure_ascii=False, sort_keys=True)
            print(f"  request {r['n']} ({mark}): {r.get('action')} {args_text}")
    return 0


#: The most family members ``vouch job`` lists one by one.
FAMILY_SHOWN = 50


def _family_lines(family: Dict[str, Any]) -> List[str]:
    """The family as a tree: the agent first, each helper under the agent
    that made it."""
    count, helpers, depth = family["count"], family["helpers"], family["depth"]
    if not count:
        return ["family: no calls yet"]
    lines = [
        f"family: the agent and {helpers} helper{'' if helpers == 1 else 's'}, "
        f"{depth} level{'' if depth == 1 else 's'} deep"
    ]
    members = family.get("members") or []
    known = {m["did"] for m in members}
    children: Dict[Optional[str], List[str]] = {}
    for m in members:
        parent = m.get("parent") if m.get("parent") in known else None
        children.setdefault(parent, []).append(m["did"])
    shown = 0
    todo = [(did, 0) for did in reversed(children.get(None, []))]
    while todo and shown < FAMILY_SHOWN:
        did, level = todo.pop()
        role = "agent " if level == 0 else "helper"
        lines.append(f"  {'  ' * level}{role} {did}")
        shown += 1
        todo.extend((kid, level + 1) for kid in reversed(children.get(did, [])))
    if count > shown:
        lines.append(f"  ... and {count - shown} more")
    return lines


def _find_request(n: int, store_id: Optional[str]) -> Tuple[str, Dict[str, Any]]:
    stores = [store_id] if store_id else _stores()
    found = []
    for s in stores:
        try:
            for r in FileJobStore(s).read().get("requests") or []:
                if r.get("n") == n and not r.get("used"):
                    found.append((s, r))
        except ValueError:
            continue
    if not found:
        raise SystemExit(f"vouch job: there is no open request {n}")
    if len(found) > 1:
        raise SystemExit(
            f"vouch job: request {n} is open in several jobs. Name one: --job "
            + " or --job ".join(s for s, _ in found)
        )
    return found[0]


def cmd_job_approve(args: Any) -> int:
    """``vouch job approve <n>``: show the exact call first, then sign the yes."""
    store_id, request = _find_request(args.n, args.job)
    card = _card_of(store_id)
    if card is None:
        raise SystemExit(
            f"vouch job: the card of {store_id} is not on this computer, or it is not one you "
            "signed"
        )
    values = json.dumps(request.get("arguments"), ensure_ascii=False, sort_keys=True, indent=2)
    print(
        f"Request {args.n}: {request.get('action')} at {request.get('target')}, "
        f"with exactly these values:\n{values}"
    )
    for name, v in sorted((request.get("arguments") or {}).items()):
        if isinstance(v, str):
            why = rule("job.lookAlike", text=v)["warning"]
            if why:
                print(f'Warning: {name} "{v}" {why}.')
    if input("Approve this one call? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Not approved.")
        return 1
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    try:
        approve_request(owner, FileJobStore(store_id), args.n, card)
    except ValueError as e:
        raise SystemExit(f"vouch job approve: {e}") from None
    finally:
        _forget(owner)
    print(f"Approved request {args.n}, once.")
    return 0


#: What a stop file holds: the owner's signed stop and the card it stops.
STOP_FILE_KEYS = {"stop", "card"}


def stop_job_of(path: str) -> Optional[str]:
    """For ``vouch revoke <card file>`` and ``vouch revoke <stop file>``.

    A card file: when the card's counter is on this computer, stop the job
    there (every call under the card is refused from the next one on, free
    ones too). When the card lists devices that count on their own, also sign
    a stop file beside the card for them, with the owner's key.

    A stop file (``{stop, card}``, which the line above writes): check the
    owner's signature and stop every counter of that card on this computer.
    Nothing else can stop a job here, so a stop file that does not check out
    stops nothing.

    Returns the store ids stopped here, "" when only a stop file was written,
    or None when the file is neither, or nothing of its card is here."""
    try:
        with open(path, encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        return None
    if isinstance(held, dict) and set(held) == STOP_FILE_KEYS:
        return _apply_stop_file(held)
    card = held
    job = job_of(card) if isinstance(card, dict) else None
    counted = (job or {}).get("countedAt") or {}
    store_id = counted.get("store")
    stopped = None
    if isinstance(store_id, str) and store_id in _stores():
        FileJobStore(store_id).stop()
        stopped = store_id
    if counted.get("alone"):
        written = _write_stop_file(card, path)
        if written is not None:
            print(
                f"Wrote the signed stop for the devices that count on their own: {written}\n"
                f"Carry it to each one and run there: vouch revoke {shlex.quote(written)}"
            )
            if stopped is None:
                return ""
    return stopped


def is_stop_file(path: str) -> bool:
    """True when the file holds a stop file (``{stop, card}``)."""
    try:
        with open(path, encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        return False
    return isinstance(held, dict) and set(held) == STOP_FILE_KEYS


def _write_stop_file(card: Dict[str, Any], card_path: str) -> Optional[str]:
    """Sign the card's stop with the owner's key and write ``{stop, card}``
    beside the card file. None when the owner's key is not on this computer."""
    from vouch.job import sign_stop

    issuer = card.get("issuer")
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    if issuer not in _yours():
        print(
            "Note: the card's owner key is not on this computer, so no stop file was signed for "
            "the devices that count on their own. Run this where the owner's key is."
        )
        return None
    # A stop only stops: an unlocked owner key may sign one.
    owner, _ = _owner(True, False)
    try:
        stop = sign_stop(owner, card)
    except ValueError as e:
        raise SystemExit(f"vouch revoke: {e}") from None
    finally:
        _forget(owner)
    out = os.path.splitext(card_path)[0] + ".stop.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"stop": stop, "card": card}, f, indent=2)
    return out


def _apply_stop_file(held: Dict[str, Any]) -> Optional[str]:
    """Stop every counter here that counts the stop file's card, once the
    owner's signed stop checks out at that counter."""
    card, stop = held.get("card"), held.get("stop")
    job = job_of(card) if isinstance(card, dict) else None
    counted = (job or {}).get("countedAt") or {}
    mine = [counted.get("store"), *(counted.get("alone") or [])]
    here = [s for s in _stores() if s in mine]
    if not here:
        return None
    for store_id in here:
        try:
            FileJobStore(store_id).stop(stop=stop, card=card)
        except ValueError as e:
            raise SystemExit(f"vouch revoke: this stop file does not check out: {e}") from None
    return ", ".join(here)


def split_command(argv: List[str]) -> Tuple[List[str], Optional[List[str]]]:
    """Split ``vouch job ... -- <command>`` at the first ``--``, before
    argparse reads it. Python before 3.12 gives an optional prompt every
    word before the first option and leaves nothing for a command after
    ``--``, so the command is taken off here."""
    if "--" not in argv:
        return argv, None
    at = argv.index("--")
    return argv[:at], argv[at + 1 :]


def take_words(args: Any, rest: List[str], command: Optional[List[str]]) -> List[str]:
    """Give ``vouch job`` the words argparse left over (before Python 3.12, a
    word after an option, as in ``approve --job st_x 7``) and the command
    after ``--``. Returns what is still not understood."""
    args.words = list(args.words or []) + [w for w in rest if not w.startswith("-")]
    args.agent_command = command
    return [w for w in rest if w.startswith("-")]


def add_parser(subparsers: Any) -> None:
    """``vouch job``: start a job, show the jobs, or ``approve <n>``."""
    p = subparsers.add_parser(
        "job",
        help="Give an agent one job card: what it may do freely, so many times, or after asking you",
        description=(
            "Turn a prompt into a job card, show it, sign it with your key on Yes, and run the "
            "agent under it. With no prompt, show the jobs on this computer. vouch job approve N "
            "says yes to request N. To stop a job: vouch revoke <its card file>."
        ),
    )
    p.add_argument(
        "words",
        nargs="*",
        metavar="prompt",
        help="What the agent is to do, in your words; or: approve N",
    )
    p.add_argument("--tools", metavar="FILE", help="The agent's tools, as a JSON list")
    p.add_argument(
        "--contacts", metavar="FILE", help="Your contacts, as a JSON list of {name, values}"
    )
    p.add_argument(
        "--workspace",
        metavar="DIR",
        help="The folder file tools stay inside, and where the agent runs (default: here)",
    )
    p.add_argument(
        "--ro", action="append", default=[], metavar="PATH", help="Extra path the agent may read"
    )
    p.add_argument(
        "--rx",
        action="append",
        default=[],
        metavar="PATH",
        help="Extra path the agent may read and run (an interpreter or toolchain)",
    )
    p.add_argument(
        "--rw", action="append", default=[], metavar="PATH", help="Extra path the agent may change"
    )
    p.add_argument("--target", default="default", help="The guard's target name (default: default)")
    p.add_argument("--job", metavar="ID", help="The job (st_...), for approve and the view")
    p.add_argument(
        "--unlocked-owner-key",
        action="store_true",
        help="Sign with your key even though it is not locked with a passphrase",
    )


def cmd_job(args: Any) -> int:
    """Dispatch ``vouch job``: ``approve <n>``, a prompt and a command, or
    the view."""
    words = list(args.words or [])
    command = args.agent_command
    if words[:1] == ["approve"] and command is None:
        if len(words) != 2 or not words[1].isdigit():
            raise SystemExit(
                "vouch job approve: give the request's number, as in: vouch job approve 7"
            )
        args.n = int(words[1])
        return cmd_job_approve(args)
    if not words:
        if command is not None:
            raise SystemExit('vouch job: say what the agent is to do, as in: vouch job "<prompt>"')
        return cmd_job_show(args)
    args.prompt = " ".join(words)
    return cmd_job_start(args)
