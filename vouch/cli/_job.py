"""``vouch job``: give an agent one job card for a whole job.

    vouch job "Fix the login bug and email Asha when done" --tools tools.json -- python agent.py

The prompt and the agent's tools become a card (no model: the core's
suggester). The card is shown; on Yes it is signed with your own saved
identity, a fresh identity is made for the agent, a counter is made on this
computer, and the command runs with that identity and the card as its grant.
Every helper the agent makes works under the same card.

On Linux with Landlock the agent runs inside the ``vouch run`` fence, so it
can never reach your key store or the job counters: your key may then be a
plain file. Elsewhere your key must be locked with a passphrase, or you pass
``--unlocked-owner-key`` and the card says so. Tool servers that guard the
agent's calls run outside the fence, where they reach the counter.

While a job runs, or after:

    vouch job                     the jobs on this computer, their counts and requests
    vouch job approve 7           say yes to request 7, once, for that exact call
    vouch job stop <store>        stop a job: every call under its card is refused
"""

from __future__ import annotations

import getpass
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from vouch.job import FileJobStore, approve_request, issue_card, jobs_folder, rule

#: The file in a job's store folder that holds its signed card.
CARD_FILE = "card.json"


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
    sign as you.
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
            "you. Lock it: vouch keys lock. Or run again with --unlocked-owner-key, and the card "
            "will say so"
        )
    passphrase = None
    if locked:
        passphrase = os.environ.get("VOUCH_KEY_PASSPHRASE") or getpass.getpass(
            f"Passphrase for {wanted}: "
        )
    try:
        keypair = km.load_identity(wanted, passphrase)
    except Exception as e:  # noqa: BLE001 - every failure is told the same plain way
        raise SystemExit(f"vouch job: your identity {wanted} could not be opened ({e})") from None
    return Signer.from_keypair(keypair), locked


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
        env = dict(os.environ)
        env.pop("VOUCH_KEY_PASSPHRASE", None)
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
    if command and command[0] == "--":
        command = command[1:]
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
        if args.yes:
            break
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
    card_path = os.path.join(store.folder, CARD_FILE)
    with open(card_path, "w", encoding="utf-8") as f:
        json.dump(card, f, indent=2)
    _say(f"vouch job: signed. The job is {store.store_id}; its card is {card_path}")
    args.card_path = card_path
    return _run_agent(args, command, card, agent, fenced)


def _stores() -> List[str]:
    folder = jobs_folder()
    try:
        return sorted(n for n in os.listdir(folder) if n.startswith("st_"))
    except OSError:
        return []


def _card_of(store_id: str) -> Optional[Dict[str, Any]]:
    path = os.path.join(jobs_folder(), store_id, CARD_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def cmd_job_show(args: Any) -> int:
    """``vouch job``: each job on this computer, its counts, family and
    requests."""
    stores = [args.store] if getattr(args, "store", None) else _stores()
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
        title = (((card or {}).get("credentialSubject") or {}).get("intent") or {}).get(
            "policy", {}
        )
        title = (title.get("job") or {}).get("title", "")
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
            f"vouch job: request {n} is open in several jobs. Name one: --store "
            + " or --store ".join(s for s, _ in found)
        )
    return found[0]


def cmd_job_approve(args: Any) -> int:
    """``vouch job approve <n>``: show the exact call first, then sign the yes."""
    store_id, request = _find_request(args.n, args.store)
    card = _card_of(store_id)
    if card is None:
        raise SystemExit(f"vouch job: the card of {store_id} is not on this computer")
    values = json.dumps(request.get("arguments"), ensure_ascii=False, sort_keys=True, indent=2)
    print(f"Request {args.n}: {request.get('action')} with exactly these values:\n{values}")
    for name, v in sorted((request.get("arguments") or {}).items()):
        if isinstance(v, str):
            why = rule("job.lookAlike", text=v)["warning"]
            if why:
                print(f'Warning: {name} "{v}" {why}.')
    if not args.yes and input("Approve this one call? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Not approved.")
        return 1
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    approve_request(owner, FileJobStore(store_id), args.n, card)
    print(f"Approved request {args.n}, once.")
    return 0


def cmd_job_stop(args: Any) -> int:
    """``vouch job stop <store>``: every call under the card is refused from
    the next call on."""
    FileJobStore(args.store).stop()
    print(f"Stopped {args.store}. Every call under its card is refused from now on.")
    return 0


def add_parser(subparsers: Any) -> None:
    """``vouch job`` and its subcommands."""
    p = subparsers.add_parser(
        "job",
        help="Give an agent one job card: what it may do freely, so many times, or after asking you",
        description=(
            "Turn a prompt into a job card, show it, sign it with your key on Yes, and run the "
            "agent under it. With no prompt, show the jobs on this computer."
        ),
    )
    p.add_argument("prompt", nargs="?", help="What the agent is to do, in your words")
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
    p.add_argument("--store", metavar="ID", help="The job, for approve, stop and the view")
    p.add_argument(
        "--yes", action="store_true", help="Sign without asking (the card is still shown)"
    )
    p.add_argument(
        "--unlocked-owner-key",
        action="store_true",
        help="Sign with your key even though it is not locked with a passphrase",
    )
    p.add_argument(
        "agent_command", nargs="*", metavar="command", help="After --: the agent's command"
    )


def cmd_job(args: Any) -> int:
    """Dispatch ``vouch job``: ``approve <n>``, ``stop <store>``, a prompt, or
    the view."""
    prompt = args.prompt
    rest = list(args.agent_command or [])
    if prompt == "approve":
        if not rest or not rest[0].isdigit():
            raise SystemExit(
                "vouch job approve: give the request's number, as in: vouch job approve 7"
            )
        args.n = int(rest[0])
        return cmd_job_approve(args)
    if prompt == "stop":
        store = rest[0] if rest else args.store
        if not store:
            raise SystemExit("vouch job stop: name the job, as in: vouch job stop st_...")
        args.store = store
        return cmd_job_stop(args)
    if prompt is None:
        return cmd_job_show(args)
    return cmd_job_start(args)
