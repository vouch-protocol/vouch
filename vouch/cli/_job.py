"""``vouch job``: give an agent one job card for a whole job.

The main way: write the limits yourself, in a small YAML file, and run

    vouch job --limits card.yaml -- python agent.py

Or give a prompt and the agent's tools, and check the draft card it gives:

    vouch job "Fix the login bug and email Asha when done" --tools tools.json -- python agent.py

The draft comes from word rules, with no model, and it does not understand
the prompt. It starts from your own rules and only narrows them. A prompt too
vague to go on gets every tool in ask-first, and one short question. Either
way, the card is shown; on Yes it is signed with your own saved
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

For a device that counts on its own, with no link to you (the card lists it
under ``alone`` and gives it ``shares``), a request travels as a file:

    vouch job --export 7                  on the device: write request 7 to a file
    vouch job approve --file <request>    on your computer: sign your yes as a file
    vouch job --import <yes file>         on the device: keep the yes, so the call goes through once
"""

from __future__ import annotations

import gc
import getpass
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.job import FileJobStore, approve_request, sign_approval
from vouch.job._rules import card_id_of, issue_card, jobs_folder, job_of, rule, vitals_keys
from vouch.job._report import report_lines
from vouch.job.store import CARD_FILE
from vouch.job.vitals import NotConfirmed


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
            "vouch job: several identities are saved. Say which one is you, by running the "
            "same command with VOUCH_DID in front, one of:\n"
            + "\n".join(f"  VOUCH_DID={did} vouch job ..." for did in saved)
        )
    locked = km.is_locked(wanted)
    if not locked and not unlocked_ok and not fenced:
        raise SystemExit(
            f"vouch job: your key ({wanted}) is not locked with a passphrase, and this computer "
            "cannot fence the agent away from it, so an agent that reads its file could sign as "
            "you. A lock kept in the OS vault does not help here: the agent runs as you, so it "
            "can open it too. To get a key locked with a passphrase, run "
            "VOUCH_VAULT=none VOUCH_DIR=<a new folder> vouch init in a terminal, and choose a "
            "passphrase when asked. Or run again with --unlocked-owner-key, and the card will "
            "say so"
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
    for name in ("_key", "_raw_priv", "_mldsa_secret", "_slhdsa128_secret"):
        if hasattr(signer, name):
            setattr(signer, name, None)
    gc.collect()


#: Device names: store id to the name the owner gave it in the card's text.
Names = Dict[str, str]


def _devices_hint() -> str:
    """Comment lines for a card with no devices that count on their own: how
    to add some, with two fresh store ids ready to use."""
    a, b = rule("job.newIds")["storeId"], rule("job.newIds")["storeId"]
    return (
        "\n# Devices that count on their own, with no link to this computer: list each one\n"
        "# under alone with a name and a store id (two new ids are ready below), then give\n"
        "# a limited line their shares. Take out the # to use it.\n"
        "# alone:\n"
        f"#   - Drone A: {a}\n"
        f"#   - Drone B: {b}\n"
        "# and on a limited line: { ..., max: 10, shares: { Drone A: 4, Drone B: 6 } }\n"
    )


def _edit(
    body: Dict[str, Any], target: str, names: Optional[Names] = None
) -> Tuple[Dict[str, Any], str, Names]:
    """Open the card's YAML in $EDITOR, and read it back with the names of
    its devices."""
    text = rule("job.toText", body=body, target=target, names=names or {})["text"]
    if not body.get("alone") and not any(line.get("shares") for line in body["lines"]):
        text += _devices_hint()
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
                return back["body"], back.get("target", target), back.get("names") or {}
            except ValueError as e:
                _say(f"vouch job: the card could not be read: {e}")
                if input("Edit it again? [Y/n] ").strip().lower() in ("n", "no"):
                    raise SystemExit("vouch job: nothing was signed") from None
    finally:
        os.unlink(path)


def _screen(
    body: Dict[str, Any],
    agent_did: str,
    tools: List[Dict[str, Any]],
    locked: bool,
    fenced: bool,
    names: Optional[Names] = None,
) -> str:
    labels = {t["name"]: t["label"] for t in tools if t.get("label")}
    return rule(
        "job.show",
        body=body,
        agentDid=agent_did,
        labels=labels,
        fence="on" if fenced else "off",
        keyLocked=locked,
        names=names or {},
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
    from vouch.keys import keyfile

    # Both of its keys, as key file text: its calls carry both signatures.
    keys = keyfile.dumps(keyfile.from_key_pair(agent.keypair, agent.did))
    agent_env = {"VOUCH_KEY": keys, "VOUCH_DID": agent.did}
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
        workspace = args.workspace or "."
        # A Python agent needs its Python and its virtual environment, which
        # often live outside the system folders: they are opened for reading
        # and running, never for writing.
        inside = os.path.realpath(workspace)
        python = [
            p
            for p in fence._python_paths(command, writable=(workspace, *args.rw))
            if not (p == inside or p.startswith(inside + os.sep))
        ]
        if python:
            _say("vouch job: the agent may read and run its Python at: " + ", ".join(python))
        policy = fence.FencePolicy(
            workspace=workspace,
            read_only=(shown, *args.ro),
            read_execute=tuple(args.rx),
            _checked_read_execute=tuple(python),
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
    limits = getattr(args, "limits", None)
    if limits:
        try:
            with open(limits, encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            raise SystemExit(f"vouch job: cannot read {limits}: {e.strerror}") from None
        from vouch.job import limits_text

        try:
            written = rule("job.fromText", text=limits_text(text, args.prompt))
        except ValueError as e:
            raise SystemExit(f"vouch job: {limits}: {e}") from None
        tools = _tools(args.tools) if args.tools else []
        body, target = written["body"], written.get("target", args.target)
    else:
        tools = _tools(args.tools)
        request: Dict[str, Any] = {"prompt": args.prompt, "tools": tools}
        if args.contacts:
            request["contacts"] = _read_json(args.contacts, "contacts")
        if args.workspace:
            request["workspace"] = args.workspace
        suggested = rule("job.suggest", **request)
        body, target = suggested["body"], args.target
        print("vouch job: this card is a draft from your prompt's words. Check every line.")
        if suggested.get("question"):
            print(f"vouch job: {suggested['question']}")
    fenced = _can_fence()
    owner, locked = _owner(args.unlocked_owner_key, fenced)
    agent = AgentIdentity(persist=False, allow_key_export=True)
    names: Names = {}
    while True:
        print(_screen(body, agent.did, tools, locked, fenced, names) + GUARDED_ONLY + "\n")
        answer = input("[Y]es  [C]hange  [N]o: ").strip().lower()
        if answer in ("y", "yes"):
            break
        if answer in ("c", "change"):
            body, target, names = _edit(body, target, names)
            continue
        _say("vouch job: nothing was signed")
        return 1
    ids = rule("job.newIds")
    store = FileJobStore(ids["storeId"], create=True)
    try:
        card = issue_card(owner, agent, body, store_id=store.store_id, target=target)
    except ValueError as e:
        # For example an owner key with no ML-DSA part: the message says what to run.
        _forget(owner)
        raise SystemExit(f"vouch job: the card was not signed: {e}") from None
    _forget(owner)
    del owner
    card_path = store.keep_card(card)
    _say(f"vouch job: signed. The job is {store.store_id}; its card is {card_path}")
    if isinstance(card.get("proof"), list):
        _say(
            "vouch job: your key has an ML-DSA part, so the card carries two signatures, "
            "Ed25519 and ML-DSA, and so will your yes and your stop"
        )
        pin = _mldsa_pin(card)
        if pin:
            _say(
                "vouch job: the card names your ML-DSA key itself, so on its own it is only as "
                "strong as Ed25519. Give each guard this pin, under trust.keys in its policy: "
                "with it, the guard takes the calls of the agent and of its helpers, and needs "
                "no pin for them: the card and their grants name their keys. Also set "
                "credential.requirePostQuantumJobCards there to refuse cards with no pin:"
            )
            _say(f"  {pin}")
    _say(f"vouch job: to stop it: vouch revoke {store.store_id}")
    for device in (job_of(card) or {}).get("countedAt", {}).get("alone") or []:
        name = names.get(device, device)
        _say(
            f"vouch job: {name} counts on its own as {device}. Give it the card file, and have "
            "its guard count at that id"
        )
    args.card_path = card_path
    code = _run_agent(args, command, card, agent, fenced)
    for line in _after_run(store, card, fenced):
        _say(line)
    return code


#: Said under the card screen: which calls the card's limits hold for.
GUARDED_ONLY = (
    "Checked: each call that goes through a guard, such as a tool wrapped with "
    "sign_tools(..., guard=guard) or a tool on a server with a guard. A tool the agent "
    "calls as a plain function, with no guard, is not checked or counted."
)


def _after_run(store: FileJobStore, card: Dict[str, Any], fenced: bool = True) -> List[str]:
    """What the guards counted at this job's counter so far. Helpers the
    agent started may still be running. A guard records every call it
    checks here, free ones too, so none at all means no call went through a
    guard on this computer yet. With no fence, the agent could have changed
    the counts, which are kept in a plain file on this computer with no
    signature, and that is said too."""
    try:
        state = store.read()
    except ValueError as e:
        return [f"vouch job: the job's counts cannot be read ({e})"]
    unsigned = (
        []
        if fenced
        else [
            "vouch job: the agent ran with no fence, so these counts come from a file on this "
            "computer that it could change. They carry no signature."
        ]
    )
    if not state.get("members"):
        return [
            "vouch job: so far no call went through a guard, so the card checked nothing. Wrap "
            "the tools with sign_tools(tools, guard=guard)."
        ] + unsigned
    lines = report_lines(store.store_id, card, state)
    return ["vouch job: what the guards checked under this card so far:"] + lines[1:] + unsigned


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
    path = os.path.join(jobs_folder(), store_id, CARD_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            card = json.load(f)
    except (OSError, ValueError):
        return None
    card = _yours_checked(card)
    if card is None or ((job_of(card) or {}).get("countedAt") or {}).get("store") != store_id:
        return None
    return card


def _mldsa_pin(card: Mapping[str, Any]) -> Optional[str]:
    """The trust.keys entry that pins the card owner's keys, as one line of
    JSON, when the owner is a did:key and the card names an ML-DSA key."""
    owner = card.get("issuer")
    owner = owner.get("id") if isinstance(owner, dict) else owner
    mldsa = (job_of(card) or {}).get("mldsaPublicKey")
    if not isinstance(owner, str) or not owner.startswith("did:key:") or not mldsa:
        return None
    entry = {owner: {"ed25519": owner[len("did:key:") :], "mldsa": mldsa}}
    return json.dumps(entry)[1:-1]


def _yours_checked(card: Any) -> Optional[Dict[str, Any]]:
    """The card, when its proofs hold (both, when it names the owner's
    ML-DSA key) and it was signed by an identity saved on this computer;
    else None."""
    try:
        if rule("job.cardVerify", card=card)["owner"] not in _yours():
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
        stopped = bool(state.get("stopped")) or (
            card is not None and _card_digest(card) in (state.get("stoppedCards") or [])
        )
        for line in report_lines(store_id, card, state, stopped=stopped):
            print(line)
    return 0


def _card_digest(card: Dict[str, Any]) -> str:
    """The digest a counter names a card by."""
    from vouch.delegation.grants import grant_digest

    return grant_digest(card)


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
        raise SystemExit(
            f"vouch job: there is no open request {n}. See the open requests with: vouch job"
        )
    if len(found) > 1:
        raise SystemExit(
            f"vouch job: request {n} is open in several jobs. Name one: --job "
            + " or --job ".join(s for s, _ in found)
        )
    return found[0]


def _ask_about(n: Any, request: Dict[str, Any]) -> bool:
    """Show the exact call of a request, with a warning for any value that
    may not be what it looks like, and ask. True on yes."""
    values = json.dumps(request.get("arguments"), ensure_ascii=False, sort_keys=True, indent=2)
    print(
        f"Request {n}: {request.get('action')} at {request.get('target')}, "
        f"with exactly these values:\n{values}"
    )
    for name, v in sorted((request.get("arguments") or {}).items()):
        if isinstance(v, str):
            why = rule("job.lookAlike", text=v)["warning"]
            if why:
                print(f'Warning: {name} "{v}" {why}.')
    if input("Approve this one call? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Not approved.")
        return False
    return True


def _both(args: Any) -> bool:
    """False with --no-require-post-quantum."""
    return bool(getattr(args, "require_post_quantum", True))


def _vitals_store(
    url: str, card: Dict[str, Any], vitals_did: Optional[str], command: str, both: bool = True
) -> Any:
    """The card's counter at the vitals service ``url``, with the count token
    from ``VOUCH_VITALS_COUNT_TOKEN`` when it is set. The vitals service's
    DID comes from the card or ``--vitals-did``, never from the service:
    ``command`` is the command to run again with it. ``--vitals-did`` holds the
    DID, or DID=KEY with the service's ML-DSA key, which every answer is
    checked with (``both``, unless --no-require-post-quantum)."""
    from vouch.job.vitals import MOST_TIMEOUT, MissingVitalsDid, VitalsJobStore
    from vouch.servers.vitals.flags import VITALS_COUNT_TOKEN_ENV

    did, _, key = (vitals_did or "").partition("=")
    try:
        key = key or _vitals_key_on(card) or ""
        # A person waits for the answer, and the vitals service writes each
        # change to disk before it answers: wait as long as a store may.
        store = VitalsJobStore.of(
            url,
            card,
            vitals_did=did or None,
            token=os.environ.get(VITALS_COUNT_TOKEN_ENV),
            timeout=MOST_TIMEOUT,
            mldsa_key=key or None,
            require_post_quantum=both,
        )
    except MissingVitalsDid as e:
        raise SystemExit(
            f"vouch: {e}.\nRun: {_again(command, 'DID=KEY' if both else 'DID', both)}\n"
            'with the line that `vouch vitals` prints as "keys" when it starts'
        ) from None
    except ValueError as e:
        raise SystemExit(f"vouch job: {e}") from None
    if both and store.mldsa_key is None:
        raise SystemExit(
            "vouch: every answer of the vitals service carries two signatures, and its ML-DSA key "
            f"is not known.\nRun: {command} --vitals-did {store.vitals}=KEY\nwith the key that "
            '`vouch vitals` prints as "mldsaKey" when it starts. For a service on an older '
            f"version, run: {command}"
            + (f" --vitals-did {did}" if did else "")
            + " --no-require-post-quantum"
        )
    return store


def _vitals_key_on(card: Dict[str, Any]) -> Optional[str]:
    """The ML-DSA key that ``card`` names for its vitals service. The card is
    one an identity saved on this computer signed: it counts when that
    identity's own ML-DSA key signed it."""
    from vouch.cli import _saved_mldsa_key

    owner = rule("job.cardVerify", card=card)["owner"]
    said = vitals_keys(card, owner_mldsa=_saved_mldsa_key(owner))
    return (said.get("keys") or {}).get("mldsa")


def _again(command: str, vitals_did: Optional[str], both: bool) -> str:
    """``command`` with the vitals options it was run with."""
    named = f" --vitals-did {vitals_did}" if vitals_did else ""
    return command + named + ("" if both else " --no-require-post-quantum")


def _card_file(path: Optional[str]) -> Dict[str, Any]:
    """A job card file you signed, for --card."""
    if not path:
        raise SystemExit(
            "vouch job approve: with --vitals, name the job's card too: --card <card file>"
        )
    card = _yours_checked(_read_json(path, "card"))
    if card is None:
        raise SystemExit(
            f"vouch job approve: {path} is not a job card signed by an identity on this computer"
        )
    return card


def cmd_job_approve_at_vitals(args: Any) -> int:
    """``vouch job approve <n> --vitals URL --card FILE``: read request n at
    the vitals service that counts the card, show it, and keep your signed
    yes there. It is used once, at whichever server the call comes to."""
    card = _card_file(getattr(args, "card", None))
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    try:
        command = f"vouch job approve {args.n} --vitals {args.vitals} --card {args.card}"
        store = _vitals_store(
            args.vitals, card, getattr(args, "vitals_did", None), command, _both(args)
        )
        try:
            filed = store.requests_as(owner, card, args.n)
        except ValueError as e:
            raise SystemExit(f"vouch job approve: {e}") from None
        request = next((r for r in filed if r.get("n") == args.n and not r.get("used")), None)
        if request is None:
            raise SystemExit(
                f"vouch job approve: there is no open request {args.n} for this card at "
                f"{args.vitals}"
            )
        if not _ask_about(args.n, request):
            return 1
        again = _inbox_check(args)
        try:
            approve_request(owner, store, args.n, card)
        except NotConfirmed as e:
            raise SystemExit(_not_confirmed("yes", e, again)) from None
        except ValueError as e:
            raise SystemExit(f"vouch job approve: {e}") from None
        # A second, signed read: the request now holds the yes.
        try:
            kept = store.requests_as(owner, card, args.n)
        except ValueError as e:
            raise SystemExit(_not_confirmed("yes", e, again)) from None
        if not any(r.get("n") == args.n and (r.get("approved") or r.get("used")) for r in kept):
            raise SystemExit(
                _not_confirmed("yes", "the vitals service does not show it on the request", again)
            )
    finally:
        _forget(owner)
    print(f"Approved request {args.n}, once, at {args.vitals}.")
    return 0


def _not_confirmed(what: str, why: Any, again: str) -> str:
    """The words for a stop or yes the vitals service did not confirm."""
    if what == "stop":
        lead = "The stop is NOT confirmed, so the job may still be running."
    else:
        lead = "The yes is NOT confirmed, so the call may not run."
    return f"{lead}\nWhy: {why}.\nCheck again with: {again}"


def stop_at_vitals(
    card_path: str,
    url: str,
    vitals_did: Optional[str] = None,
    both: bool = True,
    card: Optional[Dict[str, Any]] = None,
) -> str:
    """``vouch revoke <card file> --vitals URL``: sign the owner's stop of the
    card and send it to the vitals service that counts it. Every guard that
    counts there refuses the card's calls from its next one on. ``card`` is
    the card already read from ``card_path`` and checked, when there is one.
    Returns the card's store id."""
    from vouch.job import sign_stop

    if card is None:
        card = _yours_checked(_read_json(card_path, "card"))
    if card is None:
        raise SystemExit(
            f"vouch revoke: {card_path} is not a job card signed by an identity on this computer"
        )
    command = f"vouch revoke {card_path} --vitals {url}"
    store = _vitals_store(url, card, vitals_did, command, both)
    # Sending the same card's stop again changes nothing more, so the check
    # is the same command.
    again = _again(command, vitals_did, both)
    # A stop only stops: an unlocked owner key may sign one.
    owner, _ = _owner(True, False)
    try:
        store.stop(sign_stop(owner, card), card)
    except NotConfirmed as e:
        raise SystemExit(_not_confirmed("stop", e, again)) from None
    except ValueError as e:
        raise SystemExit(f"vouch revoke: {e}") from None
    finally:
        _forget(owner)
    # A second, signed look: the vitals service says the card is stopped.
    looked = store.look_card(card)
    if looked != "stopped":
        why = (
            "the vitals service gave no signed answer to the check"
            if looked == "unavailable"
            else "the vitals service says the job still runs"
        )
        raise SystemExit(_not_confirmed("stop", why, again))
    return store.store_id


def cmd_job_watch(args: Any, card_path: str) -> int:
    """``vouch job watch <card file> [--vitals URL] [--once]``: the job's
    family, live, read as its owner from the vitals service that counts it,
    with the link to the live page. Read-only."""
    from vouch.cli._watch import watch
    from vouch.servers.vitals.flags import DEFAULT_VITALS_PORT

    card = _yours_checked(_read_json(card_path, "card"))
    if card is None:
        raise SystemExit(
            f"vouch job watch: {card_path} is not a job card signed by an identity on this computer"
        )
    url = getattr(args, "vitals", None) or f"http://127.0.0.1:{DEFAULT_VITALS_PORT}"
    command = f"vouch job watch {card_path} --vitals {url}"
    store = _vitals_store(url, card, getattr(args, "vitals_did", None), command, _both(args))
    # A read only reads: an unlocked owner key may sign it.
    owner, _ = _owner(True, False)
    try:
        return watch(store, owner, card, once=bool(getattr(args, "once", False)))
    except ValueError as e:
        raise SystemExit(f"vouch job watch: {e}") from None
    finally:
        _forget(owner)


def cmd_job_unfreeze(args: Any) -> int:
    """``vouch job unfreeze <agent did> --vitals URL --card FILE``: lift the
    job pass freeze of one agent of your job with your signed word. A
    vitals service freezes an agent when it sees two holders of its key, or
    when the agent crashed and came back while its old session still looked
    live."""
    card = _card_file(getattr(args, "card", None))
    did = args.did
    command = f"vouch job unfreeze {did} --vitals {args.vitals} --card {args.card}"
    store = _vitals_store(
        args.vitals, card, getattr(args, "vitals_did", None), command, _both(args)
    )
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    # Sending it again lifts the freeze if it is still there, and says so
    # if it is not: the check is the same command.
    again = _again(command, getattr(args, "vitals_did", None), _both(args))
    try:
        lifted = store.unfreeze(owner, card, did)
    except NotConfirmed as e:
        raise SystemExit(
            f"The unfreeze is NOT confirmed, so the agent may still get no job pass.\n"
            f"Why: {e}.\nCheck again with: {again}"
        ) from None
    except ValueError as e:
        raise SystemExit(f"vouch job unfreeze: {e}") from None
    finally:
        _forget(owner)
    if not lifted:
        print(f"{did} is not frozen at {args.vitals}.")
    else:
        print(f"{did} may get job passes again at {args.vitals}.")
    return 0


def cmd_job_approve(args: Any) -> int:
    """``vouch job approve <n>``: show the exact call first, then sign the yes."""
    if getattr(args, "vitals", None):
        return cmd_job_approve_at_vitals(args)
    store_id, request = _find_request(args.n, args.job)
    card = _card_of(store_id)
    if card is None:
        raise SystemExit(
            f"vouch job: the card of {store_id} is not on this computer, or it is not one you "
            f"signed. The card should be in {os.path.join(jobs_folder(), store_id, CARD_FILE)}: "
            "the service that counts this job keeps it there with keep_card(card) on its "
            "FileJobStore."
        )
    if not _ask_about(args.n, request):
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


#: What a request file holds: the request a device filed, and the card when
#: the device keeps it.
REQUEST_FILE_KEYS = {"request", "card"}
#: What a yes file holds: the owner's signed approval, its request and card.
YES_FILE_KEYS = {"approval", "request", "card"}


def _write_file(path: str, held: Dict[str, Any]) -> None:
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(held, f, indent=2, ensure_ascii=False)
    except OSError as e:
        raise SystemExit(
            f"vouch job: {path} could not be written ({e}). Run it from a folder you can write to"
        ) from None


def _read_file_of(path: str, keys: set, what: str, made_by: str) -> Dict[str, Any]:
    held = _read_json(path, what)
    if (
        not isinstance(held, dict)
        or not set(held) <= keys
        or not isinstance(held.get("request"), dict)
    ):
        raise SystemExit(f"vouch job: {path} is not a {what} file. {made_by}")
    return held


def cmd_job_export(args: Any) -> int:
    """``vouch job --export <n>``: write a waiting request to a file, for a
    device with no link to the owner."""
    store_id, request = _find_request(args.export, args.job)
    if request.get("approved"):
        raise SystemExit(
            f"vouch job: request {args.export} is approved already. The agent's next try of that "
            "call goes through"
        )
    held: Dict[str, Any] = {"request": request}
    try:
        with open(os.path.join(jobs_folder(), store_id, CARD_FILE), encoding="utf-8") as f:
            held["card"] = json.load(f)
    except (OSError, ValueError):
        pass  # the owner's computer has the card it signed
    out = os.path.abspath(f"{store_id}-request-{args.export}.json")
    _write_file(out, held)
    print(
        f"Wrote request {args.export} to {out}\n"
        "Carry it to the job's owner, who runs: "
        f"vouch job approve --file {shlex.quote(os.path.basename(out))}"
    )
    return 0


def _owners_card(held: Dict[str, Any], request: Dict[str, Any]) -> Dict[str, Any]:
    """The card a request is for: the one in the file, or one kept on this
    computer, and either way one you signed."""
    card = _yours_checked(held.get("card")) if held.get("card") is not None else None
    if card is None:
        for store_id in _stores():
            kept = _card_of(store_id)
            resource = (
                ((kept or {}).get("credentialSubject") or {}).get("intent", {}).get("resource")
            )
            if kept is not None and card_id_of(resource) == request.get("cardId"):
                card = kept
                break
    if card is None:
        raise SystemExit(
            "vouch job: this request is for a job card that is not on this computer, or not one "
            "you signed. Run this where you made the job"
        )
    return card


def cmd_job_approve_file(args: Any) -> int:
    """``vouch job approve --file <request file>``: show the exact call, then
    sign the yes as a file to carry back. Needs no connection."""
    held = _read_file_of(
        args.file,
        REQUEST_FILE_KEYS,
        "request",
        "Make one on the device with: vouch job --export <request number>",
    )
    request = held["request"]
    card = _owners_card(held, request)
    if not _ask_about(request.get("n"), request):
        return 1
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    try:
        approval = sign_approval(owner, card, request)
    except ValueError as e:
        raise SystemExit(f"vouch job approve: {e}") from None
    finally:
        _forget(owner)
    stem = args.file[: -len(".json")] if args.file.endswith(".json") else args.file
    out = os.path.abspath(f"{stem}.yes.json")
    _write_file(out, {"approval": approval, "request": request, "card": card})
    print(f"Signed your yes to request {request.get('n')}, once: {out}")
    if not request.get("store"):
        print("It was filed at the job's own counter, so the yes lasts 5 minutes.")
    print(
        "Carry it back to the device and run there: "
        f"vouch job --import {shlex.quote(os.path.basename(out))}"
    )
    return 0


def cmd_job_import(args: Any) -> int:
    """``vouch job --import <yes file>``: keep the owner's yes at the counter
    that filed the request, so the agent's next try of that exact call goes
    through, once. The core checks the yes is the card owner's, for that
    request, before it is kept."""
    held = _read_file_of(
        args.import_file,
        YES_FILE_KEYS,
        "yes",
        "The owner makes one with: vouch job approve --file <request file>",
    )
    request, card = held["request"], held.get("card")
    if not isinstance(card, dict) or not isinstance(held.get("approval"), dict):
        raise SystemExit(f"vouch job: {args.import_file} holds no signed yes and card")
    counted = (job_of(card) or {}).get("countedAt") or {}
    store_id = request.get("store") or counted.get("store")
    if store_id not in _stores():
        raise SystemExit(
            f"vouch job: the counter {store_id} that filed this request is not on this "
            "computer. Run this on the device that filed it"
        )
    store = FileJobStore(store_id)
    mine = next(
        (
            r
            for r in store.read().get("requests") or []
            if r.get("requestId") == request.get("requestId")
        ),
        None,
    )
    if mine is None:
        raise SystemExit(f"vouch job: {store_id} has no request {request.get('n')} like this one")
    try:
        store.approve(mine["n"], held["approval"], card)
    except ValueError as e:
        raise SystemExit(f"vouch job: this yes does not check out: {e}") from None
    print(
        f"Kept the owner's yes to request {mine['n']} at {store_id}. The agent's next try of that "
        "exact call goes through, once.\n"
        f"To see it: vouch job --job {store_id}"
    )
    return 0


#: What a stop file holds: the owner's signed stop and the card it stops.
STOP_FILE_KEYS = {"stop", "card"}


def stop_job_of(path: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """For ``vouch revoke <card file>`` and ``vouch revoke <stop file>``.

    A card file counts only when its card checks out: signed by an identity
    saved here. Then the job is stopped there (every call under
    the card is refused from the next one on, free ones too), and when the
    card lists devices that count on their own, a stop file for them is
    signed beside the card with the owner's key. When the copy kept beside
    the counter differs, the job is stopped all the same, with a note. A
    card file that names a counter here but does not check out stops
    nothing, and the error gives the ``vouch revoke st_...`` command
    instead.

    A stop file (``{stop, card}``, which the line above writes): check the
    owner's signature and stop every counter of that card on this computer.
    Nothing else can stop a job here, so a stop file that does not check out
    stops nothing.

    Returns the store ids stopped here ("" when only a stop file was
    written, None when nothing of the card is here), and the checked card
    (None when the file holds no card that checks out), read once, for the
    rest of ``vouch revoke`` to use in place of the file.

    Raises:
      SystemExit: the card names a job on this computer, and was not signed by
        an identity saved here.
    """
    try:
        with open(path, encoding="utf-8") as f:
            held = json.load(f)
    except (OSError, ValueError):
        return None, None
    if isinstance(held, dict) and set(held) == STOP_FILE_KEYS:
        return _apply_stop_file(held), None
    job = job_of(held) if isinstance(held, dict) else None
    if job is None:
        return None, None
    store_id = (job.get("countedAt") or {}).get("store")
    here = isinstance(store_id, str) and store_id in _stores()
    card = _yours_checked(held)
    if here and card is None:
        raise SystemExit(
            f"vouch revoke: this card file was not signed by an identity saved on this computer, "
            f"so it stops nothing. To stop the job it names: vouch revoke {store_id}"
        )
    if card is None:
        print(
            "Note: this card was not signed by an identity saved on this computer, so it stops "
            "no job here.",
            file=sys.stderr,
        )
        return None, None
    if here and _card_of(store_id) != card:
        # Your own card: stopping only ever stops, so it stops its job all the same.
        print(
            f"Note: the copy of this card kept beside the job {store_id} was changed. The job "
            "is stopped all the same.",
            file=sys.stderr,
        )
    return stop_job_card(card, path), card


def stop_job_card(card: Dict[str, Any], card_path: str) -> Optional[str]:
    """Stop the job of ``card``, a card that already checked out: its
    counter here, and a signed stop file beside ``card_path`` for the devices
    that count on their own. Returns as :func:`stop_job_of` does."""
    counted = (job_of(card) or {}).get("countedAt") or {}
    store_id = counted.get("store")
    stopped = None
    if isinstance(store_id, str) and store_id in _stores():
        FileJobStore(store_id).stop()
        stopped = store_id
    if counted.get("alone"):
        written = _write_stop_file(card, card_path)
        if written is not None:
            print(
                f"Wrote the signed stop for the devices that count on their own: {written}\n"
                f"Carry it to each one and run there: vouch revoke {shlex.quote(written)}"
            )
            if stopped is None:
                return ""
    return stopped


#: A job's id as ``vouch job`` prints it: ``st_`` and 16 bytes in base58.
JOB_ID = re.compile(r"st_[1-9A-HJ-NP-Za-km-z]{16,30}")


def job_card(job_id: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    """For ``vouch revoke st_...``: the path of that job's card file on this
    computer, and its card once it checks out (signed by an identity saved
    here, naming this job's counter), read once. The card is None when the
    job is here but its card does not check out: the caller stops the
    counter by its id alone.

    Raises:
      SystemExit: there is no such job on this computer.
    """
    if job_id not in _stores():
        raise SystemExit(
            f"vouch revoke: there is no job {job_id} on this computer. See the jobs with: vouch job"
        )
    return os.path.join(jobs_folder(), job_id, CARD_FILE), _card_of(job_id)


def stop_job_by_id(job_id: str) -> None:
    """Stop the counter of the job ``job_id`` on this computer, with no card."""
    FileJobStore(job_id).stop()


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


def _inbox_check(args: Any) -> str:
    """The read that shows whether a pause, a go-on or a yes was kept: the
    inbox lists each pause in effect, with its id, and each request that
    still waits for a yes. (The watch shows neither pause ids nor
    requests.)"""
    return _again(
        f"vouch job inbox --vitals {args.vitals} --card {args.card}",
        getattr(args, "vitals_did", None),
        _both(args),
    )


def cmd_job_pause(args: Any) -> int:
    """``vouch job pause <agent did> --vitals URL --card FILE``: pause one
    agent of your job, with every helper it made, at the vitals service that
    counts the card. The rest of the job keeps working. A pause only stops,
    so an unlocked owner key may sign it."""
    from vouch.job import sign_pause
    from vouch.job._rules import rule

    card = _card_file(getattr(args, "card", None))
    did = args.did
    command = f"vouch job pause {did} --vitals {args.vitals} --card {args.card}"
    store = _vitals_store(
        args.vitals, card, getattr(args, "vitals_did", None), command, _both(args)
    )
    # The pause id is said before it is sent: when no answer comes, the
    # pause may be kept, and only this id lets the agent go on again.
    pause = rule("job.pauseNew")["pause"]
    resume = _again(
        f"vouch job resume {did} {pause} --vitals {args.vitals} --card {args.card}",
        getattr(args, "vitals_did", None),
        _both(args),
    )
    print(f"Pausing {did} as pause {pause}.")
    owner, _ = _owner(True, False)
    try:
        store.pause(sign_pause(owner, card, did, pause=pause), card)
    except NotConfirmed as e:
        raise SystemExit(
            f"The pause is NOT confirmed, so the agent may still be working.\nWhy: {e}.\n"
            f"Check again with: {_inbox_check(args)}\n"
            f"If it is paused, to let it go on: {resume}"
        ) from None
    except ValueError as e:
        raise SystemExit(f"vouch job pause: {e}") from None
    finally:
        _forget(owner)
    print(f"Paused {did}, with any helper it made. The rest of the job keeps working.")
    print(f"To let it go on: {resume}")
    return 0


def cmd_job_resume(args: Any) -> int:
    """``vouch job resume <agent did> <pause id> --vitals URL --card FILE``:
    let one paused agent of your job go on, with your signed word. It lifts
    that one pause, once."""
    from vouch.job import sign_pause

    card = _card_file(getattr(args, "card", None))
    did, pause = args.did, args.pause
    command = f"vouch job resume {did} {pause} --vitals {args.vitals} --card {args.card}"
    store = _vitals_store(
        args.vitals, card, getattr(args, "vitals_did", None), command, _both(args)
    )
    owner, _ = _owner(args.unlocked_owner_key, _can_fence())
    try:
        store.resume(sign_pause(owner, card, did, pause=pause, resume=True), card)
    except NotConfirmed as e:
        raise SystemExit(
            f"The go-on is NOT confirmed, so the agent may still be paused.\nWhy: {e}.\n"
            f"Check again with: {_inbox_check(args)}"
        ) from None
    except ValueError as e:
        raise SystemExit(f"vouch job resume: {e}") from None
    finally:
        _forget(owner)
    print(f"{did} may go on at {args.vitals}: pause {pause} is lifted.")
    return 0


def cmd_job_inbox(args: Any) -> int:
    """``vouch job inbox --vitals URL --card FILE``: what you should know
    about your job at the vitals service that counts the card, in plain
    words: who is paused and why, the exact command to let each one go on,
    and the requests that wait for you. A read only, so an unlocked owner key
    may sign it."""
    card = _card_file(getattr(args, "card", None))
    command = f"vouch job inbox --vitals {args.vitals} --card {args.card}"
    store = _vitals_store(
        args.vitals, card, getattr(args, "vitals_did", None), command, _both(args)
    )
    owner, _ = _owner(True, False)
    try:
        said = store.inbox_as(owner, card)
    except ValueError as e:
        raise SystemExit(f"vouch job inbox: {e}") from None
    finally:
        _forget(owner)
    for note in said["notes"]:
        print(f"- {note.get('words')}")
    say_yes = _again(
        f"vouch job approve {{n}} --vitals {args.vitals} --card {args.card}",
        args.vitals_did,
        _both(args),
    )
    for line in rule("job.requests", requests=said["requests"], command=say_yes)["lines"]:
        print(line if line.startswith("  - ") else f"- {line}")
    if not said["notes"] and not said["requests"]:
        print("Nothing waits for you: nobody in this job is paused.")
    elif said["open"] > len(said["requests"]):
        print(f"{said['open']} requests wait in all; the newest are shown.")
    return 0


def add_parser(subparsers: Any) -> None:
    """``vouch job``: start a job, show the jobs, or ``approve <n>``."""
    p = subparsers.add_parser(
        "job",
        help="Give an agent one job card: what it may do freely, so many times, or after asking you",
        description=(
            "Give an agent a job card: the limits you write in a file (--limits), or a draft "
            "from your prompt's words for you to check. It is shown, signed with your key on "
            "Yes, and the agent runs under it. With no prompt, show the jobs on this computer. "
            "vouch job approve N says yes to request N. vouch job watch <card file> shows the "
            "job's family live, from the vitals service that counts it, with a link to the live "
            "page. To stop a job: vouch revoke <its id or card file>."
        ),
    )
    p.add_argument(
        "words",
        nargs="*",
        metavar="prompt",
        help="What the agent is to do, in your words; or: approve N; unfreeze DID; pause DID; "
        "resume DID PAUSE_ID; inbox; or: watch <card file>",
    )
    p.add_argument(
        "--limits",
        metavar="FILE",
        help="Your own limits for the job, as job card YAML (free, limited, ask_first). "
        "Without it, the prompt gives a draft card for you to check",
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
        help="Extra path the agent may read and run, such as a toolchain. A Python agent's own "
        "Python and virtual environment are added on their own",
    )
    p.add_argument(
        "--rw", action="append", default=[], metavar="PATH", help="Extra path the agent may change"
    )
    p.add_argument("--target", default="default", help="The guard's target name (default: default)")
    p.add_argument(
        "--job", metavar="ID", help="The job (st_...), for approve, --export and the view"
    )
    p.add_argument(
        "--export",
        type=int,
        metavar="N",
        help="Write waiting request N to a file, to carry to the owner (a device on its own)",
    )
    p.add_argument(
        "--import",
        dest="import_file",
        metavar="FILE",
        help="Keep the owner's yes from a file at this counter, so that call goes through once",
    )
    p.add_argument(
        "--file",
        metavar="FILE",
        help="With approve: sign your yes to a request file, as a file, with no connection",
    )
    p.add_argument(
        "--vitals",
        metavar="URL",
        help="With approve, unfreeze, pause, resume, inbox or watch: the vitals service that counts "
        "the job for its servers (vouch vitals --counter); give --card too, except for watch. "
        "Default for watch: http://127.0.0.1:8088",
    )
    p.add_argument(
        "--once",
        action="store_true",
        help="With watch: print the family once and stop, instead of following it live",
    )
    p.add_argument("--card", metavar="FILE", help="With --vitals: the job's card file")
    p.add_argument(
        "--vitals-did",
        metavar="DID=KEY",
        help="With --vitals: the vitals service's did:key and its ML-DSA key, as `vouch vitals` "
        'prints them ("keys") when it starts. Its answers must be signed with both',
    )
    p.add_argument(
        "--no-require-post-quantum",
        dest="require_post_quantum",
        action="store_false",
        help="With --vitals: take the vitals service's answers on one signature, for a service on "
        "an older version. Every answer needs two by default",
    )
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
    export, import_file, file = (
        getattr(args, "export", None),
        getattr(args, "import_file", None),
        getattr(args, "file", None),
    )
    if file is not None and words != ["approve"]:
        raise SystemExit(
            "vouch job: --file goes with approve, as in: vouch job approve --file <request file>"
        )
    if export is not None or import_file is not None:
        if words or command is not None or (export is not None and import_file is not None):
            raise SystemExit(
                "vouch job: give --export N or --import FILE on its own, as in: "
                "vouch job --export 7"
            )
        return cmd_job_export(args) if export is not None else cmd_job_import(args)
    if words == ["approve"] and file is not None and command is None:
        return cmd_job_approve_file(args)
    if words[:1] == ["watch"] and command is None:
        if len(words) != 2:
            raise SystemExit(
                "vouch job watch: name the job's card file, as in: "
                "vouch job watch card.json --vitals http://127.0.0.1:8088"
            )
        return cmd_job_watch(args, words[1])
    if words[:1] == ["unfreeze"] and command is None:
        if len(words) != 2 or not words[1].startswith("did:"):
            raise SystemExit(
                "vouch job unfreeze: give the agent's DID, as in: "
                "vouch job unfreeze did:key:z6Mk... --vitals URL --card FILE"
            )
        if not getattr(args, "vitals", None):
            raise SystemExit("vouch job unfreeze: give --vitals URL and --card FILE")
        args.did = words[1]
        return cmd_job_unfreeze(args)
    if words[:1] in (["pause"], ["resume"]) and command is None:
        verb = words[0]
        shape = "did:key:z6Mk..." + (" pz_..." if verb == "resume" else "")
        wanted = 2 if verb == "pause" else 3
        if len(words) != wanted or not words[1].startswith("did:"):
            raise SystemExit(
                f"vouch job {verb}: give the agent's DID"
                + (" and the pause id" if verb == "resume" else "")
                + f", as in: vouch job {verb} {shape} --vitals URL --card FILE"
            )
        if not getattr(args, "vitals", None):
            raise SystemExit(f"vouch job {verb}: give --vitals URL and --card FILE")
        args.did = words[1]
        if verb == "pause":
            return cmd_job_pause(args)
        args.pause = words[2]
        return cmd_job_resume(args)
    if words == ["inbox"] and command is None:
        if not getattr(args, "vitals", None):
            raise SystemExit("vouch job inbox: give --vitals URL and --card FILE")
        return cmd_job_inbox(args)
    if words[:1] == ["approve"] and command is None:
        if len(words) != 2 or not words[1].isdigit():
            raise SystemExit(
                "vouch job approve: give the request's number, as in: vouch job approve 7"
            )
        args.n = int(words[1])
        return cmd_job_approve(args)
    if not words and getattr(args, "limits", None):
        args.prompt = ""
        return cmd_job_start(args)
    if not words:
        if command is not None:
            raise SystemExit('vouch job: say what the agent is to do, as in: vouch job "<prompt>"')
        return cmd_job_show(args)
    args.prompt = " ".join(words)
    return cmd_job_start(args)
