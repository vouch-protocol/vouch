"""A "use it when" note for every ``vouch`` flag.

The developer reference on the website and the knowledge base list these
under each flag. Each note says when you would reach for the flag, gives one
concrete case, and names any catch. The test in ``tests/test_cli_use_when.py``
fails when a flag has no note, or a note names a command or flag that no
longer exists.

Keys are the command path ("policy init" for ``vouch policy init``, "" for the
flags every command shares), then the flag exactly as the reference shows it.
"""

from __future__ import annotations

from typing import Dict

_KEY_FORMS = (
    "Use it when the key is not the one 'vouch init' saved, such as a key file on a build "
    "server. Give it as a file path or ephemeral. "
    "The key itself never goes on the command line."
)

#: Notes by command path, then by the flag as the reference prints it.
USE_WHEN: Dict[str, Dict[str, str]] = {
    "": {
        "-v, --verbose": (
            "Use it when a command fails and the message is not enough: it turns on debug "
            "logging, so you can see which step went wrong before you ask for help."
        ),
        "--version": (
            "Use it when you report a problem or check a build machine: it prints the installed "
            "vouch-protocol version and does nothing else."
        ),
    },
    "init": {
        "--domain DOMAIN": (
            "Use it when other people need to check your agent from your own website, for example"
            " agents.acme.com. You make a did:web identity, then host the DID document it names "
            "at /.well-known/did.json. Without the flag you get a did:key, which needs nothing "
            "hosted."
        ),
        "--webvh DOMAIN": (
            "Use it when you want a did:web style identity that keeps a history of its own key "
            "changes. Run 'vouch did-log' afterwards and host the log it writes next to the "
            "identity."
        ),
        "--env": (
            "Use it when a program wants the identity as environment variables: a container or a "
            "CI job that reads VOUCH_DID and VOUCH_KEY. It makes and saves an identity first if "
            "you have none. The output holds your private key, so keep it out of logs."
        ),
        "--add-post-quantum-key": (
            "Use it when an identity you already made should also sign with a post-quantum key, "
            "for example before you serve its DID document with --post-quantum. It adds that key "
            "and changes nothing else."
        ),
        "--slh-dsa": (
            "Use it with --add-post-quantum-key when you want a third, hash-based signature next "
            "to the ML-DSA one. Credentials signed with post-quantum proofs then carry three "
            "proofs and are about 10 KB larger; ordinary signing is unchanged."
        ),
        "--post-quantum-suite SUITE": (
            "Use it when a rule you follow asks for the stronger ML-DSA-65 key. Most people keep "
            "the default, ML-DSA-44, which is smaller and faster to check."
        ),
        "--did DID": (
            "Use it when you have saved more than one identity and need to say which one: to add "
            "the post-quantum key to it, or to print it with --env."
        ),
        "--replace-old-identity": (
            "Use it when vouch init says your identity was made before Vouch Protocol 5.0. It "
            "keeps the old file with .before-5.0 added to its name and makes the identity again "
            "with both keys."
        ),
        "--yes, -y": (
            "Use it when nobody is at the keyboard: a CI job, a Dockerfile, a setup script. It "
            "asks no questions. The key's lock goes to the OS vault; with no vault, set "
            "VOUCH_KEY_PASSPHRASE first or nothing is saved. A person at a terminal is asked for a "
            "passphrase instead."
        ),
        "--no-passphrase": (
            "Use it on a throwaway machine, such as a test container, with no OS vault, where a "
            "passphrase only gets in the way. The key is saved in plain text, readable only by "
            "you, even when VOUCH_KEY_PASSPHRASE is set."
        ),
    },
    "whoami": {
        "--did DID": (
            "Use it when you have saved several identities and want to confirm that one of them "
            "is really on this machine. It must be saved here, or the command fails."
        ),
        "--keys": (
            "Use it when someone gives you permission or trusts what you sign. A did:key names "
            "one of your keys alone, and this line names them all. Send it as a file: vouch "
            "whoami --keys > agent.txt. Nothing in it is secret."
        ),
        "--mldsa-key": (
            "Use it when a program needs your ML-DSA key alone, with no DID in front. To give "
            "your keys to a person, use --keys."
        ),
    },
    "did-document": {
        "--did DID": (
            "Use it when you have saved several identities and need the DID document for one of "
            "them. Without it the command uses VOUCH_DID, or the only saved identity."
        ),
        "--post-quantum, --no-post-quantum": (
            "The key is listed by default, and verifiers then require both proofs on everything "
            "this DID signs. Use --no-post-quantum only for a DID that signs with Ed25519 alone, "
            "such as one whose key sits in a cloud key service."
        ),
        "--out FILE": (
            "Use it when you are about to upload the file: write did.json here, then put it at "
            "/.well-known/did.json on your domain. Without it the document is printed."
        ),
    },
    "did-log": {
        "--did DID": (
            "Use it when you have more than one did:webvh identity saved and the command cannot "
            "tell which log you want."
        ),
        "--out FILE": (
            "Use it when you are about to host the log: write did.jsonl here, then upload it next"
            " to your DID. Without it the log is printed."
        ),
    },
    "sign": {
        "--json": (
            "Use it when the action needs more than a name. Pass a whole intent, such as "
            '{"action": "read", "target": "calendar", "resource": "calendar:today"}. Anything you'
            " leave out gets a default."
        ),
        "--key KEY": _KEY_FORMS,
        "--did DID": (
            "Use it when you have saved several identities and want to sign as one of them, for "
            "example the agent identity and not your personal one."
        ),
        "--valid-for DURATION": (
            "Use it when the default five minutes is wrong for the job. Ask for 30s on a single "
            "API call, or 2h for a batch that runs a while. A shorter credential is worth less to"
            " anyone who steals it."
        ),
        "--header": (
            "Use it when you are sending the credential in an HTTP request. It prints the line "
            "with the Vouch-Credential: prefix, ready to paste into a curl call. It cannot be "
            "used when signing a grant under another grant, which outputs a list."
        ),
        "--parent FILE": (
            "Use it when your agent acts under a grant someone gave it. Point at that grant file,"
            " or at a grant chain file, and the credential carries it. When the intent names a "
            "delegatee, the output is the grant chain to hand on."
        ),
        "--no-parent": (
            "Use it when VOUCH_GRANT is set and this one signature is not under that grant, such "
            "as a statement you make for yourself."
        ),
        "--post-quantum, --no-post-quantum": (
            "A signed call carries both proofs by default. Use --no-post-quantum only when the "
            "key you sign with has no post-quantum key, and the verifier sets requirePostQuantum "
            "to false."
        ),
    },
    "delegate": {
        "--to AGENT": (
            "Use it to name who receives the grant. Give the agent.txt the agent made with vouch "
            "whoami --keys: the grant then names its post-quantum key, and a server that knows "
            "your keys needs nothing else. A DID works too. For a did:key that is not saved on "
            "this computer, each server must then pin the agent's key."
        ),
        "--action ACTION": (
            "Use it to limit what the grant allows. Give one action, such as read, or a comma-"
            "separated list. The delegatee can do nothing outside it."
        ),
        "--resource RESOURCE": (
            "Use it to limit where the grant applies. reports covers reports and anything under "
            "reports/, such as reports/q3. It is a plain prefix, so reports does not cover "
            "reports-archive."
        ),
        "--target TARGET": (
            "Use it when the grant is for one named service, such as an API host. You can leave "
            "it off when the action and resource already say enough."
        ),
        "--parent FILE": (
            "Use it when you hold a grant yourself and want to pass part of it on. Give your "
            "grant file or grant chain file. The output is the whole chain to hand the delegatee,"
            " and it can only be narrower than yours."
        ),
        "--no-parent": (
            "Use it when VOUCH_GRANT is set and you want a grant that starts with you, not one "
            "made from the grant you were given."
        ),
        "--valid-for DURATION": (
            "Use it to choose how long the grant works. In code a grant lasts 5 minutes unless "
            "you give `valid_seconds`; `vouch delegate` gives 1 hour unless you give "
            "`--valid-for`. Ask for 30m for a quick task, 8h for a work day or 30d for a month. "
            "When it ends the delegatee has to ask again."
        ),
        "--max-spend AMOUNT": (
            "Use it when the agent spends something, such as money. 100 means no single action "
            "under the grant may spend more than 100. The server has to know which argument holds "
            'the amount: amount="total" on the tool.'
        ),
        "--status-list URL": (
            "Use it when you may want to take the grant back before it ends, on every server at "
            "once. Give an address on your own website, such as "
            "https://yourcompany.com/status/agents.json. The command says which file to put there."
        ),
        "--new-list": (
            "Use it with --status-list when the command could not reach your website and you never "
            "put a list at that address."
        ),
        "--out FILE": (
            "Use it when you hand the grant over as a file, to a sub-agent's container or a "
            "teammate. Without it the grant is printed."
        ),
        "--post-quantum, --no-post-quantum": (
            "Every grant carries both proofs by default. Use --no-post-quantum only when your key "
            "has no post-quantum key, and whoever checks the grant sets requirePostQuantum to "
            "false."
        ),
        "--key KEY": _KEY_FORMS,
        "--did DID": (
            "Use it when you have saved several identities and want the grant to come from one of"
            " them."
        ),
    },
    "bind": {
        "--out FILE": (
            "Use it when the server reads its bindings from another file. Several agents can be "
            "in one file: each run adds yours, or renews it."
        ),
        "--valid-for DURATION": (
            "Use it when the default of one day is too short. The most is 30d. Run the command "
            "again before it ends: a running server reads the new file by itself."
        ),
        "--key KEY": (
            "Use it when the agent's key is not the saved identity: point at a key file."
        ),
        "--did DID": (
            "Use it when several identities are saved, to say which agent runs in the workspace."
        ),
        "--post-quantum, --no-post-quantum": (
            "Every binding carries both proofs by default. Use --no-post-quantum only when your "
            "key has no post-quantum key, and the server that checks it sets requirePostQuantum "
            "to false."
        ),
    },
    "audit export": {
        "--format {bigquery}": (
            "Use it when you want to look at a robot's or agent's decisions in BigQuery. It writes"
            " one JSON row per decision and a table schema, ready for 'bq load'. The trail's hash"
            " chain is checked first, and a broken trail is not exported."
        ),
        "--out NAME": (
            "Use it when you want the two files somewhere other than vouch-actions.ndjson and "
            "vouch-actions.schema.json, for example robot-actions to match the table name."
        ),
    },
    "verify": {
        "--key KEY": (
            "Use it when you already have the signer's public key and want to check against that "
            "key, not the one the credential points to. For example a key you got from the signer"
            " in person."
        ),
        "--trust DID_OR_DOMAIN": (
            "Use it when you check a delegated credential and need to say whose grants you accept"
            " as the starting point, for example your company's own DID. Repeat it for several. "
            "Without it, the roots in your policy are used. For another agent's did:key, give "
            "its keys file (agent.txt, which vouch whoami --keys > agent.txt makes where that "
            "agent is): it names the DID and both keys, so no --mldsa-key is needed."
        ),
        "--policy FILE": (
            "Use it when the roots you trust live in a policy file other than the default one, "
            "for example a policy shared by your team."
        ),
        "--did-log FILE": (
            "Use it when you check a did:webvh identity that is not hosted yet, or while offline:"
            " read the log from a file instead of fetching it. The log is still checked."
        ),
        "--mldsa-key DID=KEY": (
            "Use it when a did:key signer's credential carries the post-quantum proof: its DID "
            "names the Ed25519 key alone. Repeat it for each signer in a chain. Give the keys "
            "file the signer makes with vouch whoami --keys > agent.txt, or DID=KEY."
        ),
        "--json": (
            "Use it when a script reads the answer: a CI step or a gateway. You get JSON to "
            "parse, not text to read."
        ),
    },
    "history": {
        "--require-post-quantum, --no-require-post-quantum": (
            "A signed head needs both signatures by default. Use --no-require-post-quantum to read "
            "heads made with an older version, which have one."
        ),
        "--audit-trail FILE": (
            "Use it when you want an agent's story from its audit log. Give the JSONL trail and "
            "its entries join the timeline. Repeat it for several logs."
        ),
        "--audit-head FILE": (
            "Use it when you want audit entries shown as verified. A signed head says who wrote "
            "the trail; a hash chain alone does not. The n-th head goes with the n-th --audit-"
            "trail."
        ),
        "--audit-head-key KEY": (
            "Use it when you have the public key of whoever signed the audit heads, and want the "
            "heads checked against exactly that key."
        ),
        "--audit-head-signer DID": (
            "Use it when a person or service you trust signs the heads of the audit trail. Name "
            "its DID, and give its key with --key. A head the agent signed itself never counts."
        ),
        "--flight-recorder FILE": (
            "Use it when the agent kept a flight recorder log, for example a robot that records "
            "what it did. Add the file to the timeline. Repeat for several."
        ),
        "--transparency FILE": (
            "Use it when you hold transparency log receipts and want each event shown with its "
            "proof that it was logged. Repeat for several files."
        ),
        "--grants PATH": (
            "Use it when you want to see who delegated what in the story. Point at a grant file, "
            "or a folder of them. Repeat for more."
        ),
        "--vitals-dir DIR": (
            "Use it when you run a heartbeat vitals service and want its record in the story. Point at"
            " its data directory. Repeat for several vitals services."
        ),
        "--live-passes PATH": (
            "Use it when you want to see which sessions a vitals service vouched for. Point at a "
            "live pass file, or a folder of them. Repeat for more."
        ),
        "--key DID=KEY": (
            "Use it to give the key of any signer you want counted: a grant from anyone other "
            "than the agent, a vitals service's live passes, or a signer that is not a did:key. Give "
            "DID=KEY. DID=mldsa:MULTIKEY adds its post-quantum key, and its records without one"
            " then fail."
        ),
        "--log-key KEY": (
            "Use it when you give --transparency receipts and have the log's public key. The "
            "receipts are then checked against it."
        ),
        "--json": (
            "Use it when a tool reads the history: a report generator or an incident script. You "
            "get JSON, not text."
        ),
    },
    "policy check": {
        "--show": (
            "Use it when a policy behaves oddly and you want to see what was actually read. It "
            "also prints the policy as JSON, after the checks."
        ),
    },
    "trust": {
        "--policy FILE": (
            "Leave it out when you run this in your server's folder: the policy there is found by "
            "itself. Use it for a policy file that is somewhere else."
        ),
        "--mldsa-key DID=KEY": (
            "Use it when a did:key agent holds a grant that does not name its post-quantum key, "
            "or when the policy names the agent itself. Give the line that vouch whoami --keys "
            "prints for it, or a .txt file with it. The policy must trust a root first."
        ),
        "--yes": (
            "Use it when the command stopped to show you that others named in the policy are "
            "affected too, and you want that. It prints the exact command to run."
        ),
    },
    "untrust": {
        "--policy FILE": (
            "Leave it out when you run this in your server's folder: the policy there is found by "
            "itself. Use it for a policy file that is somewhere else."
        ),
        "--yes": (
            "Use it when the command stopped to show you that others named in the policy are "
            "affected too, and you want that. It prints the exact command to run."
        ),
    },
    "job": {
        "--limits FILE": (
            "Use it for most jobs: write the job's limits yourself, as job card YAML (free, "
            "limited, ask_first), and the card is made from them alone. It lasts one hour unless "
            "you add ends_in. Without it, the prompt and --tools give a draft card for you to "
            "check: word rules, no model, and it does not understand the prompt."
        ),
        "--vitals URL": (
            "Use it with approve when the job's guards run on several servers and count at one "
            "vitals service. Your yes is kept there and used once, at whichever server the call "
            "comes to. Give --card too. Use it with watch to follow the job's family at that "
            "vitals service."
        ),
        "--once": (
            "Use it with watch to print the job's family once and stop, for a script or a log, "
            "instead of following it live."
        ),
        "--vitals-did DID=KEY": (
            "Use it with --vitals. Give the did:key and the ML-DSA key of the vitals service, "
            "which vouch vitals prints together when it starts. Only answers signed with both "
            "are believed, so a program in between cannot answer for it."
        ),
        "--no-require-post-quantum": (
            "Use it with --vitals when the vitals service still runs an older version, which "
            "signs its answers with one key."
        ),
        "--card FILE": (
            "Use it with approve --vitals: the card file of the job, so the request is read and "
            "your yes is signed for that card."
        ),
        "--tools FILE": (
            "Use it so the card names your agent's real tools. The file is a JSON list of tool "
            "names, or of objects with name, arguments and an optional label."
        ),
        "--contacts FILE": (
            "Use it when the job mentions people by name, so a send tool is pinned to their "
            "exact address. The file is a JSON list of objects with a name and values, for "
            'example [{"name": "Asha", "values": {"email": "asha@acme.com"}}].'
        ),
        "--workspace DIR": (
            "Use it for a coding job, so file tools stay inside this folder. On Linux the agent "
            "runs inside the fence there."
        ),
        "--ro PATH": (
            "Use it on Linux when the agent must read a folder outside its workspace, such as "
            "data it works on."
        ),
        "--rx PATH": (
            "Use it on Linux when the agent needs a toolchain outside the system folders, such "
            "as ~/.nvm. A Python agent needs no flag: its Python and its virtual environment "
            "are opened for reading and running on their own."
        ),
        "--rw PATH": (
            "Use it on Linux when the agent must change files outside its workspace. Keep it "
            "rare: the fence only protects what you leave out."
        ),
        "--target TARGET": (
            "Give the name your guard uses as its target. A call signed for one target is not "
            "taken at another."
        ),
        "--job ID": (
            "Use it with approve, --export or the view when more than one job runs on this "
            "computer. Leave it out and every job is looked at; a request number open in two "
            "jobs asks you to name one."
        ),
        "--export N": (
            "Use it on a device that counts on its own, with no link to the owner, when a call "
            "waits for the owner's yes. It writes request N to a file and prints the command the "
            "owner runs on it."
        ),
        "--import FILE": (
            "Use it on the device when the owner's yes file comes back. The yes is checked, then "
            "kept, and the agent's next try of that exact call goes through, once."
        ),
        "--file FILE": (
            "Use it with approve when a request came as a file, such as from a drone with no "
            "link. You see the exact call, and your yes is written as a file to carry back. A "
            "yes for a device lasts until the card ends, and only that device can use it."
        ),
        "--unlocked-owner-key": (
            "Use it only where the agent cannot be fenced (not Linux, or no Landlock), your key "
            "has no passphrase, and you accept the risk: the agent runs as you and could read "
            "that key. The card then says so."
        ),
    },
    "connect": {
        "--target NAME": (
            "Leave it out when you have a grant for one server: the grant names it. Otherwise give "
            "the name the server's owner uses. It is what keeps a call you sign for this server "
            "from being used at another."
        ),
        "--resource TOOL=TEMPLATE": (
            "Use it when the server does not say what one of its tools acts on, or when you want "
            "to sign something narrower than it asks for. Give it once for each such tool. It is "
            "kept when you look at the server again. 'TOOL=' goes back to what the server says."
        ),
        "--name NAME": (
            "Use it when the name made from the target does not suit you, for example with a test "
            "and a live server of the same target. Your AI assistant shows its tools under this name."
        ),
        "--policy FILE": (
            "Use it when the AI assistant should stay inside rules of your own too, beside the grant. "
            "A vouch-policy.json that only lies in the folder is not used: it is usually the "
            "server's."
        ),
        "--cert FILE": (
            "Use it when the server asks each caller for a certificate, such as your workspace's. "
            "The file is read again when it changes."
        ),
        "--cert-key FILE": "Use it with --cert when the key is in a file of its own.",
        "--ca FILE": (
            "Use it when the server's certificate comes from your company's own authority. Only "
            "that authority then counts."
        ),
        "--save": (
            "Use it in a script, where there is no terminal. The command then sets the connection "
            "up and prints the lines for your AI assistant, as it does in a terminal."
        ),
    },
    "revoke": {
        "--vitals URL": (
            "Use it with a job card file when the job's guards run on several servers and count "
            "at one vitals service. The stop is signed with your key and sent there, and every "
            "server refuses the job's calls from the next one on."
        ),
        "--vitals-did DID=KEY": (
            "Use it with --vitals. Give the did:key and the ML-DSA key of the vitals service, "
            "which vouch vitals prints together when it starts. Only answers signed with both "
            "are believed, so a program in between cannot answer for it."
        ),
        "--no-require-post-quantum": (
            "Use it with --vitals when the vitals service still runs an older version, which "
            "signs its answers with one key."
        ),
        "--undo": (
            "Use it to let an agent or a grant in again at this server. A grant you took back in "
            "a list on your website stays taken back: give the agent a new grant."
        ),
        "--list [FILE]": (
            "Use it when several servers are to share one list, or when each release of your "
            "server gets a new folder. Run it in the folder of each server's policy, then start "
            "that server again. Whoever is stopped stays stopped. It changes the policy, so put "
            "the same line in the copy you deploy from."
        ),
        "--new-list": (
            "Use it with --list the first time, to make the list that your servers share, or "
            "alone when the policy names a list and there never was one. When a list went "
            "missing, put it back: a new one stops nobody."
        ),
        "--refresh": (
            "Use it once a month when you publish a list of grants on your website "
            "(vouch delegate --status-list). It signs the list again for 30 days and says which "
            "file to put on your web server."
        ),
        "--policy FILE": (
            "Leave it out when you run this in your server's folder: the policy there is found by "
            "itself. Use it for a policy file that is somewhere else."
        ),
    },
    "policy init": {
        "--did DID": (
            "Use it with --signer when the policy is for an identity other than the one "
            "'vouch whoami' prints here: one on another machine, or one of several saved here."
        ),
        "--root ROOT": (
            "Use it to say whose agents may call your server. It is all most servers need: an "
            "agent with a grant from that company may then do what its grant allows, and no "
            "more. With no domain, give the root.txt the owner made with vouch whoami --keys."
        ),
        "--action ACTION": (
            "Use it when this server should allow less than a grant might, for example only "
            "read. Leave it out to let each grant decide."
        ),
        "--resource RESOURCE": (
            "Use it when this server should only open one part of what it has, for example "
            "reports. Leave it out to let each grant decide."
        ),
        "--except PATTERN": (
            "Use it with --resource to keep one part of it closed, for example reports/private. "
            "No other rule and no grant can open that part again for the actions --action "
            "names, or for any action when you leave --action out. Give it more than once to "
            "keep more parts closed."
        ),
        "--target TARGET": (
            "Use it for an HTTP API, which has no name of its own: callers sign for this name. "
            "An MCP server already has a name, so leave it out there."
        ),
        "--signer": (
            "Use it on the machine that signs, for vouch sidecar or vouch mcp-signer. It writes "
            "a rule for the identity saved there, and --action says what that may sign. Run it "
            "again with another action to add that one."
        ),
        "--force": (
            "Use it when you want to start over. It replaces the file that is already there, so "
            "any edits you made to it are lost."
        ),
    },
    "git init": {
        "--no-trailer": (
            "Use it when you want signed commits but no extra line added to your commit messages."
            " The commit hook that adds the trailer is then not installed."
        ),
        "--no-badge": (
            "Use it when you do not want your README touched. The step that offers to add a Vouch"
            " Protocol badge is skipped."
        ),
    },
    "git verify": {
        "-n, --count COUNT": (
            "Use it to check more or fewer commits than the last ten: 100 before a release, or 1 "
            "for the commit you just made."
        ),
        "--strict": (
            "Use it in CI. The command then fails when any checked commit does not verify, so a "
            "bad commit stops the build."
        ),
    },
    "media sign": {
        "-o, --output OUTPUT": (
            "Use it when you want the signed copy at a path you choose, such as an upload folder."
            " Without it the copy sits next to the original with _signed in its name."
        ),
        "-n, --name NAME": (
            "Use it when people viewing the image should see who made it. It sets the signer's "
            "display name."
        ),
        "-e, --email EMAIL": (
            "Use it when viewers should be able to reach the creator. It adds an email address to"
            " the signer details."
        ),
        "--did DID": (
            "Use it when you have saved several identities and want the image signed by one of "
            "them, for example the studio account and not your own."
        ),
        "--key KEY": _KEY_FORMS,
        "--post-quantum, --no-post-quantum": (
            "A record has two signatures by default. Use --no-post-quantum only when the key you "
            "sign with has no post-quantum key. The people who check it then need "
            "--no-require-post-quantum."
        ),
        "--title TITLE": (
            "Use it to give the image a title inside the signed record, for example the name of a"
            " campaign photo."
        ),
        "--pro": (
            "Use it when you want the credential labelled PRO instead of FREE. It is only a label"
            " in the record and unlocks nothing."
        ),
        "--c2pa": (
            "Use it to try the industry C2PA format alongside the Vouch Protocol signature. It "
            "signs with a throwaway test certificate, so C2PA tools show the manifest but not a "
            'trusted signer. Needs the c2pa extra: pip install "vouch-protocol[media]".'
        ),
        "--save-test-ca FILE": (
            "Use it with --c2pa when you try C2PA signing on your own machine. It saves the "
            "throwaway test CA certificate, which you then pass to 'vouch media verify --c2pa "
            "--trust-anchors'. Trust it for local testing only."
        ),
    },
    "media serve": {
        "--host HOST": (
            "Use it when other machines must reach the media server, for example 0.0.0.0 inside a"
            " container. Set VOUCH_MEDIA_TOKEN first (at least 32 characters): beyond this "
            "machine the server starts only with a token. The default, 127.0.0.1, answers only "
            "this machine."
        ),
        "--port PORT": "Use it when 21001 is taken, or when your deployment expects a fixed port.",
        "--policy POLICY": (
            "Use it when the server should follow a policy file kept somewhere else than ./vouch-"
            "policy.json."
        ),
        "--trust-anchors PEM": (
            "Use it when the server verifies C2PA images. Give the CA certificates you trust, "
            "such as the C2PA trust list. With c2pa 0.29 and later, a manifest from a CA that is "
            "not in the file is invalid."
        ),
        "--max-body-bytes MAX_BODY_BYTES": (
            "Use it to change the largest upload the server accepts. Raise it for large photos, "
            "or lower it to protect a small machine. The default is 32 MiB."
        ),
    },
    "media verify": {
        "--json": (
            "Use it when a script reads the result, for example an upload pipeline that rejects "
            "unsigned images."
        ),
        "--c2pa": (
            "Use it when the image carries a C2PA manifest, from a camera or an editing tool, and"
            " not a Vouch Protocol record."
        ),
        "--trust-anchors FILE": (
            "Use it with --c2pa to say which CAs you trust. For local testing, pass the test CA "
            "that 'vouch media sign --c2pa --save-test-ca' wrote. Do not use a test CA for real "
            "checks."
        ),
        "--mldsa-key DID=KEY": (
            "Use it when the signer is a did:key: its DID names the Ed25519 key alone, and the "
            "record has a second signature. The signer prints KEY with vouch whoami --mldsa-key. "
            "You need no key for an identity saved on this machine."
        ),
        "--require-post-quantum, --no-require-post-quantum": (
            "A record needs both signatures by default. Use --no-require-post-quantum for a record "
            "made with an older version, which has one."
        ),
        "--min-version {3.0,3.1,3.2}": (
            "Use it when you want to refuse old records. 3.2 accepts only records that cover the "
            "whole file. Older formats verify with a warning by default."
        ),
    },
    "root init": {
        "--name NAME": (
            "Use it to give the root a name people recognise, such as the name of your company or"
            " lab. It is shown wherever the root is shown."
        ),
        "--scope SCOPE [SCOPE ...]": (
            "Use it to say what the root vouches for, for example ai-agent, robot, or both (the "
            "default). The values are labels your verifiers read; any word is accepted."
        ),
        "--domain DOMAIN": (
            "Use it when the root should be tied to your own domain, as a did:web, so people can "
            "fetch its DID document from your site. Without it the root is a did:key."
        ),
        "--out OUT": (
            "Use it to choose where the Root of Trust credential is written. The default is root-"
            "of-trust.json in the current folder."
        ),
        "--reference": (
            "Use it when you set up a root for testing and want that said on screen. It prints a "
            "notice that this is a self-hosted reference root, and that verifiers must pin its "
            "DID out of band."
        ),
        "--yes, -y": (
            "Use it when nobody is at the keyboard: a CI job or a setup script. It asks no "
            "questions. The key's lock goes to the OS vault; with no vault, set "
            "VOUCH_KEY_PASSPHRASE first or nothing is saved. A person at a terminal is asked for a "
            "passphrase instead."
        ),
        "--no-passphrase": (
            "Use it on a throwaway machine, such as a test container. The key is saved in plain "
            "text, readable only by you, even when VOUCH_KEY_PASSPHRASE is set."
        ),
    },
    "root recognize": {
        "--issuer ISSUER": (
            "Use it to name the issuer the root now recognizes, for example the DID of the team "
            "that enrols your agents."
        ),
        "--actions ACTIONS": (
            "Use it to limit what the issuer is recognized for. The default is "
            "issueAgentIdentity. Give a comma-separated list for more."
        ),
        "--root-did ROOT_DID": (
            "Use it when more than one identity is saved, for example your own did:key next to "
            "the root: it names which one signs the recognition. With a single saved identity you"
            " can leave it off."
        ),
        "--out OUT": (
            "Use it to choose where the recognition credential is written. The default is "
            "recognition.json."
        ),
    },
    "root issue-identity": {
        "--subject SUBJECT": (
            "Use it to name the agent you are vouching for: its DID goes into the identity "
            "credential."
        ),
        "--attr KEY=VALUE": (
            "Use it to bind facts to the agent, such as owner=Acme or team=payments. Repeat it "
            "for several. Verifiers see them as signed claims."
        ),
        "--issuer-did ISSUER_DID": (
            "Use it when more than one identity is saved, for example your own did:key next to "
            "the issuer: it names which one signs. With a single saved identity you can leave it "
            "off."
        ),
        "--out OUT": (
            "Use it to choose where the identity credential is written. The default is "
            "identity.json."
        ),
    },
    "root verify-chain": {
        "--identity IDENTITY": "Use it to point at the agent identity credential you were given, and want checked.",
        "--recognition RECOGNITION": (
            "Use it to point at the credential that shows the issuer is recognized by a root. "
            "Without the link from root to issuer, the identity cannot be traced back."
        ),
        "--root ROOT": (
            "Use it to say which root you trust. Pin the root DID you got from its owner by "
            "another route, because the chain is only as good as that pin."
        ),
        "--action ACTION": (
            "Use it when you also want to check that a particular action credential was made by "
            "this identity. Give its file."
        ),
        "--root-cred ROOT_CRED": (
            "Use it when you have the Root of Trust credential and want it checked for "
            "consistency along with the rest."
        ),
        "--action-required ACTION_REQUIRED": (
            "Use it when the issuer must be recognized for something other than "
            "issueAgentIdentity, which is the default."
        ),
        "--mldsa-key DID=KEY": (
            "Use it for each did:key in the chain (the root, the issuer and the agent): its DID "
            "names the Ed25519 key alone, and the chain carries post-quantum proofs. Each signer "
            "prints KEY with vouch whoami --mldsa-key."
        ),
    },
    "agent enroll": {
        "--agent-did AGENT_DID": (
            "Use it when the agent already has its identity and you attest that one. Without it a"
            " new did:key agent identity is made for you."
        ),
        "--issuer-did ISSUER_DID": (
            "Use it when more than one identity is saved, for example your own did:key next to "
            "the issuer: it names which one signs. With a single saved identity you can leave it "
            "off."
        ),
        "--attr KEY=VALUE": (
            "Use it to bind facts to the agent, such as owner=Acme or env=production. Repeat it "
            "for several."
        ),
        "--recognition RECOGNITION": (
            "Use it to include the credential that shows a root recognizes your issuer. It "
            "travels in the bundle, so a verifier needs nothing more."
        ),
        "--action ACTION": (
            "Use it when the bundle should also carry an action credential, for example the "
            "agent's first signed task. Give its file."
        ),
        "--out OUT": (
            "Use it to choose where the identity bundle is written. The default is identity-"
            "bundle.json."
        ),
        "--yes, -y": (
            "Use it when nobody is at the keyboard, for example a provisioning script. It asks no"
            " questions. A newly generated agent key's lock goes to the OS vault; with no vault, "
            "set VOUCH_KEY_PASSPHRASE first or nothing is saved. A person at a terminal is asked for a "
            "passphrase instead."
        ),
        "--no-passphrase": (
            "Use it when a newly generated agent key should be saved without a passphrase on "
            "purpose, for example in a throwaway test, at a terminal too. The key is saved in "
            "plain text, readable only by you."
        ),
    },
    "agent verify": {
        "--bundle BUNDLE": (
            "Use it to point at the identity bundle an agent handed you, such as the one 'vouch "
            "agent enroll' wrote."
        ),
        "--policy FILE": "Use it when your trusted roots live in a policy file other than the default one.",
        "--root ROOT": (
            "Use it when you want to pin one root DID right on the command line, for a quick "
            "check. Without it the roots in your policy are used."
        ),
        "--action-required ACTION_REQUIRED": (
            "Use it when the issuer must be recognized for something other than "
            "issueAgentIdentity, which is the default."
        ),
        "--mldsa-key DID=KEY": (
            "Use it for each did:key in the bundle whose post-quantum key your policy does not "
            "pin already: its DID names the Ed25519 key alone. Each signer prints KEY with vouch "
            "whoami --mldsa-key."
        ),
    },
    "scan": {
        "--json": (
            "Use it when a tool reads the findings: a dashboard or a ticket-creating script. You "
            "get JSON, not text."
        ),
        "--exit-nonzero-on {critical,high,medium,low}": (
            "Use it in CI to decide what breaks the build. The default fails only on critical "
            "findings. Pick high to be stricter, or low to fail on anything. A file or folder "
            "the scan could not read fails it too, with status 3."
        ),
    },
    "attribute record": {
        "--after AFTER": (
            "Use it when a script has the file's new text in a variable and wants to record the "
            "edit without a temporary file. For a large file, use --after-file."
        ),
        "--after-file AFTER_FILE": (
            "Use it when the new text is already in a file, which is the usual case for a large "
            "edit."
        ),
        "--before BEFORE": (
            "Use it when you have the old text in a variable. Together with the new text it tells"
            " the record which lines changed."
        ),
        "--before-file BEFORE_FILE": (
            "Use it when the old text is in a file, for example a copy you saved before the AI "
            "tool ran."
        ),
        "--model MODEL": (
            "Use it to write down which AI model made the edit, such as the name your AI "
            "assistant reports. It shows up when you ask who wrote a line."
        ),
        "--post-quantum, --no-post-quantum": (
            "The edit is signed with both keys by default. Use --no-post-quantum only when whoever "
            "checks it still runs an older version."
        ),
        "--session SESSION": (
            "Use it when you track several pieces of work apart, for example one session per "
            "branch. Without it the session is VOUCH_ATTRIBUTION_SESSION, else current."
        ),
    },
    "attribute hook": {
        "--session SESSION": (
            "Use it when your editor or AI assistant should log into a named session, such as"
            " one per branch. Without it the session is VOUCH_ATTRIBUTION_SESSION, else current."
        ),
        "--post-quantum, --no-post-quantum": (
            "Each edit is signed with both keys by default. Use --no-post-quantum only when whoever "
            "checks it still runs an older version."
        ),
        "--pre": (
            "Use it when you wire the hook to run before a tool does. It takes a snapshot of the "
            "files first, so the edit that follows can be compared against it."
        ),
    },
    "attribute finalize": {
        "--post-quantum, --no-post-quantum": (
            "The manifest carries both signatures by default. Whoever checks it needs your key "
            "from vouch whoami --mldsa-key. Use --no-post-quantum only when your key signs with "
            "Ed25519 alone."
        ),
        "--commit COMMIT": (
            "Use it when you finalize after committing, to tie the manifest to that commit. "
            "Without it the manifest describes the working tree."
        ),
        "--out OUT": (
            "Use it when the manifest should land where your build or review tool looks for it. "
            "By default it is written to the session's own folder."
        ),
        "--session SESSION": (
            "Use it when you worked in a named session. Without it the session is "
            "VOUCH_ATTRIBUTION_SESSION, else current."
        ),
    },
    "attribute blame": {
        "--manifest MANIFEST": (
            "Use it when you got a signed manifest from somewhere else, such as a pull request, "
            "and want to see who wrote each line in it."
        ),
        "--session SESSION": (
            "Use it to read a named session's manifest. Without it the session is "
            "VOUCH_ATTRIBUTION_SESSION, else current."
        ),
    },
    "attribute verify": {
        "--human-mldsa-key HUMAN_MLDSA_KEY": (
            "Use it when the manifest was signed on another machine. Give the person's "
            "post-quantum key, as vouch whoami --mldsa-key prints it, next to --human-key."
        ),
        "--ai-mldsa-key AI_MLDSA_KEY": (
            "Use it when the AI session ran on another machine. Give the key that vouch attribute "
            "finalize printed there, next to --ai-key."
        ),
        "--require-post-quantum, --no-require-post-quantum": (
            "A manifest needs both signatures by default. Use --no-require-post-quantum for one "
            "made with an older version, which has one."
        ),
        "--manifest MANIFEST": (
            "Use it when the manifest you want checked is a file from someone else, such as one "
            "attached to a pull request."
        ),
        "--human-key HUMAN_KEY": (
            "Use it when you have the human's public key file and want the human signature "
            "checked against exactly that key."
        ),
        "--ai-key AI_KEY": (
            "Use it when you got the AI session's did:key, or its public key file, from outside "
            "the manifest. That is how you check the AI part on a machine that did not make the "
            "edits."
        ),
        "--check-files": (
            "Use it when you hold the files too, for example the checkout of a pull request. It "
            "compares their hashes to the manifest, so a file changed after signing is caught."
        ),
        "--session SESSION": (
            "Use it to check a named session. Without it the session is "
            "VOUCH_ATTRIBUTION_SESSION, else current."
        ),
    },
    "trifecta": {
        "--scopes SCOPES": (
            "Use it when you have no credential file yet and want a quick answer for a set of "
            "capabilities, such as read:email,browse:web,send:email."
        ),
        "--json": (
            "Use it when a tool reads the result, for example a review bot that comments on a "
            "pull request."
        ),
    },
    "grade": {
        "--json": (
            "Use it when a script reads the report, for example a monthly check across all your "
            "domains."
        ),
        "--badge FILE": (
            "Use it when you want to show the grade on your site or README. It writes an SVG "
            "badge you can embed."
        ),
        "--timeout TIMEOUT": (
            "Use it when the domain is slow or far away and the default five seconds is too "
            "short. Raise it to 15 or 30."
        ),
    },
    "run": {
        "--workspace DIR": (
            "Use it when the agent should work in a folder other than the one you are in, such as"
            " a project checkout. It gets full access there, and the fence keeps it away from the"
            " rest."
        ),
        "--ro PATH": (
            "Use it when the agent must read something outside the workspace, such as a shared "
            "dataset. It can read the path but not change it."
        ),
        "--rx PATH": (
            "Use it when the agent needs a program that lives outside the workspace, such as a "
            "Python virtual environment or a toolchain. It can read and run it."
        ),
        "--rw PATH": (
            "Use it when the agent must write somewhere outside the workspace, such as an output "
            "folder. Give only the folder it needs."
        ),
        "--protect PATH": (
            "Use it to name a file or folder the agent must never reach, for example ~/.ssh or a "
            ".env file. The command does not start when the fence would contain it."
        ),
        "--drop-env NAME": (
            "Use it to hide a secret the agent should not see, such as AWS_SECRET_ACCESS_KEY. The"
            " variable is removed from the agent's environment. Repeat for several."
        ),
        "--no-system-paths": (
            "Use it when you want a tighter fence and list every folder the agent may touch "
            "yourself. The system runtime folders are left out, so add what it needs with --rx."
        ),
        "--allow-unfenced": (
            "Use it when you must run on a machine whose kernel cannot enforce the fence, such as"
            " an old Linux. The command runs without the fence, so only use it for an agent you "
            "already trust."
        ),
        "--allow-local-services": (
            "Use it when the agent needs a local service such as Docker or the SSH agent. Those "
            "services can act outside the fence on the agent's behalf, so allow them only when "
            "you must."
        ),
        "--report FILE": (
            "Use it when you want a record of the fence that was applied, for an audit or a bug "
            "report. The record is written outside the fence, where the agent cannot change it."
        ),
        "--plan": (
            "Use it before you run an agent for real. It prints the fence that would be applied "
            "and then exits without running anything."
        ),
        "--grant FILE": (
            "Use it when a signed grant should decide what the agent may do. The kernel enforces "
            "the grant's kernelScope on the agent and everything it starts. Give a grant chain "
            "with the root grant first."
        ),
        "--grant-issuer DID": (
            "Use it with --grant to say who must have issued the root grant, for example your "
            "company's DID. It stops anyone else's grant from being accepted."
        ),
        "--grant-any-issuer": (
            "Use it for a grant you signed yourself for this one run. It accepts a root grant "
            "from any issuer and a grant file the agent could change, and the report shows "
            "issuerPinned: false. Do not use it for grants from other people."
        ),
        "--audit FILE": (
            "Use it when you want to see what the kernel allowed and refused, for example to find"
            " out why an agent failed. Every decision is written as one JSON line, outside the "
            "fence."
        ),
        "--kernel-optional": (
            "Use it with --grant when you accept running with less than the whole grant enforced."
            " By default 'vouch run' refuses to start when the kernel cannot enforce all of it."
        ),
        "--grant-offline": (
            "Use it on a machine with no network, such as an air-gapped lab. The grant's "
            "revocation status is not checked, so a revoked grant would still be accepted."
        ),
        "--allow-privileged-agent": (
            "Use it with --grant when the agent runs as administrator or with capabilities. "
            "Kernel rules cannot hold back such an agent, so use it only when you accept that."
        ),
        "--grant-without-landlock": (
            "Use it with --grant and --allow-unfenced on a kernel without Landlock. Without the "
            "BPF security programs, nothing then keeps the agent out of your other processes."
        ),
        "--breaker-start LABELS": (
            "Use it with a grant whose entries carry breaker labels, when vouch run counts the "
            "agent's input and output wrongly. Pass none when a pipe carries nothing that "
            "matters, or untrusted_input,exfiltration when a program drives the terminal."
        ),
        "--ebpf-helper CMD": (
            "Use it when the vouch-ebpf helper is not on your PATH, or you want to try a build of"
            " it from another folder. It can also come from VOUCH_EBPF_HELPER."
        ),
    },
    "mcp-signer": {
        "--policy PATH": (
            "Use it when the signing rules sit in a file other than your own policy, for example "
            "one per project. A vouch-policy.json in the working folder is never read, so a "
            "project cannot change what you sign by dropping a file in."
        ),
        "--allow-caller-time": (
            "Use it when the tool caller supplies the time on purpose, such as a replay or a test"
            " with a fixed clock. A time far from this server's clock is then accepted, so leave "
            "it off in production."
        ),
        "--traceback": (
            "Use it when the server will not start and the short message is not enough. It prints"
            " the full traceback."
        ),
        "--aat-chain PATH": (
            "Use it when the signer should follow a delegation chain, so the rules come from the "
            "chain's last grant. Give the path to the chain."
        ),
        "--aat-holder-key PATH": (
            "Use it with --aat-chain. It is the PEM key that matches the chain's last grant, used"
            " to prove possession when signing."
        ),
        "--aat-root-key PATH": (
            "Use it with --aat-chain to say which root the chain must start at. Without it the "
            "check refuses everything."
        ),
    },
    "sidecar": {
        "-hybrid": (
            "Leave it on: the credentials it signs carry both proofs, Ed25519 and ML-DSA. Use "
            "-hybrid=false only when the verifiers you call accept Ed25519 alone; it wins over "
            "signing.hybrid in the policy."
        ),
        "-did string": (
            "Use it when the key store holds several identities and the sidecar must sign as one "
            "of them. It can also come from VOUCH_DID. With one identity you can leave it off."
        ),
        "-host string": (
            "Use it when other containers or machines must reach the sidecar, for example 0.0.0.0."
            " Set VOUCH_SIDECAR_TOKEN first. Over plain http the SDK clients send it only to a "
            "private address or a one-word name such as vouch-sidecar. Use https for any other "
            "host. Leave the default when only programs on this machine call it, or when your app "
            "shares the sidecar's network (a pod, or network_mode: service:)."
        ),
        "-port int": (
            "Use it when the default port is taken, or when you run several sidecars on one "
            "machine."
        ),
        "-key file": (
            "Use it when the key is not in the key store: a key file mounted into a container, "
            "a cloud key in AWS or GCP (kms:aws:<key> or kms:gcp:<key "
            "version>), or ephemeral for a test run."
        ),
        "-otel-endpoint string": (
            "Use it when you collect traces, for example from an OpenTelemetry collector at "
            "http://localhost:4318. It also reads OTEL_EXPORTER_OTLP_ENDPOINT."
        ),
        "-verbose": (
            "Use it when you set up or debug: it logs every request and the startup details. "
            "Switch it off again in production, since the log gets long."
        ),
        "-s, -sensitive": "Leave it off. This release refuses to start with it and prints why.",
        "-policy file": (
            "Use it when the policy file is not ./vouch-policy.json in this folder. A policy is "
            "required: 'vouch policy init --signer --action ACTION' writes one that says what "
            "this sidecar signs."
        ),
    },
    "keys convert": {
        "--from-keystore DID": (
            "Use it when you need the identity 'vouch init' saved as a plain key file, for "
            "example to give a sidecar in a container a key to mount."
        ),
        "--from-keyring DID": (
            "Use it when an older release saved your key in the operating system's keyring and "
            "you are moving to key files."
        ),
        "--from-bridge-keyring": (
            "Use it when you used the old signing daemon, vouch-bridge, and want its key as a key"
            " file."
        ),
        "--did DID": (
            "Use it when you convert a bare JWK, which does not say whose it is. The DID is "
            "checked against the key in the other cases."
        ),
        "--out PATH": (
            "Use it to choose where the key file is written. It never overwrites a file that is "
            "already there."
        ),
    },
    "vitals": {
        "--require-post-quantum, --no-require-post-quantum": (
            "A heartbeat needs both signatures by default. Use --no-require-post-quantum while "
            "some of your agents still run an older version, which signs with one."
        ),
        "--post-quantum-passes, --no-post-quantum-passes": (
            "Live passes and count answers carry both signatures by default. Use "
            "--no-post-quantum-passes while a guard still runs an older version, which reads one."
        ),
        "--post-quantum-logs, --no-post-quantum-logs": (
            "The job logs carry both signatures by default. Use --no-post-quantum-logs when the "
            "service's key has no ML-DSA key beside it and you can't add one."
        ),
        "--require-post-quantum-logs, --no-require-post-quantum-logs": (
            "A job log needs both signatures by default. Start once with "
            "--no-require-post-quantum-logs for logs made with an older version. They are signed "
            "again with both."
        ),
        "--require-post-quantum-states, --no-require-post-quantum-states": (
            "A state needs both signatures by default. Use --no-require-post-quantum-states while "
            "an authority still runs an older version, which signs with one."
        ),
        "--did DID": (
            "Use it when the key store holds several identities and the vitals service must run as one"
            " of them. With one identity you can leave it off."
        ),
        "--key KEY": (
            "Use it when the vitals service's key is a file, for example one mounted into a container,"
            " and not in the key store."
        ),
        "--dev": (
            "Use it for a quick local try-out. It uses a random key that is gone when the run "
            "ends, so live passes it made cannot be checked later. It needs --did, for example --dev"
            " --did did:web:localhost."
        ),
        "--create-identity": (
            "Use it on a fresh machine where the key store is empty, such as a new server. It "
            "makes a did:key identity and keeps it, locked with VOUCH_KEY_PASSPHRASE when that is"
            " set, else by the OS vault."
        ),
        "--no-passphrase": (
            "Use it with --create-identity in a container with no OS vault, such as the heartbeat"
            " image, which sets it. The new key is kept with no lock, so keep its folder on a "
            "volume only the service can read. VOUCH_KEY_PASSPHRASE still locks it when set."
        ),
        "--policy FILE": (
            "Use it to say which agents the vitals service accepts, how often they must beat and how "
            "long live passes last. It reads the heartbeat.vitalsService section and "
            "network.allowedHosts."
        ),
        "--host HOST": (
            "Use it when agents on other machines must reach the vitals service: set 0.0.0.0. It "
            "speaks plain HTTP, so put a TLS proxy in front of it for any network use."
        ),
        "--port PORT": (
            "Use it when the default port is taken, or when you run several vitals services on one "
            "machine."
        ),
        "--trusted-authority TRUSTED_AUTHORITIES": (
            "Use it when an authority publishes the state of your agents and the vitals service should"
            " follow it. Give DID=KEY, or a did:key DID alone. Repeat for several, and give every"
            " member of a quorum the same list."
        ),
        "--max-authority-state-seconds MAX_AUTHORITY_STATE_SECONDS": (
            "Use it to cap how long an authority state can be valid. Lower it when you want stale"
            " states refused sooner."
        ),
        "--session-lineage {off,report,enforce}": (
            "Use it to catch a copied agent. With report, problems are recorded and reported. "
            "With enforce, a session that does not follow the agent's last one is refused. Start "
            "with report, and move to enforce once the output is quiet."
        ),
        "--lapse-requires-reset": (
            "Use it when a lapsed session should stay closed until POST /reset clears it, also "
            "after a restart. Off by default: a lapse is no sign of a copy. When lapsed sessions "
            "fill the room for agents you did not list, new ones are turned away: send POST /reset "
            '{"unlisted_lapsed": true}, or list your agents in heartbeat.vitalsService.agents.'
        ),
        "--counter": (
            "Use it when the guards of one job run on different servers: each one counts the job "
            "card's limits here, so the whole family of agents shares one set. Start one vitals "
            "service for each job, and put the store id it prints in the card."
        ),
        "--mldsa-key DID=KEY": (
            "Use it for each did:key agent, so the second signature of its heartbeats can be "
            "checked. Give the key vouch whoami --mldsa-key prints on the agent's machine. With "
            "--counter, give a card owner's key too: then only cards, yeses and stops signed with "
            "that very key count here."
        ),
        "--data-dir DATA_DIR": (
            "Use it when the default ~/.vouch/vitals is wrong for your machine, for example a "
            "mounted volume that survives restarts. Give each vitals service its own folder on a local"
            " disk: replicas do not share revocations."
        ),
    },
    "onboard": {
        "--domain DOMAIN": (
            "Use it when you already know your domain, such as agents.acme.com. The wizard skips "
            "that question."
        ),
        "--tier TIER": (
            "Use it to answer the sidecar tier question ahead of time, so a scripted run does not"
            " stop to ask."
        ),
        "--lang {python,typescript,go}": (
            "Use it to pick the language of the generated tool wiring and verifier in advance, to"
            " match your project."
        ),
        "--out-dir OUT_DIR": (
            "Use it when the generated files should go to a folder such as your project's config "
            "directory. By default they are written to the current folder."
        ),
        "--resume": (
            "Use it after an interruption, such as a closed terminal. It picks up where you "
            "stopped, with your earlier answers."
        ),
        "--reset": (
            "Use it when you want to start again from the first question. It throws away the "
            "saved state of the earlier run."
        ),
        "--non-interactive": (
            "Use it in a script. The wizard asks nothing and takes your presets and the defaults "
            "for the rest."
        ),
        "--quick": (
            "Use it to see a working setup in one command. It asks nothing and always starts "
            "fresh. If you give no --domain, it uses the placeholder agent.example, which you "
            "replace later."
        ),
        "--dry-run": (
            "Use it to see what the wizard would do before it writes anything. Nothing is written"
            " to disk."
        ),
        "--post-quantum, --no-post-quantum": (
            "Both proofs are the default: did.json lists the post-quantum key and the sidecar "
            "signs with both. Use --no-post-quantum only when every verifier you serve still "
            "checks Ed25519 alone."
        ),
        "--no-passphrase": (
            "Use it in a script on a machine with no OS vault, such as a container or CI, when "
            "the new key may sit in a file with no lock. Otherwise the wizard keeps the lock in "
            "the OS vault, or asks for a passphrase at a terminal."
        ),
    },
}
