"""The live family page in a real browser: it loads from a real vitals
service with no console errors, trades its one-time code, follows the
stream, and draws the family at 21 and at 100 agents.

It needs Node, headless Chromium (chrome-headless-shell) and a ``ws``
package, and is skipped without them. ``VOUCH_FAMILY_SHOTS=<folder>`` keeps
the screenshots there.
"""

from __future__ import annotations

import glob
import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from harness import Settings, Swarm, signers_on  # noqa: E402
from test_family_view import _call, _owner_store  # noqa: E402

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "family_page_check.js"
# The real home folder: the tests run with a throwaway HOME.
REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir


def _chrome() -> Optional[str]:
    if os.environ.get("CHROME"):
        return os.environ["CHROME"]
    found = sorted(
        glob.glob(
            os.path.join(
                REAL_HOME,
                ".cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/"
                "chrome-headless-shell",
            )
        )
    )
    return found[-1] if found else None


def _ws() -> Optional[str]:
    candidates = [
        os.environ.get("FV_WS", ""),
        str(HERE.parent.parent / "website/node_modules/next/dist/compiled/ws"),
        os.path.join(REAL_HOME, "vouch-protocol/website/node_modules/next/dist/compiled/ws"),
    ]
    return next((c for c in candidates if c and os.path.isdir(c)), None)


NODE = shutil.which("node")
CHROME = _chrome()
WS = _ws()


def _address_space_capped() -> bool:
    """Chrome reserves far more address space than it uses, and cannot start
    under a cap such as ``ulimit -v``."""
    try:
        import resource
    except ImportError:
        return False
    soft, _ = resource.getrlimit(resource.RLIMIT_AS)
    return soft != resource.RLIM_INFINITY


pytestmark = [
    pytest.mark.skipif(
        not (NODE and CHROME and WS), reason="needs node, chrome-headless-shell and a ws package"
    ),
    pytest.mark.skipif(
        _address_space_capped(), reason="Chrome cannot start under an address-space cap"
    ),
]


def _browse(link: str, shot: Path, nodes: int, **env: str) -> Dict[str, Any]:
    run = subprocess.run(
        [NODE, str(SCRIPT), link, str(shot), str(nodes), "45000"],
        capture_output=True,
        text=True,
        timeout=90,
        env={
            **os.environ,
            "CHROME": CHROME or "",
            "FV_WS": WS or "",
            "HOME": REAL_HOME,
            **env,
        },
    )
    lines = [line for line in run.stdout.splitlines() if line.startswith("{")]
    assert lines, run.stdout + run.stderr
    result = json.loads(lines[-1])
    assert run.returncode == 0 and result["ok"], result
    return result


def _page(swarm: Swarm, nodes: int, shot: Path) -> Dict[str, Any]:
    from vouch.job.family import family_code_as, view_link

    store = _owner_store(swarm)
    with signers_on(swarm.clock):
        link = view_link(store, family_code_as(store, swarm.owner, swarm.card))
    result = _browse(link, shot, nodes)
    # Every change the page drew checked out against the vitals DID.
    assert result["checked"] >= 1 and result["unconfirmed"] is None, result
    return result


def test_the_page_draws_the_family_at_21_and_100_agents(tmp_path):
    shots = Path(os.environ.get("VOUCH_FAMILY_SHOTS") or tmp_path)
    shots.mkdir(parents=True, exist_ok=True)
    swarm = Swarm(Settings(seed=11, helpers=20, guards=3))
    swarm.start_vitals()
    swarm.make_guards()
    try:
        swarm.make_helpers(20)
        for n, agent in enumerate(swarm.agents):
            assert _call(swarm, agent, "read_file", {"path": "acme-app/a.py"}, n).allowed
        for n in range(30):
            _call(swarm, swarm.agents[n % 21], "crm_lookup", {"customer_id": f"C{n}"}, n)
        _call(swarm, swarm.agents[0], "send_email", {"to": "asha@acme.com"})
        _call(swarm, swarm.agents[0], "send_email", {"to": "asha@acme.com"})
        result = _page(swarm, 21, shots / "family-view-21-agents.png")
        assert result["nodes"] == 21 and not result["errors"]
        swarm.make_helpers(79)
        for n, agent in enumerate(swarm.agents[21:], start=21):
            assert _call(swarm, agent, "run_tests", {}, n).allowed
        result = _page(swarm, 100, shots / "family-view-100-agents.png")
        assert result["nodes"] == 100 and not result["errors"]
    finally:
        swarm.stop_vitals()


def test_the_page_shows_nothing_from_a_service_that_is_not_the_vitals_service(tmp_path):
    """A service at the address sends the real page, takes the code, and
    streams a family signed by another key. The page draws none of it and
    says NOT confirmed."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlencode

    from vouch.job._rules import now_text, rule
    from vouch.servers.vitals import family as fam_mod

    swarm = Swarm(Settings(seed=13, helpers=1, guards=1))
    liar = Swarm(Settings(seed=14, helpers=1, guards=1)).counter
    page = Path(fam_mod._VIEW_FILE).read_text("utf-8").replace("{{NONCE}}", "n0nce")
    view = {
        "members": [{"did": "did:key:z6MkFakeFakeFake", "parent": None}],
        "count": 1,
        "lines": [],
        "seq": 1,
    }

    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, status: int, kind: str, raw: bytes, csp: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            if csp:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'nonce-n0nce'; style-src 'nonce-n0nce'; "
                    "connect-src 'self'",
                )
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802 - the http.server name
            if self.path.startswith("/family/view"):
                self._send(200, "text/html; charset=utf-8", page.encode(), csp=True)
                return
            token = (self.headers.get("Authorization") or "")[len("Bearer ") :]
            said = {"event": {"seq": 1, "name": "snapshot", "data": view}}
            answer = rule(
                "job.countAnswer",
                postQuantum=False,
                vitals=liar.vitals,
                seed=liar._seed,
                kind="family",
                request={"view": token},
                store=swarm.store.store_id,
                said=said,
                now=now_text(swarm.clock()),
            )["answer"]
            data = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"id: 1\nevent: snapshot\ndata: " + data + b"\n\n")
            self.wfile.flush()

        def do_POST(self) -> None:  # noqa: N802 - the http.server name
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            raw = json.dumps({"ok": True, "token": "fake-token-abcdef", "title": "Job"}).encode()
            self._send(200, "application/json", raw)

    # Port 0: the system picks a free port and keeps it. A port found free
    # and let go first can be taken by another test before the server binds.
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        pinned = urlencode(
            {"code": "fake-code-123456", "vitals": swarm.vitals.did, "store": swarm.store.store_id}
        )
        result = _browse(
            f"http://127.0.0.1:{port}/family/view#{pinned}",
            tmp_path / "fake.png",
            1,
            FV_EXPECT_GATE="1",
        )
    finally:
        server.shutdown()
        server.server_close()
    assert result["nodes"] == 0 and result["checked"] == 0
    assert "not from the vitals service" in (result["unconfirmed"] or ""), result
    assert "did not check out" in (result.get("gate") or "")
