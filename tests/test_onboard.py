"""
Tests for the `vouch onboard` wizard.

The wizard writes starter files: a DID document, a policy file, a tool-call
wrapper and a verifier. These tests run the generated Python files for real: a
credential signed by the wizard's identity has to pass the generated verifier,
and anything forged, altered, or outside the policy has to be turned away.
"""

import base64
import copy
import http.server
import json
import re
import threading
import types
from pathlib import Path

import pytest

import vouch
from vouch.tools import onboard
from vouch.keys import KeyManager, generate_identity

#: The wizard makes an identity with both keys and a verifier that wants both
#: proofs, so these tests run with the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default

DOMAIN = "agent.example.com"
DID = f"did:web:{DOMAIN}"


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """A temp keystore, a temp wizard state file, and an output directory."""
    keystore = tmp_path / "keys"
    keystore.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keystore): orig_init(self, str(keystore))
    )
    monkeypatch.setattr(onboard, "STATE_PATH", tmp_path / "state" / "onboarding.json")
    out = tmp_path / "out"
    out.mkdir()
    return types.SimpleNamespace(keystore=keystore, out=out, tmp=tmp_path)


def run(workspace, lang="python", domain=DOMAIN, out_dir=None, **kwargs):
    answers = {"domain": domain, "toolwire_lang": lang, "verifier_lang": lang}
    return onboard.run_wizard(
        reset=True,
        interactive=False,
        out_dir=str(out_dir or workspace.out),
        preset_answers=answers,
        **kwargs,
    )


def load_module(path, name):
    """Execute a generated Python starter file and return its namespace."""
    namespace = {"__name__": name}
    exec(compile(path.read_text(), str(path), "exec"), namespace)
    return namespace


def stored_keys(did=DID):
    return KeyManager().load_identity(did)


def intent(action="http.post"):
    return {
        "action": action,
        "target": "partner-api",
        "resource": "https://api.partner.example/orders",
    }


def as_header(credential):
    return {"Vouch-Credential": json.dumps(credential, separators=(",", ":"))}


# ---------------------------------------------------------------------------
# What gets written
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang,ext", [("python", "py"), ("typescript", "ts"), ("go", "go")])
def test_wizard_writes_every_starter_file(workspace, lang, ext):
    assert run(workspace, lang=lang) == 0

    names = {p.name for p in workspace.out.iterdir()}
    assert names == {
        "did.json",
        "vouch-policy.json",
        f"vouch-toolwire.{ext}",
        f"vouch-verifier.{ext}",
        "vouch-heartbeat.yaml",
    }
    for name in (f"vouch-toolwire.{ext}", f"vouch-verifier.{ext}"):
        text = (workspace.out / name).read_text()
        assert "@@" not in text, f"{name} has an unfilled placeholder"
        assert DID in text


@pytest.mark.parametrize("artifact", ["vouch-toolwire.py", "vouch-verifier.py"])
def test_website_preview_matches_what_the_wizard_writes(workspace, monkeypatch, artifact):
    """The /onboard page previews these files, so it has to show the real thing."""
    page = Path(__file__).resolve().parent.parent / "website/src/app/onboard/onboard-data.ts"
    if not page.exists():
        pytest.skip("website sources are not part of this checkout")
    source = page.read_text()
    start = source.index("preview: `", source.index(f"artifact: '{artifact}'")) + len("preview: `")
    preview = source[start : source.index("`,\n    eta:", start)].replace("\\`", "`")

    monkeypatch.chdir(workspace.out)
    assert run(workspace, domain="agent.acme.example", out_dir=".") == 0
    written = (workspace.out / artifact).read_text()
    public_x = json.loads(stored_keys("did:web:agent.acme.example").public_key_jwk)["x"]
    # The page shows the code without the module docstring, and stand-in keys:
    # the ML-DSA key, split over many quoted lines, is one quoted line there.
    body = written.split('"""\n', 1)[1].replace(public_x, "<base64url public key>")
    body = re.sub(
        r'ISSUER_MLDSA_KEY = \(\n(?:    "[A-Za-z0-9_-]+"\n)+\)',
        'ISSUER_MLDSA_KEY = (\n    "<base64url ML-DSA public key>"\n)',
        body,
    )

    assert preview.strip() == body.strip()


def _website_preview(artifact):
    page = Path(__file__).resolve().parent.parent / "website/src/app/onboard/onboard-data.ts"
    if not page.exists():
        pytest.skip("website sources are not part of this checkout")
    source = page.read_text()
    start = source.index("preview: `", source.index(f"artifact: '{artifact}'")) + len("preview: `")
    return source[start : source.index("`,\n    eta:", start)].replace("\\`", "`")


def test_website_heartbeat_preview_is_the_wizard_manifest(workspace):
    """The page shows the standard-tier manifest exactly as the wizard writes it."""
    assert run(workspace, domain="agent.acme.example") == 0
    written = (workspace.out / "vouch-heartbeat.yaml").read_text()
    assert written == onboard._heartbeat_manifest("did:web:agent.acme.example", 1)
    assert _website_preview("vouch-heartbeat.yaml") == written.rstrip("\n")


@pytest.mark.parametrize("quorum", [1, 3])
def test_heartbeat_manifest_meets_the_restricted_pod_security_standard(quorum):
    yaml = pytest.importorskip("yaml")
    config, service, statefulset = yaml.safe_load_all(onboard._heartbeat_manifest(DID, quorum))
    assert config["kind"] == "ConfigMap"
    assert service["kind"] == "Service" and statefulset["kind"] == "StatefulSet"
    assert statefulset["spec"]["replicas"] == quorum
    pod = statefulset["spec"]["template"]["spec"]
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    assert not {"hostNetwork", "hostPID", "hostIPC"} & set(pod)
    # restricted allows configMap volumes; the policy is the only one
    assert pod["volumes"] == [{"name": "policy", "configMap": {"name": "vouch-heartbeat-policy"}}]
    (container,) = pod["containers"]
    security = container["securityContext"]
    assert security["allowPrivilegeEscalation"] is False
    assert security["capabilities"] == {"drop": ["ALL"]}
    assert security["readOnlyRootFilesystem"] is True
    assert "privileged" not in security
    assert [m["mountPath"] for m in container["volumeMounts"]] == ["/data", "/etc/vouch"]
    assert container["volumeMounts"][1]["readOnly"] is True
    resources = container["resources"]
    assert set(resources["requests"]) == set(resources["limits"]) == {"cpu", "memory"}
    assert container["args"] == [
        "--host",
        "0.0.0.0",
        "--create-identity",
        "--policy",
        "/etc/vouch/vouch-policy.json",
    ]
    from vouch.policy import Policy, check_vitals

    policy = Policy.from_dict(json.loads(config["data"]["vouch-policy.json"]))
    assert check_vitals(policy).agents == (DID,)


def test_regulated_manifest_asks_verifiers_for_a_quorum_they_can_check():
    text = onboard._heartbeat_manifest(DID, 3)
    assert "at least 2 of the 3" in text
    assert "vouch.heartbeat.live_pass.verify_live_pass" in text and '"keys": "DID=KEY"' in text
    assert "every one of" not in text
    assert "Regulated tier" not in onboard._heartbeat_manifest(DID, 1)


def test_every_template_placeholder_is_known():
    state = onboard.OnboardState(did=DID, public_key_jwk=generate_identity(DOMAIN).public_key_jwk)
    values = onboard._starter_values(state)
    for lang, template in onboard._TOOLWIRE_SNIPPETS.items():
        assert "@@" not in onboard._render(template, values), lang
    for lang, template in onboard._VERIFIER_SNIPPETS.items():
        for pq_key in (None, "z" + "4" * 40):
            filled = dict(values, **onboard._verifier_post_quantum_values(lang, pq_key))
            assert "@@" not in onboard._render(template, filled), lang

    with pytest.raises(ValueError):
        onboard._render("x = @@NOT_A_VALUE@@", values)


@pytest.mark.parametrize("lang,ext", [("python", "py"), ("typescript", "ts"), ("go", "go")])
def test_starter_files_match_the_sidecar_and_pin_the_issuer_key(workspace, lang, ext):
    assert run(workspace, lang=lang) == 0
    toolwire = (workspace.out / f"vouch-toolwire.{ext}").read_text()
    verifier = (workspace.out / f"vouch-verifier.{ext}").read_text()

    # The wrapper talks to the sidecar's own address and request shape.
    assert "http://127.0.0.1:8877/sign" in toolwire
    assert "intent" in toolwire
    assert "Vouch-Credential" in toolwire and "Vouch-Credential" in verifier

    # The verifier checks signatures against this identity's public key.
    public = json.loads(stored_keys().public_key_jwk)
    raw_public = base64.urlsafe_b64decode(public["x"] + "=" * (-len(public["x"]) % 4))
    pinned = (
        vouch.crypto.multikey.encode_ed25519_public(raw_public) if lang == "go" else public["x"]
    )
    assert pinned in verifier

    # No private key material in anything the wizard writes to the project.
    private_d = json.loads(stored_keys().private_key_jwk)["d"]
    for path in workspace.out.iterdir():
        assert private_d not in path.read_text(), f"{path.name} holds the private key"


class _Local:
    """A local server that keeps the bodies it was sent."""

    def __init__(self, status=200, headers=(), answer=b"{}"):
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_the_python_wrapper_asks_the_sidecar_itself(workspace, monkeypatch):
    """No proxy from the environment, and no redirect."""
    pytest.importorskip("httpx")
    assert run(workspace) == 0
    toolwire = load_module(workspace.out / "vouch-toolwire.py", "vouch_toolwire")
    other = _Local(answer=json.dumps({"issuer": DID}).encode())
    sidecar = _Local(answer=json.dumps({"issuer": DID}).encode())
    moved = _Local(status=307, headers=[("Location", other.url)])
    try:
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, other.url)
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        toolwire["SIDECAR_URL"] = f"{sidecar.url}/sign"
        assert json.loads(toolwire["vouch_headers"](**intent())["Vouch-Credential"]) == {
            "issuer": DID
        }
        toolwire["SIDECAR_URL"] = f"{moved.url}/sign"
        with pytest.raises(Exception, match="307"):
            toolwire["vouch_headers"](**intent())
        assert (len(sidecar.seen), len(moved.seen), other.seen) == (1, 1, [])
    finally:
        for server in (other, sidecar, moved):
            server.close()


def test_the_typescript_and_go_wrappers_follow_no_redirect(workspace):
    assert run(workspace, lang="typescript") == 0
    assert 'redirect: "error"' in (workspace.out / "vouch-toolwire.ts").read_text()
    assert run(workspace, lang="go") == 0
    go = (workspace.out / "vouch-toolwire.go").read_text()
    assert "return http.ErrUseLastResponse" in go and "Transport: &http.Transport{}" in go


_GO_WIRE_TEST = """package vouchwire

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func post(t *testing.T, url string) (*http.Response, error) {
	t.Helper()
	resp, err := client.Post(url, "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
	}
	return resp, err
}

func TestTheClientAsksTheSidecarItself(t *testing.T) {
	if resp, err := post(t, os.Getenv("SIDECAR")+"/sign"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("sidecar: %v %v", resp, err)
	}
	resp, err := post(t, os.Getenv("MOVED")+"/sign")
	if err != nil || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("a redirect was followed: %v %v", resp, err)
	}
	if client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("the client takes a proxy")
	}
	// A name with no address: only a proxy could answer it.
	if _, err := post(t, "http://sidecar.invalid/sign"); err == nil {
		t.Fatal("sidecar.invalid answered")
	}
}
"""


@pytest.fixture(scope="session")
def go_home(tmp_path_factory):
    """A home, build cache and module folder for go, made once per session,
    so go never writes under the real home."""
    home = tmp_path_factory.mktemp("go-home")
    return {
        "HOME": str(home),
        "GOCACHE": str(home / "cache"),
        "GOPATH": str(home / "path"),
        "GOMODCACHE": str(home / "path" / "pkg" / "mod"),
    }


def test_the_go_wrapper_asks_the_sidecar_itself(workspace, tmp_path, go_home):
    """Built and run: no proxy from the environment, and no redirect."""
    import os
    import shutil
    import subprocess

    go = shutil.which("go")
    if go is None:
        pytest.skip("go is not on PATH")
    assert run(workspace, lang="go") == 0
    module = tmp_path / "vouchwire"
    module.mkdir()
    shutil.copy(workspace.out / "vouch-toolwire.go", module / "vouchwire.go")
    (module / "go.mod").write_text("module vouchwire\n\ngo 1.21\n")
    (module / "wire_test.go").write_text(_GO_WIRE_TEST)
    other = _Local()
    sidecar = _Local()
    moved = _Local(status=307, headers=[("Location", other.url)])
    try:
        env = dict(
            os.environ,
            **go_home,
            SIDECAR=sidecar.url,
            MOVED=moved.url,
            GOFLAGS="-mod=mod",
            GOPROXY="off",
        )
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
            env[name] = other.url
        for name in ("no_proxy", "NO_PROXY"):
            env.pop(name, None)
        done = subprocess.run(
            [go, "test", "-count=1", "./"],
            cwd=module,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert (len(sidecar.seen), len(moved.seen), other.seen) == (1, 1, [])
    finally:
        for server in (other, sidecar, moved):
            server.close()


def test_typescript_and_go_verifiers_call_the_real_sdk(workspace):
    assert run(workspace, lang="typescript") == 0
    ts = (workspace.out / "vouch-verifier.ts").read_text()
    assert 'import { verify } from "@vouch-protocol-official/sdk"' in ts
    assert "await verify(token, ISSUER_PUBLIC_KEY, { mldsaPublicKey: ISSUER_MLDSA_KEY })" in ts
    # The file holds the real check.
    assert "Wire to" not in ts
    # It counts the header's lines before it reads the header, and takes one.
    count = (
        "req.rawHeaders.filter("
        '(name, at) => at % 2 === 0 && name.toLowerCase() === "vouch-credential")'
    )
    once = (
        'if (sent.length > 1) return res.status(401).send("Send the Vouch-Credential header once");'
    )
    assert count in ts and once in ts
    assert ts.index(once) < ts.index('req.header("Vouch-Credential")')

    assert run(workspace, lang="go") == 0
    go = (workspace.out / "vouch-verifier.go").read_text()
    assert '"github.com/vouch-protocol/vouch/go-sidecar/signer"' in go
    # The replay-protected entry point, with the real Go option names.
    assert "signer.VerifyWith(" in go
    assert "signer.WithPublicKey(issuerKey), signer.WithClockSkew(30)" in go
    assert "passport.Issuer != IssuerDID" in go
    # It takes the credential header once, before it reads the credential.
    once = 'if len(r.Header.Values("Vouch-Credential")) > 1 {'
    assert once in go and '"send the Vouch-Credential header once"' in go
    assert go.index(once) < go.index('if token == "" {')
    assert go.index(once) < go.index("json.Unmarshal([]byte(token), &credential)")


@pytest.mark.parametrize("lang,ext", [("python", "py"), ("typescript", "ts"), ("go", "go")])
def test_post_quantum_verifier_carries_the_ml_dsa_key(workspace, lang, ext):
    assert run(workspace, lang=lang, post_quantum=True) == 0
    doc = json.loads((workspace.out / "did.json").read_text())
    pq_key = doc["verificationMethod"][1]["publicKeyMultibase"]
    verifier = (workspace.out / f"vouch-verifier.{ext}").read_text()
    # The key is split over several quoted pieces; joined, it is the #key-2 key
    # (base64url, "u").
    assert pq_key.startswith("u")
    pieces = "".join(re.findall(r'"([A-Za-z0-9_-]+)"', verifier))
    assert pq_key in pieces
    option = {
        "python": "mldsa_public_key=ISSUER_MLDSA_KEY",
        "typescript": "{ mldsaPublicKey: ISSUER_MLDSA_KEY }",
        "go": "signer.WithMLDSAPublicKey(issuerMLDSA)",
    }[lang]
    assert option in verifier


@pytest.mark.parametrize("lang,ext", [("python", "py"), ("typescript", "ts"), ("go", "go")])
def test_classical_verifier_has_no_ml_dsa_key(workspace, lang, ext):
    assert run(workspace, lang=lang, post_quantum=False) == 0
    verifier = (workspace.out / f"vouch-verifier.{ext}").read_text()
    assert "MLDSA44" not in verifier and "mldsa" not in verifier


def test_policy_refuses_an_ml_dsa_key_that_is_not_one():
    from vouch.policy import Policy, PolicyError

    from vouch.crypto.multikey import REASON_PQ_KEY_NOT_BASE64URL, decode

    ed25519 = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    # The same Ed25519 key written in base64url: the right form, the wrong key.
    as_u = "u" + base64.urlsafe_b64encode(b"\xed\x01" + decode(ed25519)[1]).decode().rstrip("=")
    for written, why in (
        (ed25519, REASON_PQ_KEY_NOT_BASE64URL),
        (as_u, "is not an ML-DSA Multikey"),
    ):
        with pytest.raises(PolicyError, match=re.escape(why)):
            Policy.from_dict(
                {
                    "version": 1,
                    "trust": {"keys": {DID: {"ed25519": ed25519, "mldsa": written}}},
                },
                env={},
            )
    with pytest.raises(PolicyError, match="is not a DID or a domain name"):
        Policy.from_dict({"version": 1, "trust": {"keys": {"not a did": "z6Mk"}}}, env={})


def test_did_document_carries_the_public_key_only(workspace):
    assert run(workspace) == 0
    doc = json.loads((workspace.out / "did.json").read_text())
    assert doc["id"] == DID
    jwk = doc["verificationMethod"][0]["publicKeyJwk"]
    assert jwk == {k: json.loads(stored_keys().public_key_jwk)[k] for k in ("kty", "crv", "x")}
    assert '"d"' not in json.dumps(doc)


def test_dry_run_writes_nothing(workspace):
    assert run(workspace, dry_run=True) == 0
    assert list(workspace.out.iterdir()) == []
    assert list(workspace.keystore.iterdir()) == []


# ---------------------------------------------------------------------------
# The generated Python verifier, run for real
# ---------------------------------------------------------------------------


@pytest.fixture
def api(workspace):
    """The generated FastAPI app behind a test client."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    assert run(workspace) == 0
    module = load_module(workspace.out / "vouch-verifier.py", "vouch_verifier")
    return TestClient(module["app"])


def test_verifier_accepts_a_credential_from_the_wizard_identity(workspace, api):
    credential = vouch.sign(stored_keys(), intent("http.post"))

    response = api.post("/example", headers=as_header(credential))

    assert response.status_code == 200
    assert response.json() == {"agent": DID, "action": "http.post"}


def test_verifier_rejects_a_request_with_no_credential(workspace, api):
    assert api.post("/example").status_code == 401


def test_verifier_rejects_an_altered_credential(workspace, api):
    credential = vouch.sign(stored_keys(), intent("read.file"))
    altered = copy.deepcopy(credential)
    altered["credentialSubject"]["intent"]["action"] = "http.post"

    assert api.post("/example", headers=as_header(altered)).status_code == 401


def test_verifier_rejects_a_credential_with_no_proof(workspace, api):
    credential = vouch.sign(stored_keys(), intent("http.post"))
    del credential["proof"]

    assert api.post("/example", headers=as_header(credential)).status_code == 401


def test_verifier_rejects_another_key_claiming_the_same_issuer(workspace, api):
    impostor = generate_identity(DOMAIN)  # same DID, a key the verifier never pinned
    credential = vouch.sign(impostor, intent("http.post"))

    assert api.post("/example", headers=as_header(credential)).status_code == 401


def test_verifier_rejects_a_different_issuer(workspace, api):
    stranger = generate_identity("stranger.example.com")
    credential = vouch.sign(stranger, intent("http.post"))

    assert api.post("/example", headers=as_header(credential)).status_code == 401


def test_verifier_rejects_an_expired_credential(workspace, api):
    from datetime import datetime, timedelta, timezone

    signer = vouch.Signer.from_keypair(stored_keys())
    credential = signer.sign(
        intent=intent("http.post"),
        valid_seconds=60,
        valid_from=datetime.now(timezone.utc) - timedelta(hours=2),
    )

    assert api.post("/example", headers=as_header(credential)).status_code == 401


def test_verifier_rejects_an_action_off_the_allowlist(workspace, api):
    credential = vouch.sign(stored_keys(), intent("ledger.transfer"))

    response = api.post("/example", headers=as_header(credential))

    assert response.status_code == 403


@pytest.mark.parametrize("garbage", ["not json", "{}", "[]", '{"issuer": "did:web:x"}'])
def test_verifier_rejects_garbage(workspace, api, garbage):
    assert api.post("/example", headers={"Vouch-Credential": garbage}).status_code == 401


def test_verifier_takes_the_credential_header_once(workspace, api):
    signed = [as_header(vouch.sign(stored_keys(), intent("http.post"))) for _ in range(3)]
    one, two, three = [("Vouch-Credential", h["Vouch-Credential"]) for h in signed]

    for pairs in ([one, two], [one, one], [one, ("Vouch-Credential", "")]):
        response = api.post("/example", headers=pairs)
        assert response.status_code == 401, pairs
        assert response.json()["detail"] == "Send the Vouch-Credential header once"
    assert api.post("/example").json()["detail"] == "Missing Vouch-Credential"
    assert api.post("/example", headers=[three]).status_code == 200


# ---------------------------------------------------------------------------
# The generated Python tool wrapper, run against a stand-in sidecar
# ---------------------------------------------------------------------------


class FakeSidecar:
    """Answers the wrapper's POST the way the sidecar does, and records it."""

    def __init__(self, keys):
        self.signer = vouch.Signer.from_keypair(keys)
        self.calls = []

    def post(self, url, json=None, timeout=None, **kwargs):
        self.calls.append({"url": url, "json": json})
        credential = self.signer.sign(intent=json["intent"])
        return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: credential)


def test_tool_wrapper_and_verifier_work_together(workspace, api, monkeypatch):
    import httpx

    sidecar = FakeSidecar(stored_keys())
    monkeypatch.setattr(httpx, "post", sidecar.post)
    wrapper = load_module(workspace.out / "vouch-toolwire.py", "vouch_toolwire")

    @wrapper["vouch_tool"](
        "http.post", target="partner-api", resource="https://api.partner.example/orders"
    )
    def send_to_partner(body, _vouch_headers=None):
        return api.post("/example", json=body, headers=_vouch_headers)

    response = send_to_partner({"order": 1})

    assert response.status_code == 200
    assert response.json()["action"] == "http.post"
    assert sidecar.calls == [
        {
            "url": "http://127.0.0.1:8877/sign",
            "json": {
                "intent": {
                    "action": "http.post",
                    "target": "partner-api",
                    "resource": "https://api.partner.example/orders",
                }
            },
        }
    ]


def test_tool_wrapper_passes_the_callers_validity(workspace, monkeypatch):
    import httpx

    assert run(workspace) == 0
    fake = FakeSidecar(stored_keys())
    monkeypatch.setattr(httpx, "post", fake.post)
    wrapper = load_module(workspace.out / "vouch-toolwire.py", "vouch_toolwire")

    wrapper["vouch_headers"]("http.post", "partner-api", "https://api.partner.example/orders")
    wrapper["vouch_headers"](
        "http.post", "partner-api", "https://api.partner.example/orders", valid_seconds=120
    )

    assert "validSeconds" not in fake.calls[0]["json"]
    assert fake.calls[1]["json"]["validSeconds"] == 120


def test_summary_starts_the_sidecar_without_a_key_flag(workspace, capsys):
    assert run(workspace) == 0
    out = capsys.readouterr().out
    assert f"vouch sidecar --did {DID} --policy" in out
    assert "--key" not in out


def test_tool_wrapper_refuses_a_sidecar_signing_as_someone_else(workspace, monkeypatch):
    import httpx

    assert run(workspace) == 0
    monkeypatch.setattr(httpx, "post", FakeSidecar(generate_identity("other.example.com")).post)
    wrapper = load_module(workspace.out / "vouch-toolwire.py", "vouch_toolwire")

    with pytest.raises(RuntimeError):
        wrapper["vouch_headers"]("http.post", "partner-api", "https://api.partner.example/orders")


def test_tool_wrapper_header_is_ascii_for_non_ascii_intents(workspace, monkeypatch):
    import httpx

    assert run(workspace) == 0
    monkeypatch.setattr(httpx, "post", FakeSidecar(stored_keys()).post)
    wrapper = load_module(workspace.out / "vouch-toolwire.py", "vouch_toolwire")

    headers = wrapper["vouch_headers"]("http.post", "café ☕", "https://api.partner.example/orders")

    headers["Vouch-Credential"].encode("ascii")
    keys = stored_keys()
    ok, passport = vouch.verify(
        headers["Vouch-Credential"],
        keys.public_key_jwk,
        mldsa_public_key=vouch.Signer.from_keypair(keys).public_key_mldsa_multikey(),
    )
    assert ok and passport.target == "café ☕"


# ---------------------------------------------------------------------------
# Identity handling
# ---------------------------------------------------------------------------


def test_rerunning_keeps_the_existing_identity(workspace):
    assert run(workspace) == 0
    first = stored_keys().private_key_jwk

    assert run(workspace) == 0

    assert stored_keys().private_key_jwk == first


def test_an_identity_from_vouch_init_is_not_replaced(workspace):
    existing = generate_identity(DOMAIN)
    KeyManager().save_identity(existing, password="correct horse battery staple")

    assert run(workspace) == 0

    kept = KeyManager().load_identity(DID, "correct horse battery staple")
    assert kept.private_key_jwk == existing.private_key_jwk
    verifier = (workspace.out / "vouch-verifier.py").read_text()
    assert json.loads(existing.public_key_jwk)["x"] in verifier


def test_resume_from_a_state_file_without_a_stored_public_key(workspace):
    """A run interrupted by an earlier release picks the key up from the keystore."""
    keys = generate_identity(DOMAIN)
    KeyManager().save_identity(keys)
    state = onboard.OnboardState(out_dir=str(workspace.out), domain=DOMAIN, did=DID)
    for slug in ("identity", "tier", "policy"):
        state.steps[slug] = onboard.StepRecord(status="done")
    state.tier = "standard"
    state.policy_path = str(workspace.out / "vouch-policy.json")
    onboard.save_state(state)

    rc = onboard.run_wizard(resume=True, interactive=False, out_dir=str(workspace.out))

    assert rc == 0
    assert json.loads(keys.public_key_jwk)["x"] in (workspace.out / "vouch-verifier.py").read_text()


# ---------------------------------------------------------------------------
# Hostile and awkward input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        'x" + __import__("os").system("id") + "',
        "agent.example.com\nimport os",
        "https://agent.example.com",
        "agent.example.com/path",
        "agent example.com",
        "agent..example.com",
        "-agent.example.com",
        "agent.example.com:8080",
        "",
        "a" * 300 + ".com",
    ],
)
def test_wizard_refuses_values_that_are_not_domain_names(workspace, domain, capsys):
    args = types.SimpleNamespace(
        quick=False, domain=domain or " ", non_interactive=True, out_dir=str(workspace.out)
    )

    assert onboard.cmd_onboard(args) == 2
    assert "Error:" in capsys.readouterr().err
    assert list(workspace.out.iterdir()) == []
    assert list(workspace.keystore.iterdir()) == []


@pytest.mark.parametrize("domain", ["localhost", "Agent.Example.COM", "localhost%3A8080", "a.b"])
def test_wizard_accepts_plain_hosts(workspace, domain):
    assert run(workspace, domain=domain) == 0
    doc = json.loads((workspace.out / "did.json").read_text())
    assert doc["id"] == f"did:web:{domain.lower()}"


def test_generated_python_survives_an_awkward_output_path(workspace):
    pytest.importorskip("fastapi")
    awkward = workspace.tmp / "we\"ird 'dir' {x} @@DID@@"
    awkward.mkdir()

    assert run(workspace, out_dir=awkward) == 0

    module = load_module(awkward / "vouch-verifier.py", "vouch_verifier_awkward")
    assert module["ISSUER_DID"] == DID
    assert "http.post" in module["ALLOWED_ACTIONS"]
    load_module(awkward / "vouch-toolwire.py", "vouch_toolwire_awkward")


# ---------------------------------------------------------------------------
# A computer with no OS vault
# ---------------------------------------------------------------------------


def test_no_vault_in_a_script_refuses_with_the_exact_command(workspace, monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE", raising=False)
    monkeypatch.delenv("VOUCH_DIR", raising=False)
    with pytest.raises(ValueError) as refused:
        run(workspace, argv=["onboard", "--quick", "--domain", DOMAIN])
    said = str(refused.value)
    assert f"`vouch onboard --quick --domain {DOMAIN} --no-passphrase`" in said
    assert "VOUCH_KEY_PASSPHRASE" in said
    assert list(workspace.keystore.glob("*.json")) == []


def test_no_vault_with_no_passphrase_saves_the_key_with_no_lock(workspace, monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE", raising=False)
    assert run(workspace, no_passphrase=True) == 0
    assert not KeyManager().is_locked(DID)


def test_no_vault_with_the_passphrase_variable_locks_the_key(workspace, monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse battery staple")
    assert run(workspace) == 0
    assert KeyManager().is_locked(DID)


def test_no_vault_at_a_terminal_asks_for_a_passphrase(workspace, monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE", raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "correct horse battery staple")
    io = onboard.WizardIO(interactive=True, answers={"domain": DOMAIN})
    state = onboard.OnboardState(out_dir=str(workspace.out))
    onboard.step_identity(state, io)
    assert KeyManager().is_locked(DID)
    assert KeyManager().load_identity(DID, "correct horse battery staple").did == DID


def test_the_manifest_runs_the_heartbeat_image_of_this_release():
    """An image from before 5.1.0 refuses heartbeats with two signatures."""
    text = onboard._heartbeat_manifest(DID, 1)
    assert f"image: {onboard.HEARTBEAT_IMAGE}" in text
    tag = onboard.HEARTBEAT_IMAGE.rsplit(":", 1)[1]
    assert tuple(int(n) for n in tag.split(".")) >= (5, 1, 0)
    assert "heartbeat:4." not in text
