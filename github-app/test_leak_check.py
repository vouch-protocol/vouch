"""Tests for the Gatekeeper leak-check extension (M.2)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make the github-app directory importable when running from repo root.
HERE = Path(__file__).parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from leak_check import run_leak_check, LeakCheckResult  # noqa: E402
from vouch.tools.scan import Severity  # noqa: E402


#: A made-up "d" value that looks like a real one.
MADE_UP_D = "2Dl6bgDsklkH-IKn8bvw9rA0c3mBOW1xqYkZfTnVs5E"


class FakeGitHubClient:
    """Minimal fake matching the surface leak_check needs.

    The fake serves a tiny PR with three files: one safe, one with an
    Ed25519 private JWK, one .env with a seed. The blob is sent raw, in
    parts, keyed on a synthetic blob SHA.
    """

    def __init__(self, files: list[dict], blobs: dict[str, str]) -> None:
        self.files = files
        self.blobs = blobs
        self.calls: list[tuple[str, str]] = []

    async def _request(self, method: str, endpoint: str, **kwargs):
        self.calls.append((method, endpoint))
        if (
            "/pulls/" in endpoint
            and endpoint.endswith("/files")
            or "/pulls/" in endpoint
            and "files?" in endpoint
        ):
            return self.files
        return None

    async def stream_raw(self, endpoint: str, sink, limit: int):
        """The raw blob, written to ``sink`` in parts as GitHub sends it."""
        self.calls.append(("GET", endpoint))
        assert "/git/blobs/" in endpoint
        sha = endpoint.rsplit("/", 1)[-1]
        content = self.blobs.get(sha, "")
        raw = content if isinstance(content, bytes) else content.encode("utf-8")
        for at in range(0, len(raw), 65536):
            if at + 65536 > limit and len(raw) > limit:
                return None
            sink.write(raw[at : at + 65536])
        return len(raw)


@pytest.mark.asyncio
async def test_leak_check_finds_jwk_and_seed():
    files = [
        {"filename": "config.json", "status": "modified", "sha": "blob-jwk"},
        {"filename": ".env", "status": "added", "sha": "blob-env"},
        {"filename": "README.md", "status": "modified", "sha": "blob-readme"},
    ]
    blobs = {
        "blob-jwk": '{"kty":"OKP","crv":"Ed25519","d":"' + "A" * 43 + '"}',
        "blob-env": "VOUCH_ED25519_SEED=" + "0" * 64,
        "blob-readme": "# Project\nNothing sensitive here.\n",
    }
    gh = FakeGitHubClient(files=files, blobs=blobs)

    result = await run_leak_check(gh, "acme", "service", 42)
    assert isinstance(result, LeakCheckResult)
    assert result.files_scanned == 3
    # Two CRITICAL findings expected.
    crits = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(crits) == 2
    files_with_findings = {f.file for f in result.findings}
    assert "config.json" in files_with_findings
    assert ".env" in files_with_findings
    # README should be clean.
    assert "README.md" not in files_with_findings


@pytest.mark.asyncio
async def test_leak_check_clean_pr():
    files = [
        {"filename": "src/main.py", "status": "modified", "sha": "blob-py"},
        {"filename": "README.md", "status": "added", "sha": "blob-readme"},
    ]
    blobs = {
        "blob-py": "def main():\n    print('hello')\n",
        "blob-readme": "# Project\n",
    }
    gh = FakeGitHubClient(files=files, blobs=blobs)

    result = await run_leak_check(gh, "acme", "service", 1)
    assert result.findings == []
    assert result.conclusion == "success"
    assert "No Vouch-shaped private key material detected" in result.summary


@pytest.mark.asyncio
async def test_leak_check_skips_removed_files():
    files = [
        # A removed file that previously had a leak: should NOT be flagged
        # again, because deletion of a leak is good.
        {"filename": "old.env", "status": "removed", "sha": "blob-removed"},
        {"filename": "ok.md", "status": "modified", "sha": "blob-ok"},
    ]
    blobs = {
        "blob-removed": "VOUCH_ED25519_SEED=" + "f" * 64,
        "blob-ok": "# safe\n",
    }
    gh = FakeGitHubClient(files=files, blobs=blobs)

    result = await run_leak_check(gh, "acme", "service", 7)
    assert result.findings == []
    # files_scanned counts files actually fetched and scanned (not removed).
    assert result.files_scanned == 1


@pytest.mark.asyncio
async def test_leak_check_filename_pattern_flagged():
    files = [
        {"filename": "vouch.json", "status": "added", "sha": "blob-vouch"},
    ]
    blobs = {
        # Empty but well-formed JSON. The filename pattern fires regardless.
        "blob-vouch": "{}",
    }
    gh = FakeGitHubClient(files=files, blobs=blobs)

    result = await run_leak_check(gh, "acme", "service", 11)
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.MEDIUM
    assert result.conclusion == "neutral"


@pytest.mark.asyncio
async def test_leak_check_result_serialization_metadata():
    files = [
        {"filename": "leaky.json", "status": "added", "sha": "blob-leaky"},
    ]
    blobs = {
        "blob-leaky": '{"kty":"OKP","crv":"Ed25519","d":"' + MADE_UP_D + '"}',
    }
    gh = FakeGitHubClient(files=files, blobs=blobs)

    result = await run_leak_check(gh, "acme", "service", 13)
    assert result.critical_count == 1
    assert result.conclusion == "failure"
    assert "1 critical finding" in result.title
    details = result.details_markdown()
    # The markdown is structured for the GitHub check-run UI.
    assert "CRITICAL (1)" in details
    assert "vouch_ed25519_private_jwk" in details
    # The report names the finding by a hash and holds no part of the key.
    assert "sha256:" in details
    for start in range(len(MADE_UP_D) - 5):
        assert MADE_UP_D[start : start + 6] not in details + result.summary + result.title


@pytest.mark.asyncio
async def test_leak_check_finds_the_sdk_key_order_and_hides_a_guessable_key():
    files = [
        {"filename": "own.json", "status": "added", "sha": "own"},
        {"filename": ".env", "status": "added", "sha": "env"},
    ]
    blobs = {
        "own": '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}',
        "env": "VOUCH_ED25519_SEED=" + "0123456789abcdef" * 4,
    }
    result = await run_leak_check(FakeGitHubClient(files=files, blobs=blobs), "a", "b", 1)
    assert {f.file: bool(f.matched_hash) for f in result.findings} == {
        "own.json": True,
        ".env": False,
    }
    details = result.details_markdown()
    assert details.count("**Match hash:**") == 1
    assert "0123456789abcdef" not in details and MADE_UP_D[:6] not in details


# --------------------------------------------------------------------
# A file that was not scanned is said, and the check does not pass
# --------------------------------------------------------------------


class _NoBlob(FakeGitHubClient):
    """A client that cannot fetch the blobs named in ``missing``."""

    def __init__(self, files, blobs, missing=()) -> None:
        super().__init__(files, blobs)
        self.missing = set(missing)

    async def stream_raw(self, endpoint: str, sink, limit: int):
        if endpoint.rsplit("/", 1)[-1] in self.missing:
            raise RuntimeError("no answer")
        return await super().stream_raw(endpoint, sink, limit)


@pytest.mark.asyncio
async def test_a_file_that_could_not_be_read_is_said():
    files = [
        {"filename": "ok.md", "status": "added", "sha": "ok"},
        {"filename": "big.json", "status": "added", "sha": "big"},
        {"filename": "gone.json", "status": "added", "sha": "gone"},
        {"filename": "odd.json", "status": "added"},
    ]
    blobs = {"ok": "# safe\n", "big": "x" * (5 * 1024 * 1024 + 1)}
    result = await run_leak_check(_NoBlob(files, blobs, missing={"gone"}), "a", "b", 1)
    assert result.findings == []
    # A large file is read whole, as `vouch scan` reads it.
    assert (result.files_scanned, result.files_skipped) == (2, 2)
    # A check that did not read every file fails, as `vouch scan` exits 3.
    assert result.conclusion == "failure"
    assert "2 file(s) could not be scanned" in result.title
    assert "2 file(s) could not be scanned" in result.summary
    assert "No Vouch-shaped private key material detected" not in result.summary


@pytest.mark.asyncio
async def test_a_key_found_beside_an_unread_file_still_fails_the_check():
    files = [
        {"filename": "leaky.json", "status": "added", "sha": "leaky"},
        {"filename": "gone.json", "status": "added", "sha": "gone"},
    ]
    blobs = {"leaky": '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}'}
    result = await run_leak_check(_NoBlob(files, blobs, missing={"gone"}), "a", "b", 1)
    assert result.conclusion == "failure"
    assert "1 file(s) could not be scanned" in result.summary


@pytest.mark.asyncio
async def test_a_list_of_files_that_could_not_be_read_does_not_pass():
    class _NoList(FakeGitHubClient):
        async def _request(self, method: str, endpoint: str, **kwargs):
            if "/pulls/" in endpoint:
                raise RuntimeError("no answer")
            return await super()._request(method, endpoint, **kwargs)

    result = await run_leak_check(_NoList([], {}), "a", "b", 1)
    assert result.findings == []
    assert result.conclusion == "failure"
    assert "No Vouch-shaped private key material detected" not in result.summary
    assert "could not be listed" in result.summary


class _Pages(FakeGitHubClient):
    """A client that lists the files 100 to a page, as GitHub does."""

    async def _request(self, method: str, endpoint: str, **kwargs):
        if "/pulls/" in endpoint:
            page = int(endpoint.rsplit("page=", 1)[-1])
            return self.files[(page - 1) * 100 : page * 100]
        return await super()._request(method, endpoint, **kwargs)


@pytest.mark.asyncio
async def test_every_file_of_a_large_pull_request_is_scanned():
    files = [{"filename": f"f{n}.md", "status": "added", "sha": "ok"} for n in range(250)]
    blobs = {"ok": "# safe\n", "leaky": '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}'}
    whole = await run_leak_check(_Pages(files, blobs), "a", "b", 1)
    assert (whole.files_scanned, whole.conclusion) == (250, "success")

    # A key in the last page is found.
    files[220] = {"filename": "late.json", "status": "added", "sha": "leaky"}
    late = await run_leak_check(_Pages(files, blobs), "a", "b", 1)
    assert late.conclusion == "failure"
    assert [f.file for f in late.findings] == ["late.json"]


@pytest.mark.asyncio
async def test_files_past_what_github_lists_are_said(monkeypatch):
    import leak_check

    monkeypatch.setattr(leak_check, "MAX_FILES_PER_PR", 200)
    files = [{"filename": f"f{n}.md", "status": "added", "sha": "ok"} for n in range(250)]
    blobs = {"ok": "# safe\n"}
    result = await run_leak_check(_Pages(files, blobs), "a", "b", 1, changed_files=250)
    assert result.files_scanned == 200
    assert result.conclusion == "failure"
    assert "the other 50 files were not scanned" in result.summary

    # Without the count, the note still says files were left.
    unknown = await run_leak_check(_Pages(files, blobs), "a", "b", 1)
    assert "the files after them were not scanned" in unknown.summary

    # A pull request of exactly the limit is scanned whole, and passes.
    whole = await run_leak_check(_Pages(files[:200], blobs), "a", "b", 1, changed_files=200)
    assert (whole.files_scanned, whole.conclusion) == (200, "success")


@pytest.mark.asyncio
async def test_a_pull_request_past_its_byte_budget_fails_the_check(monkeypatch):
    import leak_check

    monkeypatch.setattr(leak_check, "_MAX_PR_BYTES", 300_000)
    files = [{"filename": f"f{n}.md", "status": "added", "sha": "big"} for n in range(5)]
    blobs = {"big": "# safe\n" * 20_000}  # 140,000 bytes
    result = await run_leak_check(FakeGitHubClient(files, blobs), "a", "b", 1)
    assert result.files_scanned == 2
    assert result.files_skipped == 3
    assert result.out_of_budget
    assert result.conclusion == "failure"
    assert "came after the check's limit" in result.summary


@pytest.mark.asyncio
async def test_a_pull_request_past_its_time_budget_fails_the_check(monkeypatch):
    import leak_check

    monkeypatch.setattr(leak_check, "_MAX_PR_SECONDS", 0.0)
    files = [{"filename": "deploy/agent.jwk", "status": "added", "sha": "ok"}]
    result = await run_leak_check(FakeGitHubClient(files, {"ok": "{}"}), "a", "b", 1)
    assert (result.files_scanned, result.files_skipped) == (0, 1)
    assert result.conclusion == "failure"
    # The name is still checked.
    assert [f.file for f in result.findings] == ["deploy/agent.jwk"]


@pytest.mark.asyncio
async def test_the_scan_runs_beside_the_event_loop():
    """Other work goes on while a file is scanned."""
    import asyncio

    ticks = 0

    async def tick():
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0)

    big = '{"kid":"a\\"]}","crv":"Ed25519"}\n' * 60_000
    files = [{"filename": "big.json", "status": "added", "sha": "big"}]
    ticker = asyncio.create_task(tick())
    await run_leak_check(FakeGitHubClient(files, {"big": big}), "a", "b", 1)
    ticker.cancel()
    assert ticks > 10


@pytest.mark.asyncio
async def test_a_key_file_name_is_flagged_when_its_text_could_not_be_read():
    files = [{"filename": "deploy/agent.jwk", "status": "added", "sha": "gone"}]
    result = await run_leak_check(_NoBlob(files, {}, missing={"gone"}), "a", "b", 1)
    assert [f.file for f in result.findings] == ["deploy/agent.jwk"]
    assert result.files_skipped == 1


@pytest.mark.asyncio
async def test_the_hash_of_a_file_name_holds_no_key():
    hashes = set()
    for body in ("1" * 44, "2" * 44):
        name = f"keys/z3u2{body}.vouch.json"
        files = [{"filename": name, "status": "added", "sha": "empty"}]
        result = await run_leak_check(FakeGitHubClient(files, {"empty": "{}"}), "a", "b", 1)
        (found,) = result.findings
        shown = found.file + found.snippet + result.details_markdown()
        assert body[:8] not in shown
        hashes.add(found.matched_hash)
    assert len(hashes) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
async def test_a_key_saved_as_utf16_fails_the_check(encoding):
    """Windows tools write UTF-16 with a byte mark. The App reads it as the
    command does."""
    from vouch.tools.scan.detector import _scan_bytes as scan_bytes

    key = '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}'
    mark = b"\xff\xfe" if encoding == "utf-16-le" else b"\xfe\xff"
    raw = mark + key.encode(encoding)
    files = [{"filename": "identity.json", "status": "added", "sha": "wide"}]
    result = await run_leak_check(FakeGitHubClient(files, {"wide": raw}), "a", "b", 1)
    assert result.conclusion == "failure"
    assert [f.kind for f in result.findings] == [f.kind for f in scan_bytes(raw, "identity.json")]
    assert MADE_UP_D not in result.details_markdown() + result.summary


@pytest.mark.asyncio
async def test_the_app_reads_a_file_the_way_the_command_does(tmp_path):
    """Same kinds, same hashes and the same files left out as `vouch scan`."""
    from vouch.tools.scan import scan_path

    phrase = "apple river stone cloud lamp horse table green yellow music happy window\n"
    blobs = {
        "notes.md": phrase,
        "picture.png": b"\x89PNG" + ('{"crv":"Ed25519","d":"' + MADE_UP_D + '"}').encode(),
        "dump": phrase,
        "agent.key": '{"crv":"Ed25519","d":"' + MADE_UP_D + '"}',
    }
    for name, body in blobs.items():
        (tmp_path / name).write_bytes(body if isinstance(body, bytes) else body.encode())
    files = [{"filename": name, "status": "added", "sha": name} for name in blobs]
    result = await run_leak_check(FakeGitHubClient(files, blobs), "a", "b", 1)

    def shape(findings):
        return sorted((f.file, f.kind.value, f.matched_hash, f.snippet) for f in findings)

    assert shape(result.findings) == shape(scan_path(tmp_path))


@pytest.mark.asyncio
async def test_a_key_in_a_file_larger_than_5_mb_fails_the_check():
    key = '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}'
    big = "a line of a log\n" * (6 * 1024 * 1024 // 16) + key + "\n"
    files = [{"filename": "settings.json", "status": "added", "sha": "big"}]
    result = await run_leak_check(FakeGitHubClient(files, {"big": big}), "a", "b", 1)
    assert (result.files_scanned, result.files_skipped) == (1, 0)
    assert result.conclusion == "failure"
    assert [f.severity for f in result.findings] == [Severity.CRITICAL]


@pytest.mark.asyncio
@pytest.mark.parametrize("row", ["A" * 3414 + "=", "A" * 3415 + "=="])
async def test_a_cut_post_quantum_row_does_not_stop_the_check(row):
    files = [
        {"filename": "a_identity.yaml", "status": "added", "sha": "row"},
        {"filename": "b_key.json", "status": "added", "sha": "jwk"},
    ]
    blobs = {
        "row": f'private_key: "{row}"\n',
        "jwk": '{"crv":"Ed25519","d":"' + MADE_UP_D + '","kty":"OKP"}',
    }
    result = await run_leak_check(FakeGitHubClient(files, blobs), "a", "b", 1)
    assert result.conclusion == "failure"
    assert "b_key.json" in {f.file for f in result.findings}
