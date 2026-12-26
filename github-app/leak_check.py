"""Vouch Gatekeeper — leak-check extension.

PR-scoped scan that runs the OSS PAD-058 detector (`vouch.tools.scan`)
against every file changed in the pull request. Fails the check
when Vouch-shaped private key material is found.

Wire-in: `handle_pull_request` in main.py runs `run_leak_check`
concurrently with the existing signature evaluation. A separate
check named "Vouch Leak Check" is posted alongside the existing
"Vouch Gatekeeper" check.
"""

from __future__ import annotations

import asyncio
import logging
import tempfile
import time
from dataclasses import dataclass
from typing import IO, TYPE_CHECKING, Any, Optional

from vouch.tools.scan import Severity, Finding
from vouch.tools.scan.detector import _filename_finding, _scan_handle

if TYPE_CHECKING:
    from main import GitHubClient

logger = logging.getLogger(__name__)


# GitHub lists at most this many files of a pull request.
MAX_FILES_PER_PR = 3000
# The largest file GitHub's blob API hands out. A file of any size up to this
# is read whole, as `vouch scan` reads it.
_MAX_BLOB_BYTES = 100 * 1024 * 1024
# What one pull request event may cost: the bytes fetched, and the time.
# Past either, the files left are counted as not scanned, and the check fails.
_MAX_PR_BYTES = 1024 * 1024 * 1024
_MAX_PR_SECONDS = 600.0
# A file is held in memory up to this size, and on disk above it.
_IN_MEMORY_BYTES = 8 * 1024 * 1024


@dataclass
class LeakCheckResult:
    """Result of a PR leak scan, ready to post as a check run."""

    findings: list[Finding]
    files_scanned: int
    # Files whose text could not be read: the fetch failed.
    files_skipped: int
    # False when the list of the pull request's files could not be read.
    files_listed: bool = True
    # True when the pull request has more files than GitHub lists.
    files_over_limit: bool = False
    # How many files the pull request changes, when GitHub said.
    files_changed: Optional[int] = None
    # True when the check stopped at its limit of bytes or time.
    out_of_budget: bool = False

    @property
    def incomplete(self) -> bool:
        """True when some file of the pull request was not scanned."""
        return bool(self.files_skipped) or not self.files_listed or self.files_over_limit

    @property
    def not_scanned_note(self) -> str:
        """What was not scanned, in words. Empty when every file was."""
        notes = []
        if not self.files_listed:
            notes.append("The files of this pull request could not be listed.")
        if self.files_over_limit:
            left = (
                f"the other {self.files_changed - MAX_FILES_PER_PR} files"
                if self.files_changed and self.files_changed > MAX_FILES_PER_PR
                else "the files after them"
            )
            notes.append(
                f"GitHub lists only the first {MAX_FILES_PER_PR} files of a pull request, "
                f"so {left} were not scanned. Split the pull request to scan them all."
            )
        if self.out_of_budget:
            notes.append(
                f"The check stops after {_MAX_PR_BYTES // (1024 * 1024)} MB or "
                f"{int(_MAX_PR_SECONDS // 60)} minutes of files, and this pull request is larger."
            )
        if self.files_skipped:
            notes.append(
                f"{self.files_skipped} file(s) could not be scanned "
                "(they could not be fetched, are larger than GitHub hands out, "
                "or came after the check's limit)."
            )
        return " ".join(notes)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def conclusion(self) -> str:
        """GitHub check-run conclusion: failure, neutral, or success."""
        # A check that did not read every file fails, as `vouch scan` does:
        # it cannot say the rest is clean.
        if self.critical_count or self.high_count or self.incomplete:
            return "failure"
        if self.medium_count:
            return "neutral"
        return "success"

    @property
    def title(self) -> str:
        if self.critical_count:
            return f"Vouch Leak Check: {self.critical_count} critical finding(s)"
        if self.high_count:
            return f"Vouch Leak Check: {self.high_count} high-severity finding(s)"
        if self.medium_count:
            return f"Vouch Leak Check: {self.medium_count} medium finding(s) to verify"
        if self.files_skipped:
            return f"Vouch Leak Check: {self.files_skipped} file(s) could not be scanned"
        if self.incomplete:
            return "Vouch Leak Check: not every file was scanned"
        return "Vouch Leak Check: no Vouch-shaped key material detected"

    @property
    def summary(self) -> str:
        note = self.not_scanned_note
        if not self.findings:
            found = (
                f"{note} No Vouch Protocol private keys found in the files that were scanned."
                if note
                else "No Vouch-shaped private key material detected."
            )
            return (
                f"Scanned {self.files_scanned} file(s) in this PR. {found}\n\n"
                f"This check uses the PAD-058 detection patterns from "
                f"[vouch.tools.scan](https://github.com/vouch-protocol/vouch/blob/main/vouch/tools/scan/)."
            )
        return (
            f"Scanned {self.files_scanned} file(s). Found "
            f"**{self.critical_count} critical**, **{self.high_count} high**, "
            f"**{self.medium_count} medium** finding(s).{' ' + note if note else ''}\n\n"
            f"This check fails when Vouch-shaped private key material is committed to "
            f"the repository. Rotate the affected DIDs immediately and remove the "
            f"material from history."
        )

    def details_markdown(self) -> str:
        """Long-form markdown for the check-run `text` field."""
        if not self.findings:
            return ""
        lines: list[str] = []
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            items = [f for f in self.findings if f.severity == sev]
            if not items:
                continue
            lines.append(f"## {sev.value.upper()} ({len(items)})")
            lines.append("")
            for f in items:
                lines.append(f"### `{f.file}` (line {f.line})")
                lines.append("")
                lines.append(f"**Kind:** `{f.kind.value}`")
                lines.append(f"**Description:** {f.description}")
                if f.matched_hash:
                    lines.append(f"**Match hash:** `{f.matched_hash}`")
                lines.append("")
                lines.append("**Remediation:**")
                lines.append("")
                lines.append(f"> {f.remediation}")
                lines.append("")
        lines.append("---")
        lines.append("")
        lines.append(
            "Generated by Vouch Gatekeeper leak check "
            "([PAD-058](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-058-automated-key-rotation-on-leak-detection.md), "
            "[vouch.tools.scan](https://github.com/vouch-protocol/vouch/blob/main/vouch/tools/scan/))."
        )
        return "\n".join(lines)


async def _get_pr_files(
    github: "GitHubClient", owner: str, repo: str, pr_number: int
) -> tuple[list[dict[str, Any]], bool, bool]:
    """Return the files changed in a PR, page by page, up to the
    MAX_FILES_PER_PR that GitHub lists.

    Uses GitHub's `/repos/{owner}/{repo}/pulls/{pr_number}/files` endpoint.
    Also returns whether the whole list could be read, and whether it may
    have more files than GitHub lists.
    """
    all_files: list[dict[str, Any]] = []
    listed = True
    page = 1
    full = False
    while len(all_files) < MAX_FILES_PER_PR:
        endpoint = f"/repos/{owner}/{repo}/pulls/{pr_number}/files?per_page=100&page={page}"
        try:
            batch = await github._request("GET", endpoint)
        except Exception as exc:
            logger.warning("leak_check: failed to list PR files: %s", type(exc).__name__)
            listed = False
            break
        if not batch:
            break
        if not isinstance(batch, list):
            listed = False
            break
        all_files.extend(entry for entry in batch if isinstance(entry, dict))
        if len(batch) < 100:
            break
        full = len(all_files) >= MAX_FILES_PER_PR
        page += 1
    return all_files[:MAX_FILES_PER_PR], listed, full


class _Budget:
    """What is left of one pull request's bytes and time."""

    def __init__(self) -> None:
        self.bytes_left = _MAX_PR_BYTES
        self.ends_at = time.monotonic() + _MAX_PR_SECONDS

    def used_up(self) -> bool:
        return self.bytes_left <= 0 or time.monotonic() >= self.ends_at


async def _get_blob(
    github: "GitHubClient", owner: str, repo: str, sha: str, budget: _Budget
) -> Optional[IO[bytes]]:
    """Fetch a blob by SHA, as it arrives, into a file held in memory while
    it is small and on disk when it is not. None when it could not be
    fetched, or is larger than GitHub hands out or than the budget left."""
    endpoint = f"/repos/{owner}/{repo}/git/blobs/{sha}"
    limit = min(_MAX_BLOB_BYTES, budget.bytes_left)
    sink = tempfile.SpooledTemporaryFile(max_size=_IN_MEMORY_BYTES)
    try:
        size = await github.stream_raw(endpoint, sink, limit)
    except Exception as exc:
        sink.close()
        logger.warning("leak_check: failed to fetch a blob: %s", type(exc).__name__)
        return None
    if size is None:
        sink.close()
        if limit < _MAX_BLOB_BYTES:
            budget.bytes_left = 0  # the file is larger than what is left
        return None
    budget.bytes_left -= size
    sink.seek(0)
    return sink


async def run_leak_check(
    github: "GitHubClient",
    owner: str,
    repo_name: str,
    pr_number: int,
    changed_files: Optional[int] = None,
) -> LeakCheckResult:
    """Run the PAD-058 detector against every file changed in the PR.

    ``changed_files`` is how many files the PR changes, as GitHub said in
    the event. Returns a structured result. The caller posts it as a check
    run.
    """
    files, listed, full = await _get_pr_files(github, owner, repo_name, pr_number)
    # A full list may have files past it, unless the event says how many.
    over_limit = full and (changed_files is None or changed_files > len(files))
    findings: list[Finding] = []
    scanned = 0
    skipped = 0
    budget = _Budget()
    out_of_budget = False

    for f in files:
        filename = f.get("filename", "")
        status = f.get("status", "")
        # Removed files have nothing to scan; deletion of a leak is good news.
        if status == "removed":
            continue
        # The name is checked on its own, so it counts for a file whose text
        # could not be read as well.
        named = _filename_finding(filename) if isinstance(filename, str) else None
        if named is not None:
            findings.append(named)
        sha = f.get("sha")  # blob SHA at the head of the PR
        if not sha or not isinstance(filename, str):
            skipped += 1
            continue
        if budget.used_up():
            out_of_budget = True
            skipped += 1
            continue
        content = await _get_blob(github, owner, repo_name, sha, budget)
        if content is None:
            out_of_budget = out_of_budget or budget.used_up()
            skipped += 1
            continue
        scanned += 1
        # The same reading as `vouch scan`: UTF-8 or UTF-16 by its mark, and
        # the same kinds for a file of this name. It runs beside the event
        # loop, so other pull requests are served meanwhile.
        with content:
            findings.extend(await asyncio.to_thread(_scan_handle, content, filename, named))

    return LeakCheckResult(
        findings=findings,
        files_scanned=scanned,
        files_skipped=skipped,
        files_listed=listed,
        files_over_limit=over_limit,
        files_changed=changed_files,
        out_of_budget=out_of_budget,
    )
