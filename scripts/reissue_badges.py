#!/usr/bin/env python3
"""Re-issue the published Vouch Protocol badges under the current root grants.

Badges carry the grant they were signed under. After the root re-mints its
grants (scripts/remint_root_grants.py), the badges signed under the older
grants are re-issued so that each one verifies back to the root again. The
badge workflows already re-issue on request, so this script runs them, one at
a time, from the repository root:

  python scripts/reissue_badges.py          # list the runs
  python scripts/reissue_badges.py --run    # run them, waiting for each

The runs come from the published lists:

  - verified-conformance.yml, once (it certifies this repository);
  - issue-contributor-cert.yml, once per entry in website/src/data/contributors.json;
  - issue-adopter-cert.yml, once per entry in website/src/data/adopters.json.
    Each adopter run also posts the new certificate on the adopter's discussion.

Each run commits to main and redeploys the site, so they run one after another:
the next starts only when the one before it has finished. The first failure
stops the script, and it lists what is left. It needs the GitHub CLI (gh),
signed in with access to the repository.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, List, Optional, Sequence, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRIBUTORS = "website/src/data/contributors.json"
ADOPTERS = "website/src/data/adopters.json"

# (field in adopters.json, workflow input)
_ADOPTER_INPUTS = (
    ("slug", "slug"),
    ("name", "name"),
    ("by", "by"),
    ("focus", "focus"),
    ("badge", "badge"),
    ("summary", "summary"),
    ("liveSurface", "live_surface"),
    ("discussion", "discussion"),
)

# How long to wait for a dispatched run to show up, and how often to look.
FIND_RUN_SECONDS = 600
POLL_SECONDS = 4

Runner = Callable[[Sequence[str]], Tuple[int, str]]


@dataclass(frozen=True)
class Job:
    workflow: str
    inputs: Tuple[Tuple[str, str], ...]
    label: str

    def dispatch(self, ref: str) -> List[str]:
        command = ["gh", "workflow", "run", self.workflow, "--ref", ref]
        for name, value in self.inputs:
            command += ["-f", f"{name}={value}"]
        return command


def _load_list(repo: str, path: str) -> list:
    with open(os.path.join(repo, path), encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError(f"{path} is not a JSON list")
    return data


def plan(repo: str) -> List[Job]:
    """Every run, in order: conformance, then contributors, then adopters.

    Raises:
      ValueError: a list is malformed, or an entry is missing a field its
        workflow needs.
    """
    jobs = [Job("verified-conformance.yml", (), "conformance badge for this repository")]
    for entry in _load_list(repo, CONTRIBUTORS):
        login, pr, title = entry.get("login"), entry.get("pr"), entry.get("title")
        if not isinstance(login, str) or not login or not isinstance(pr, int) or not title:
            raise ValueError(f"{CONTRIBUTORS} has an entry without login, pr and title: {entry!r}")
        jobs.append(
            Job(
                "issue-contributor-cert.yml",
                (("login", login), ("pr", str(pr)), ("title", str(title))),
                f"contributor badge @{login} #{pr}",
            )
        )
    for entry in _load_list(repo, ADOPTERS):
        inputs = tuple((name, str(entry.get(key) or "")) for key, name in _ADOPTER_INPUTS)
        values = dict(inputs)
        for required in ("slug", "name", "focus", "badge", "summary"):
            if not values[required]:
                raise ValueError(f"{ADOPTERS} has an entry without {required}: {entry!r}")
        jobs.append(Job("issue-adopter-cert.yml", inputs, f"adopter badge {values['slug']}"))
    return jobs


def _run(command: Sequence[str]) -> Tuple[int, str]:
    done = subprocess.run(list(command), capture_output=True, text=True)
    if done.returncode != 0 and done.stderr:
        print(done.stderr.strip(), file=sys.stderr)
    return done.returncode, done.stdout


def _parse_time(value: str) -> Optional[datetime]:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _list_runs(job: Job, runner: Runner) -> Optional[list]:
    """The workflow's latest dispatched runs, or None when gh cannot say."""
    code, out = runner(
        [
            "gh",
            "run",
            "list",
            "--workflow",
            job.workflow,
            "--event",
            "workflow_dispatch",
            "--limit",
            "20",
            "--json",
            "databaseId,createdAt",
        ]
    )
    if code != 0:
        return None
    try:
        runs = json.loads(out or "[]")
    except ValueError:
        return None
    return [r for r in runs if isinstance(r, dict) and "databaseId" in r]


def known_runs(job: Job, runner: Runner) -> set:
    """The ids of the workflow's dispatched runs that exist before a dispatch."""
    return {str(r["databaseId"]) for r in (_list_runs(job, runner) or [])}


def find_run(
    job: Job,
    known: set,
    runner: Runner,
    sleep: Callable[[float], None] = time.sleep,
    timeout: float = FIND_RUN_SECONDS,
) -> Optional[str]:
    """The id of the run the dispatch started: the newest dispatched run of
    the workflow whose id was not there before the dispatch. Ids, not
    times, so a local clock that differs from GitHub's cannot hide it."""
    waited = 0.0
    while waited <= timeout:
        fresh = [r for r in (_list_runs(job, runner) or []) if str(r["databaseId"]) not in known]
        if fresh:
            newest = max(fresh, key=lambda r: (r.get("createdAt", ""), int(r["databaseId"])))
            return str(newest["databaseId"])
        sleep(POLL_SECONDS)
        waited += POLL_SECONDS
    return None


def run_all(
    jobs: Sequence[Job],
    ref: str,
    runner: Runner = _run,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> int:
    for number, job in enumerate(jobs, 1):
        print(f"[{number}/{len(jobs)}] {job.label}: {job.workflow}")
        known = known_runs(job, runner)
        code, _ = runner(job.dispatch(ref))
        if code != 0:
            return _stop(jobs, number, "the dispatch failed")
        run_id = find_run(job, known, runner, sleep)
        if run_id is None:
            return _stop(jobs, number, "the run did not show up")
        code, _ = runner(["gh", "run", "watch", run_id, "--exit-status", "--interval", "10"])
        if code != 0:
            return _stop(jobs, number, f"run {run_id} failed (gh run view {run_id} --log-failed)")
    print("Every badge was re-issued.")
    return 0


def _stop(jobs: Sequence[Job], number: int, why: str) -> int:
    print(f"Stopped at {number}/{len(jobs)}: {why}. Left to run:", file=sys.stderr)
    for job in jobs[number - 1 :]:
        print("  " + shlex.join(job.dispatch("main")), file=sys.stderr)
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Re-issue the published badges, one run at a time."
    )
    parser.add_argument("--run", action="store_true", help="run the workflows (default: list them)")
    parser.add_argument("--ref", default="main", help="branch the workflows run on (default main)")
    parser.add_argument("--repo", default=REPO_ROOT, help="repository root (default: this one)")
    args = parser.parse_args(argv)
    try:
        jobs = plan(args.repo)
    except (OSError, ValueError) as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 1
    if not args.run:
        print(f"{len(jobs)} runs, one at a time (add --run to start them):")
        for job in jobs:
            print("  " + shlex.join(job.dispatch(args.ref)))
        return 0
    return run_all(jobs, args.ref)


if __name__ == "__main__":
    raise SystemExit(main())
