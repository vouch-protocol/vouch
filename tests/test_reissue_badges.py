"""scripts/reissue_badges.py finds the run its dispatch started by run id, so
a local clock ahead of GitHub's cannot hide the run."""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "reissue_badges", ROOT / "scripts" / "reissue_badges.py"
)
reissue = importlib.util.module_from_spec(_spec)
sys.modules["reissue_badges"] = reissue
_spec.loader.exec_module(reissue)

JOB = reissue.Job("issue-contributor-cert.yml", (("login", "a"),), "contributor badge")


class FakeGh:
    """gh as seen from the script: run 100 exists before the dispatch; the
    dispatch adds run 101, stamped by GitHub a minute before the local clock."""

    def __init__(self, show_after_lists=0):
        self.runs = [{"databaseId": 100, "createdAt": "2026-12-01T10:00:00Z"}]
        self.lists_after_dispatch = 0
        self.show_after = show_after_lists
        self.dispatched = False
        self.calls = []

    def __call__(self, command):
        self.calls.append(command)
        if command[:3] == ["gh", "workflow", "run"]:
            self.dispatched = True
            return 0, ""
        if command[:3] == ["gh", "run", "list"]:
            runs = list(self.runs)
            if self.dispatched:
                self.lists_after_dispatch += 1
                if self.lists_after_dispatch > self.show_after:
                    runs.insert(0, {"databaseId": 101, "createdAt": "2026-12-02T18:55:00Z"})
            return 0, json.dumps(runs)
        if command[:3] == ["gh", "run", "watch"]:
            return 0, ""
        return 1, ""


def test_the_new_run_is_found_by_id_whatever_the_clocks_say():
    gh = FakeGh(show_after_lists=2)
    known = reissue.known_runs(JOB, gh)
    assert known == {"100"}
    gh(JOB.dispatch("main"))
    assert reissue.find_run(JOB, known, gh, sleep=lambda s: None) == "101"


def test_no_new_run_is_none_after_the_wait():
    gh = FakeGh(show_after_lists=10**6)
    known = reissue.known_runs(JOB, gh)
    gh(JOB.dispatch("main"))
    assert reissue.find_run(JOB, known, gh, sleep=lambda s: None, timeout=8) is None


def test_run_all_watches_the_run_it_started():
    gh = FakeGh()
    assert reissue.run_all([JOB], "main", runner=gh, sleep=lambda s: None) == 0
    watched = [c for c in gh.calls if c[:3] == ["gh", "run", "watch"]]
    assert watched and watched[0][3] == "101"
