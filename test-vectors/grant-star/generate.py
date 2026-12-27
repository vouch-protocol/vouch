"""Write vector.json: what delegate does with a * in a grant's resource.

In a grant * and ** are ordinary characters, so delegate refuses a resource
that holds one and says what to grant instead. Run from the repository root:

    PYTHONPATH=. python test-vectors/grant-star/generate.py          # write it
    PYTHONPATH=. python test-vectors/grant-star/generate.py --check  # up to date?
"""

import json
import sys
from pathlib import Path

from vouch import AgentIdentity
from vouch.delegation.grants import grant_resource_problem

HERE = Path(__file__).resolve().parent

RESOURCES = [
    "reports/**",
    "reports/*",
    "reports/q*",
    "reports/**/q3",
    "https://files.example/reports/**",
    "./reports/../**",
    "**",
    "*",
    "/**",
    "reports",
    "reports/q3",
    '{"path":"reports/*"}',
]


def expect(resource: str) -> dict:
    """What delegate gives for ``resource``, from the Python reference."""
    boss, helper = AgentIdentity(persist=False), AgentIdentity(persist=False)
    try:
        boss.delegate(action="read", target="files", resource=resource, to=helper.did)
    except ValueError as e:
        assert str(e) == grant_resource_problem(resource), (resource, str(e))
        return {"error": str(e)}
    assert grant_resource_problem(resource) is None, resource
    return {"granted": True}


def build() -> dict:
    return {
        "description": (
            "delegate with a * in the resource. In a grant * and ** are ordinary "
            "characters, so delegate refuses the grant with these words. "
            "granted: true means delegate makes the grant."
        ),
        "version": "1.0",
        "cases": [{"resource": r, "expect": expect(r)} for r in RESOURCES],
    }


def main() -> None:
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    path = HERE / "vector.json"
    if "--check" in sys.argv:
        if path.read_text(encoding="utf-8") != text:
            sys.exit(f"{path} is out of date: run generate.py")
        return
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
