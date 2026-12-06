"""Render docs/guides/autonomous-vehicles from the templates in tpl/.

Each code block is a verbatim slice of a script in
examples/autonomous_vehicles/, and each output block is what that script
prints when run. Edit a template or a script, then run:

    python3 scripts/guides/autonomous_vehicles/gen.py
"""

import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EX = ROOT / "examples" / "autonomous_vehicles"
OUT = ROOT / "docs" / "guides" / "autonomous-vehicles"
TPL = Path(__file__).parent / "tpl"
_outputs = {}


def output(name):
    if name not in _outputs:
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        r = subprocess.run(
            [sys.executable, str(EX / name)], capture_output=True, text=True, env=env, cwd=str(ROOT)
        )
        assert r.returncode == 0, r.stderr
        _outputs[name] = r.stdout.rstrip()
    return _outputs[name]


def code(name, start, end):
    lines = (EX / name).read_text().splitlines()
    si = next(i for i, line in enumerate(lines) if start in line)
    ei = next(i for i in range(si + 1, len(lines)) if end in lines[i])
    block = textwrap.dedent("\n".join(lines[si:ei])).strip("\n")
    return block


def render(text):
    text = re.sub(
        r"\{\{output:([^}]+)\}\}", lambda m: "```text\n" + output(m.group(1)) + "\n```", text
    )

    def c(m):
        name, start, end = m.group(1).split("|")
        return "```python\n" + code(name, start, end) + "\n```"

    text = re.sub(r"\{\{code:([^}]+)\}\}", c, text)
    return text


for t in sorted(TPL.glob("*.md")):
    rendered = render(t.read_text())
    assert "—" not in rendered and "–" not in rendered, t
    (OUT / t.name).write_text(rendered)
    print("wrote", t.name)
