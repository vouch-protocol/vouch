"""Certificate pages show every badge and input value as plain text.

Both render scripts run the way the publish jobs run them: `python3 -I`,
standard library only, with hostile text in every field.
"""

import html
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

HOSTILE = "</script><img src=x onerror=alert(1)> \"quote\" 'single' & amp \u2028 \u2029 end"


def _credential(intent):
    return {
        "issuer": HOSTILE,
        "validFrom": HOSTILE,
        "credentialSubject": {
            "intent": intent,
            "delegationChain": [{"issuer": HOSTILE}],
        },
        "proof": {"cryptosuite": HOSTILE, "proofValue": HOSTILE},
    }


def _render(tmp_path, script, cred, *args):
    cred_path = tmp_path / "cred.json"
    cred_path.write_text(json.dumps(cred), encoding="utf-8")
    out = tmp_path / "out" / "index.html"
    result = subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / script), "--credential", str(cred_path)]
        + list(args)
        + ["--out", str(out)],
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
    )
    return result, out


def _script_blocks(page):
    return re.findall(r"<script>(.*?)</script>", page, flags=re.S)


def _check_page(page):
    # Exactly one script block, and it closes where the page means it to.
    assert page.count("<script") == 1
    assert page.count("</script>") == 1
    # The seal is the only image on the page.
    assert page.count("<img") == 1
    assert '<img class="seal-img"' in page
    assert "onerror=alert(1)>" not in page.replace("onerror=alert(1)&gt;", "")
    (block,) = _script_blocks(page)
    for raw in ("<", ">", "\u2028", "\u2029"):
        assert raw not in block
    # Each JavaScript constant decodes back to the text it should carry.
    consts = dict(re.findall(r"const (\w+) = (.*?);\n", block))
    assert set(consts) >= {"LINKEDIN_POST", "LINKEDIN_URL", "SHARE_TEXT", "CERT_URL"}
    return {name: json.loads(value) for name, value in consts.items()}


def test_contributor_page_keeps_hostile_text_as_text(tmp_path):
    intent = {
        "repository": HOSTILE,
        "contributionType": "design",
        "contribution": HOSTILE,
    }
    result, out = _render(
        tmp_path,
        "render_contributor_cert.py",
        _credential(intent),
        "--login",
        HOSTILE,
        "--pr",
        HOSTILE,
        "--title",
        HOSTILE,
    )
    assert result.returncode == 0, result.stderr
    page = out.read_text(encoding="utf-8")
    values = _check_page(page)
    assert HOSTILE in values["SHARE_TEXT"]
    assert HOSTILE in values["LINKEDIN_POST"]
    # The title shows in the page heading exactly as written.
    heading = re.search(r'<h1 class="title">(.*?)</h1>', page, flags=re.S).group(1)
    assert html.unescape(heading) == HOSTILE


def _adopter_intent(**extra):
    intent = {
        "name": HOSTILE,
        "integrates": HOSTILE,
        "by": HOSTILE,
        "liveSurface": "https://example.com/a?b=1&c=\"'</script><img/src=x>",
        "discussion": "https://github.com/vouch-protocol/vouch/discussions/1",
    }
    intent.update(extra)
    return intent


def test_adopter_page_keeps_hostile_text_as_text(tmp_path):
    result, out = _render(
        tmp_path, "render_adopter_cert.py", _credential(_adopter_intent()), "--slug", HOSTILE
    )
    assert result.returncode == 0, result.stderr
    page = out.read_text(encoding="utf-8")
    values = _check_page(page)
    assert HOSTILE in values["SHARE_TEXT"]
    assert HOSTILE in values["CERT_URL"]
    byline = re.search(r'<p class="byline">(.*?)</p>', page, flags=re.S).group(1)
    assert html.unescape(byline).startswith(HOSTILE)
    href = re.search(r'<a class="mono-text" href="([^"]*)"', page).group(1)
    assert html.unescape(href) == "https://example.com/a?b=1&c=\"'</script><img/src=x>"


@pytest.mark.parametrize(
    "field,value",
    [
        ("liveSurface", "javascript:alert(1)"),
        ("liveSurface", " JavaScript:alert(1)"),
        ("liveSurface", "http://example.com/"),
        ("liveSurface", "data:text/html,<script>alert(1)</script>"),
        ("liveSurface", "https:alert(1)"),
        ("discussion", "javascript:alert(1)"),
    ],
)
def test_adopter_page_refuses_links_that_are_not_https(tmp_path, field, value):
    result, out = _render(
        tmp_path,
        "render_adopter_cert.py",
        _credential(_adopter_intent(**{field: value})),
        "--slug",
        "demo",
    )
    assert result.returncode == 2
    assert f"{field} must be an https:// link" in result.stderr
    assert not out.exists()


def test_script_json_reads_back_the_same():
    sys.path.insert(0, str(SCRIPTS))
    try:
        from cert_page_text import script_json
    finally:
        sys.path.remove(str(SCRIPTS))
    literal = script_json(HOSTILE)
    for raw in ("<", ">", "&", "\u2028", "\u2029"):
        assert raw not in literal
    assert json.loads(literal) == HOSTILE


def test_a_link_with_a_user_name_or_backslash_is_refused():
    sys.path.insert(0, str(SCRIPTS))
    try:
        from cert_page_text import https_link
    finally:
        sys.path.remove(str(SCRIPTS))
    for bad in (
        "https://vouch-protocol.org@evil.example/",
        "https://user:pw@evil.example/",
        "https://evil.example\\@good.example",
        "https://a.b/\x00",
    ):
        with pytest.raises(ValueError):
            https_link(bad, "liveSurface")
    assert (
        https_link("https://example.com/path?q=1", "liveSurface") == "https://example.com/path?q=1"
    )
