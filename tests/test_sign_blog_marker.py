"""scripts/sign_blog.py must mark the project's own blog signatures.

The short-link worker shows a paper as verified only when its stored record
has source == "project".
"""

import importlib.util
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "sign_blog.py"


def test_blog_signature_record_is_marked_as_project(tmp_path, monkeypatch) -> None:
    spec = importlib.util.spec_from_file_location("sign_blog_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    post = tmp_path / "who-authorized-this-problem.html"
    post.write_text(
        "<html><body><h1>A title</h1><article><p>Some text.</p></article></body></html>",
        encoding="utf-8",
    )
    uploads: List[Tuple[str, Dict[str, Any]]] = []
    monkeypatch.setattr(module, "upload_to_kv", lambda key, value: uploads.append((key, value)))
    monkeypatch.setattr(module, "add_verify_badge_to_html", lambda *args: None)

    module.process_file(str(post))

    assert len(uploads) == 1
    key, record = uploads[0]
    assert key == "paper:tech001"
    assert record["source"] == "project"
    assert "tier" not in record
