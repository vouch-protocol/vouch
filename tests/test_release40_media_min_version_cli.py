"""`vouch media verify --min-version` for native records.

The library has refused older native record formats on request since 4.0's
media round; the CLI now takes the same choice.
"""

import json

import pytest

pytest.importorskip("PIL.Image")

from test_wave3_round4_media import _format_3_1_record  # noqa: E402

from vouch import cli  # noqa: E402


def _current_record(tmp_path):
    from PIL import Image

    from vouch.profiles.media.native import generate_keypair, sign_image_native

    key, did = generate_keypair()
    src = tmp_path / "src.png"
    Image.new("RGB", (16, 16), (1, 2, 3)).save(str(src))
    out = tmp_path / "signed.png"
    assert sign_image_native(
        src, key, did=did, display_name="S", output_path=out, create_sidecar=True
    ).success
    return out


def _verify(capsys, *argv):
    # These records have one signature, as the ones made with older versions do.
    code = cli.main(["media", "verify", "--no-require-post-quantum", *argv])
    return code, capsys.readouterr()


def test_min_version_refuses_an_older_record(tmp_path, capsys):
    out = _format_3_1_record(tmp_path)
    code, _ = _verify(capsys, str(out), "--json")
    assert code == 0  # accepted by default, with a warning
    code, captured = _verify(capsys, str(out), "--json", "--min-version", "3.2")
    assert code == 1
    report = json.loads(captured.out)
    assert report["is_valid"] is False
    assert "3.2" in report["error"]
    code, _ = _verify(capsys, str(out), "--min-version", "3.1")
    assert code == 0


def test_min_version_accepts_a_current_record(tmp_path, capsys):
    out = _current_record(tmp_path)
    code, captured = _verify(capsys, str(out), "--json", "--min-version", "3.2")
    assert code == 0
    assert json.loads(captured.out)["is_valid"] is True


def test_an_unknown_min_version_is_a_usage_error(tmp_path, capsys):
    out = _current_record(tmp_path)
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["media", "verify", str(out), "--min-version", "9.9"])
    assert exit_info.value.code == 2


def test_min_version_with_c2pa_is_refused(tmp_path, capsys):
    out = _current_record(tmp_path)
    code, captured = _verify(capsys, str(out), "--c2pa", "--min-version", "3.2")
    assert code == 1
    assert "--min-version" in captured.err
