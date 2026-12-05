"""Claims about the microcontroller build of the Rust core (no_std).

The no_std build cannot run inside Python, so these tests run the Rust tests
that check it: core/vouch-core/tests/no_std_path.rs, built with
``--no-default-features --features alloc``, the same library code the Pico and
ESP32-C3 builds compile.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "core" / "vouch-core" / "Cargo.toml"


def _run_no_std_test(name: str) -> None:
    if shutil.which("cargo") is None:
        pytest.skip("cargo is not installed")
    result = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(MANIFEST),
            "--no-default-features",
            "--features",
            "alloc",
            "--test",
            "no_std_path",
            "--",
            "--exact",
            name,
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-4000:]
    assert "test result: ok. 1 passed" in result.stdout, result.stdout[-4000:]


def test_a_no_std_build_refuses_what_needs_std():
    # An OS random source, the system clock, reading gzip and transcendental
    # math each give an error in the no_std build; writing a status list works.
    _run_no_std_test("no_std_build_refuses_what_needs_std")


def test_a_no_std_build_verifies_with_caller_time():
    _run_no_std_test("sign_and_verify_with_a_caller_seed_and_caller_time")


def test_a_no_std_build_refuses_deep_json_before_parsing():
    # 127-level JSON is refused on a 32 KiB thread stack; reading it would
    # need hundreds of KiB.
    _run_no_std_test("no_std_build_refuses_deep_json_on_a_small_stack")
