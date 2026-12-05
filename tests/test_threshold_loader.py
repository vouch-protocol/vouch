"""vouch.identity.threshold loads no native library of its own.

It runs on the core built into the installed package (vouch._core). A library
named by an environment variable, found in the working folder or on a system
path is never loaded, so nothing outside the package can stand in for the
threshold cryptography.
"""

import ctypes

import pytest

import vouch.identity.threshold as threshold


def test_no_library_is_loaded_from_the_environment_or_a_path(monkeypatch, tmp_path):
    loaded = []
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: loaded.append(a) or None)
    bogus = tmp_path / "libvouch_core_uniffi.so"
    bogus.write_bytes(b"not a library")
    monkeypatch.setenv("VOUCH_CORE_LIB", str(bogus))
    monkeypatch.chdir(tmp_path)
    result = threshold.generate_key(2, 3)
    assert len(result.shares) == 3
    assert loaded == []
    assert not hasattr(threshold, "_load_library")


def test_a_core_refusal_is_a_threshold_error():
    with pytest.raises(threshold.ThresholdError):
        threshold.generate_key(3, 2)
