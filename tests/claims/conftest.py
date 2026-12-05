"""Run every claim case through every language once per session."""

import pytest


@pytest.fixture(scope="session")
def xcases():
    from claims_support import build_cases

    return {c["id"]: c for c in build_cases()}


@pytest.fixture(scope="session")
def xresults(xcases):
    import xlang

    return xlang.run_all(list(xcases.values()))
