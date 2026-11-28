"""The CLI must work on a plain `pip install vouch-protocol`, without the [server] extra.

Kept out of test_validator_cli.py, which is skipped when FastAPI is missing.
"""


def test_cli_works_without_the_server_extra():
    """Every command but `vouch validator` must run without FastAPI installed."""
    import os
    import subprocess
    import sys

    code = (
        "import sys; sys.modules['fastapi'] = None; sys.modules['uvicorn'] = None; "
        "sys.argv = ['vouch', '--help']; from vouch.cli import main; main()"
    )
    env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(__file__))}
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "validator" in result.stdout
