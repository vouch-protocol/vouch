"""The CLI must work on a plain `pip install vouch-protocol`, without the [vitals] extra.

Kept out of test_vitals_cli.py, which is skipped when FastAPI is missing.
"""


def test_cli_works_without_the_server_extra():
    """Every command but `vouch vitals` must run without FastAPI installed."""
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
    assert "vitals" in result.stdout


def test_vitals_without_the_server_extra_says_what_to_install():
    """`vouch vitals` without FastAPI prints the install hint, not a traceback."""
    import os
    import subprocess
    import sys

    code = (
        "import sys; sys.modules['fastapi'] = None; sys.modules['uvicorn'] = None; "
        "sys.argv = ['vouch', 'vitals', '--dev', '--did', 'did:web:localhost']; "
        "from vouch.cli import main; sys.exit(main())"
    )
    env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(__file__))}
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert result.returncode == 1, result.stderr
    assert 'pip install "vouch-protocol[vitals]"' in result.stderr
    assert "Traceback" not in result.stderr
