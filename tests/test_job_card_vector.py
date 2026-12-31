"""test-vectors/sign-tools/job-card.json says what a call signs under a job card, and stays so."""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "test-vectors" / "sign-tools"


def test_the_job_card_vector_is_up_to_date():
    spec = importlib.util.spec_from_file_location("job_card_vector", HERE / "generate_job_card.py")
    made = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(made)
    saved = json.loads((HERE / "job-card.json").read_text(encoding="utf-8"))
    assert made.CASES == saved["cases"]
    assert made.GRANTS == saved["grants"]
