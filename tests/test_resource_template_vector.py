"""The shared cases of test-vectors/resource-template: what a template gives."""

import json
from pathlib import Path

import pytest

from vouch._template import TemplateError, check_resource, fill_template

VECTOR = json.loads(
    (Path(__file__).parents[1] / "test-vectors" / "resource-template" / "vector.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda case: case["name"])
def test_a_template_gives_the_shared_text(case):
    check_resource(case["template"], None, "tool")
    if case["text"] is None:
        with pytest.raises(TemplateError):
            fill_template(case["template"], case["arguments"])
    else:
        assert fill_template(case["template"], case["arguments"]) == case["text"]


@pytest.mark.parametrize("template", VECTOR["badTemplates"])
def test_a_template_with_other_braces_is_refused(template):
    with pytest.raises(ValueError, match="fields only|between the fields"):
        check_resource(template, None, "tool")


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_a_value_json_cannot_hold_is_refused(value):
    with pytest.raises(ValueError, match="JSON cannot hold"):
        fill_template("reports/{path}", {"path": value})
