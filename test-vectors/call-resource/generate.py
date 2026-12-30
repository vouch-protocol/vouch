"""Make vector.json: what a call must name as its resource, from its arguments.

Judged by ``vouch.guard.call_resource``, the Python reference.

    PYTHONPATH=. python test-vectors/call-resource/generate.py
    PYTHONPATH=. python test-vectors/call-resource/generate.py --check
"""

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from vouch.guard import call_resource  # noqa: E402

PATH = os.path.join(os.path.dirname(__file__), "vector.json")

# (name, arguments as JSON text, template or None)
CASES = [
    ("all the arguments, in one order", '{"to":"bob","amount":10}', None),
    ("a credential argument is left out", '{"id":7,"credential":"secret"}', None),
    ("no arguments", "{}", None),
    ("nested values", '{"b":[1.5,true,null],"a":{"z":"\\u00e9"}}', None),
    ("1.0 is written as 1", '{"n":1.0}', None),
    ("a large whole number that fits", '{"n":18446744073709551615}', None),
    ("a template", '{"id":7}', "customers/{id}"),
    ("two fields", '{"a":"x","b":"y"}', "{a}/{b}"),
    ("a credential is not a template argument", '{"path":"q3","credential":"c"}', "reports/{path}"),
    ("a number past 64 bits", '{"n":18446744073709551616}', None),
    ("a float past 64 bits", '{"n":1e20}', None),
    ("a float past 64 bits, in a list", '{"n":[{"m":-1e20}]}', None),
    ("a resource outside the template: dots", '{"path":"../secrets"}', "reports/{path}"),
    ("a resource outside the template: absolute", '{"path":"/etc/passwd"}', "reports/{path}"),
    (
        "a resource outside the template: a web address",
        '{"path":"https://evil.example/x"}',
        "reports/{path}",
    ),
    ("a pattern as a name", '{"path":"*"}', "reports/{path}"),
    ("an encoded dot part", '{"path":"%2e%2e/x"}', "reports/{path}"),
    ("the value holds what ends its field", '{"a":"x/y","b":"z"}', "{a}/{b}"),
    ("a missing argument", "{}", "reports/{path}"),
    ("a list for a field", '{"path":["a"]}', "reports/{path}"),
    ("an empty part", '{"path":""}', "reports/{path}/x"),
    ("a template that gives no text", '{"path":""}', "{path}"),
]


def judge(arguments, template):
    try:
        return call_resource(json.loads(arguments), template)
    except Exception:  # noqa: BLE001 - every refusal is one here
        return None


def main() -> None:
    vector = {
        "description": (
            "What a call must name as its resource: from all its arguments, or from a template "
            "filled from them. resource is null when the arguments are refused. Made by "
            "generate.py with vouch.guard.call_resource."
        ),
        "cases": [
            {"name": n, "arguments": a, "template": t, "resource": judge(a, t)} for n, a, t in CASES
        ],
    }
    text = json.dumps(vector, indent=2) + "\n"
    if "--check" in sys.argv:
        with open(PATH, encoding="utf-8") as handle:
            if handle.read() != text:
                sys.exit("vector.json is out of date: run this script without --check")
        return
    with open(PATH, "w", encoding="utf-8") as handle:
        handle.write(text)


if __name__ == "__main__":
    main()
