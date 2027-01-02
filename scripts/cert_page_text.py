"""Write badge and input text into a certificate page safely.

Standard library only: the publish jobs run the render scripts with
`python3 -I` and no vouch package.
"""

import json
from urllib.parse import urlsplit

# Characters that must never appear raw inside an inline <script> block.
_SCRIPT_ESCAPES = {
    "<": "\\u003c",
    ">": "\\u003e",
    "&": "\\u0026",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
}


def script_json(value: object) -> str:
    """``value`` as a JavaScript literal that is safe inside a <script> block.

    The text reads the same once the browser runs the script.
    """
    text = json.dumps(value)
    for raw, escaped in _SCRIPT_ESCAPES.items():
        text = text.replace(raw, escaped)
    return text


def https_link(value: object, field: str) -> str:
    """``value`` if it is a plain https link, for use as an href.

    Raises:
      ValueError: the value is not an https link with a host.
    """
    text = str(value).strip()
    parts = urlsplit(text)
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or "\\" in text
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text)
    ):
        raise ValueError(
            f"{field} must be an https:// link with no user name or backslash, got {text!r}"
        )
    return text
