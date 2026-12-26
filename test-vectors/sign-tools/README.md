# sign-tools

What Python's `sign_tools` signs for one call to a plain function, with no grant.
Each case gives the tool's name, its arguments, any `target`, `resource` or
`amount` setting, and either the signed fields or `refused`. Cases marked
`floatText` turn on the difference between `1.0` and `1`, which JavaScript
cannot see.

Made by `generate.py` from the Python reference.
