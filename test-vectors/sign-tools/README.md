# sign-tools

What Python's `sign_tools` signs for one call to a plain function, with no grant.
Each case gives the tool's name, its arguments, any `target`, `resource` or
`amount` setting, and either the signed fields or `refused`. Cases marked
`floatText` turn on the difference between `1.0` and `1`, which JavaScript
cannot see.

Made by `generate.py` from the Python reference.

## job-card.json

What a call signs under a job card, and whether it carries both proofs. Each
case names one of the `grants` (a chain, the first grant first), the tool, its
arguments, whether the signer is a helper made while the job runs (`helper`),
and what the caller chose for `postQuantum` (null when nothing was chosen).
`expect` is the resource and the proofs, or `refused` with the reason
when the card does not allow the call. A null resource means the grant is no job
card, so the usual rules above say what the call acts on.

Every wrapper follows these: `sign_tools` and a call to an MCP tool, in every
language. The grants hold the intent alone, with no signature: these cases are
about what is signed, not about who signed the grant.

Made by `generate_job_card.py` from the Python reference.
