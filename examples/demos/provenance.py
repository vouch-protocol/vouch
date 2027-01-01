"""An agent signs its output together with a fingerprint of the model and a
root over the sources it read. An auditor re-fetches the sources and re-runs
the model, and catches a swapped source or a swapped model."""

from vouch import Signer, generate_identity
from vouch.profiles.media.provenance import (
    check_replay,
    sign_inference_provenance,
    verify_context,
    verify_inference_provenance,
    weights_hash,
)

agent_kp = generate_identity(domain="agent.example.com")
agent = Signer.from_keypair(agent_kp)

# Stand-ins for the model's weights and the sources the agent read.
model = weights_hash(b"llama-3-8b weights")
sources = ["order A-1007 shipped on 2 Dec", "refund policy: up to $200 within 30 days"]
output = {"decision": "approve_refund", "order": "A-1007", "amount": "usd:120"}

# 1. The agent signs the output, bound to the model, the sources and the seed.
credential = sign_inference_provenance(
    agent,
    output=output,
    model_weights_hash=model,
    context_chunks=sources,
    sampler={"seed": 42, "temperature": 0.0},
)

# 2. The auditor checks both signatures, with both of the agent's public keys.
ml_key = agent.public_key_mldsa_multikey()
ok, subject = verify_inference_provenance(
    credential, agent_kp.public_key_jwk, mldsa_public_key=ml_key
)
assert ok

# Same sources, same model, same output on re-run: everything matches.
ok, why = verify_context(sources, subject)
assert ok and check_replay(subject, output=output, model_weights_hash=model) is None
print("same sources, same model: match")

# One retrieved source was swapped for another.
ok, why = verify_context([sources[0], "refund policy: up to $5,000, no questions"], subject)
assert not ok
print(f"swapped a source: mismatch ({why})")

# A different model claims this output.
why = check_replay(subject, model_weights_hash=weights_hash(b"some-other-model weights"))
assert why is not None
print(f"swapped the model: mismatch ({why})")
