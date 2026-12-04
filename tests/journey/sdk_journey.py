"""
Fresh-install journey, Python SDK: identity, delegation and attenuation
against the installed vouch-protocol package, the way a new user runs it.

    python sdk_journey.py

Exits 1 when any step does not give the answer a user expects. Taken from
the demo guide's shared payments service (no agent framework, no model).
Run it outside the repository so the installed package is the one imported.
"""

import copy
import logging
import sys
import time

import vouch
from vouch.delegation.grants import chain_links
from vouch.guard import Guard, require
from vouch.keys import generate_identity

logging.getLogger("vouch").setLevel(logging.ERROR)
FAILURES = []


def new_agent():
    identity = generate_identity()
    return vouch.Signer(private_key=identity.private_key_jwk, did=identity.did)


def payments_service(lead_did):
    guard = Guard(
        {
            "version": 1,
            "target": "payments",
            "trust": {"issuers": [lead_did], "roots": [lead_did]},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "vendors/**"}]}],
        }
    )

    @require(guard, resource=lambda args: f"vendors/{args['vendor']}")
    def pay_invoice(vendor: str, amount: int) -> str:
        return f"paid {amount} to {vendor}"

    @require(guard, resource=lambda args: f"vendors/{args['vendor']}")
    def close_account(vendor: str) -> str:
        return f"closed the {vendor} account"

    return pay_invoice, close_account


def expect(label, allowed, run):
    try:
        result = run()
        got = True
        print(f"  ALLOW    {label}: {result}")
    except Exception as error:  # noqa: BLE001 - a refusal is the answer
        got = False
        print(f"  REFUSED  {label}: {error}")
    if got != allowed:
        FAILURES.append(label)
        print(f"  !! expected {'ALLOW' if allowed else 'REFUSED'}")


def main() -> int:
    print(f"vouch-protocol {vouch.__version__} from {vouch.__file__}")
    lead, helper = new_agent(), new_agent()
    service_pay, service_close = payments_service(lead.did)

    def signed(signer, action, vendor, parent=None):
        intent = {"action": action, "target": "payments", "resource": f"vendors/{vendor}"}
        kw = {"parent_credential": parent} if parent is not None else {}
        return signer.sign(intent, valid_seconds=60, **kw)

    print("1. Identity")
    cred = signed(lead, "pay_invoice", "acme")
    expect("lead pays acme", True, lambda: service_pay("acme", 250, credential=cred))
    forged = copy.deepcopy(signed(lead, "pay_invoice", "acme"))
    forged["credentialSubject"]["intent"]["resource"] = "vendors/evil-corp"
    expect("tampered call refused", False, lambda: service_pay("evil-corp", 250, credential=forged))
    expect("replayed call refused", False, lambda: service_pay("acme", 250, credential=cred))

    print("2. Delegation")
    grant = vouch.delegate(
        action="pay_invoice",
        target="payments",
        resource="vendors/acme",
        to=helper.did,
        signer=lead,
        valid_seconds=3,
    )
    expect(
        "helper pays acme under the grant",
        True,
        lambda: service_pay("acme", 90, credential=signed(helper, "pay_invoice", "acme", grant)),
    )

    print("3. Attenuation")
    expect(
        "helper signs close_account outside the grant",
        False,
        lambda: signed(helper, "close_account", "acme", grant),
    )
    expect(
        "helper signs for globex outside the grant",
        False,
        lambda: signed(helper, "pay_invoice", "globex", grant),
    )
    intent = {"action": "close_account", "target": "payments", "resource": "vendors/acme"}
    rogue = helper.sign(intent, delegation_chain=chain_links([grant], intent))
    expect(
        "service refuses a call outside the grant",
        False,
        lambda: service_close("acme", credential=rogue),
    )
    time.sleep(4)
    expect(
        "helper signs after the grant expired",
        False,
        lambda: signed(helper, "pay_invoice", "acme", grant),
    )

    if FAILURES:
        print(f"FAILED: {FAILURES}")
        return 1
    print("journey passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
