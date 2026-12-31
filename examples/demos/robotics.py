"""A building operator grants a robot access to one door. The door checks the
robot's signed request on the spot, offline, with no call to a server."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.robotics import authorize_access, build_access_grant, build_access_request

operator, robot_a, robot_b = (generate_identity() for _ in range(3))
# The door knows the operator's and the robots' public keys ahead of time.
keys = {k.did: k.public_key_jwk for k in (operator, robot_a, robot_b)}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
mldsa = {
    k.did: Signer.from_keypair(k).public_key_mldsa_multikey() for k in (operator, robot_a, robot_b)
}
seen = set()  # the door remembers each request it has allowed, so none is used twice

# 1. The operator grants Robot A "open" and "close" on door-3, for one hour.
grant = build_access_grant(
    Signer.from_keypair(operator),
    robot_did=robot_a.did,
    resource="door-3",
    operations=["open", "close"],
    zone="cell-3",
    valid_seconds=3600,
)
# The same kind of grant, but it was issued two hours ago, so its hour is over.
old_grant = build_access_grant(
    Signer.from_keypair(operator),
    robot_did=robot_a.did,
    resource="door-3",
    operations=["open", "close"],
    valid_seconds=3600,
    granted_at=datetime.now(timezone.utc) - timedelta(hours=2),
)


def ask(label, robot, operation, grant, expect, request=None):
    """The robot signs a request for one operation. The door decides offline."""
    request = request or build_access_request(
        Signer.from_keypair(robot),
        robot_did=robot.did,
        resource="door-3",
        operation=operation,
        zone="cell-3",
    )
    result = authorize_access(grant, request, keys, keys, seen_nonces=seen, mldsa_keys=mldsa)
    assert result.ok == expect, result.reasons
    print(
        f"{label}: {'authorized' if result.ok else 'refused (' + '; '.join(result.reasons) + ')'}"
    )
    return request


opened = ask("Robot A opens door-3, inside the window", robot_a, "open", grant, True)
ask("Robot A asks to unlock_admin on door-3", robot_a, "unlock_admin", grant, False)
ask("Robot A opens door-3 after the window closed", robot_a, "open", old_grant, False)
ask("Robot B presents Robot A's grant", robot_b, "open", grant, False)
ask("Robot A's open request sent a second time", robot_a, "open", grant, False, request=opened)
