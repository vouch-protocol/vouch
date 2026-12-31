"""Tests for post-quantum signing of robot credentials."""

import base64
import unittest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.profiles.robotics import (
    CLASSICAL_CRYPTOSUITE,
    POST_QUANTUM_CRYPTOSUITE,
    SoftwareRootOfTrust,
    is_post_quantum,
    migrate_to_post_quantum,
    mint_robot_identity,
    sign_robot_post_quantum,
    verify_robot_post_quantum,
    verify_robot_credential,
)
from vouch.profiles.robotics.identity import ROBOT_IDENTITY_TYPE


def _robot(domain="robot.example.com", post_quantum=True):
    """A robot identity and its signer, with an ML-DSA-44 key unless asked
    for an Ed25519 key alone."""
    kp = generate_identity(domain=domain, post_quantum=post_quantum)
    return kp, Signer.from_keypair(kp)


class TestPQSigning(unittest.TestCase):
    def setUp(self):
        self.kp, self.robot = _robot()
        self.root = SoftwareRootOfTrust(kind="TPM")

    def _identity_pq(self):
        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="SN-1"
        )
        return sign_robot_post_quantum(classical, self.robot)

    def test_sign_pq_emits_a_proof_set(self):
        cred = self._identity_pq()
        self.assertTrue(is_post_quantum(cred))
        proofs = cred["proof"]
        self.assertIsInstance(proofs, list)
        self.assertEqual(
            [p["cryptosuite"] for p in proofs],
            [CLASSICAL_CRYPTOSUITE, POST_QUANTUM_CRYPTOSUITE],
        )
        self.assertTrue(proofs[0]["proofValue"].startswith("z"))
        self.assertTrue(proofs[1]["proofValue"].startswith("u"))
        self.assertIn(ROBOT_IDENTITY_TYPE, cred["type"])

    def test_sign_pq_never_emits_the_composite(self):
        cred = self._identity_pq()
        self.assertNotIn("hybrid-eddsa-mldsa44-jcs-2026", [p["cryptosuite"] for p in cred["proof"]])

    def test_a_valid_composite_robot_credential_is_refused(self):
        """A robot credential under the earlier composite proof is refused,
        even though both of its signatures are valid: one proof object is an
        eddsa-jcs-2022 proof or it is refused."""
        from _composite import COMPOSITE_CRYPTOSUITE, build_composite_proof

        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="SN-1"
        )
        ml_pub = self.robot.public_key_mldsa()
        body = {k: v for k, v in classical.items() if k != "proof"}
        body["proof"] = build_composite_proof(
            body,
            ed25519_private_key=self.robot._raw_priv,
            mldsa_secret_key=self.robot._mldsa_secret,
            verification_method=self.robot.verification_method_id(),
        )
        self.assertEqual(body["proof"]["cryptosuite"], COMPOSITE_CRYPTOSUITE)
        self.assertFalse(is_post_quantum(body))
        self.assertFalse(verify_robot_post_quantum(body, self.kp.public_key_jwk, ml_pub))
        self.assertFalse(
            verify_robot_credential(
                body, {self.kp.did: self.kp.public_key_jwk}, mldsa_public_key=ml_pub
            )
        )
        self.assertFalse(verify_robot_credential(body, {self.kp.did: self.kp.public_key_jwk}))
        # The same body under a proof set verifies.
        again = migrate_to_post_quantum(body, self.robot)
        self.assertTrue(
            verify_robot_credential(
                again, {self.kp.did: self.kp.public_key_jwk}, mldsa_public_key=ml_pub
            )
        )

    def test_an_agent_whose_identity_holds_no_pq_key_gets_a_robotics_error(self):
        """No key is made up: the refusal says how to add one, in the error
        robot code catches."""
        from vouch import AgentIdentity
        from vouch.profiles.robotics.identity import RoboticsError

        kp, _ = _robot(post_quantum=False)
        agent = AgentIdentity.from_keypair(kp)
        classical = mint_robot_identity(
            agent.signer, self.root, make="Acme", model="AR-7", serial="SN-1"
        )
        with self.assertRaises(RoboticsError) as refused:
            sign_robot_post_quantum(classical, agent.signer)
        self.assertIn("agent.add_post_quantum_key()", str(refused.exception))
        self.assertIsNone(getattr(agent.signer, "_mldsa_secret", None))

    def test_an_agent_whose_identity_holds_a_pq_key_signs_with_it(self):
        from vouch import AgentIdentity
        from vouch.keys import new_post_quantum_key

        kp, _ = _robot(post_quantum=False)
        kp.additional_keys.append(new_post_quantum_key())
        agent = AgentIdentity.from_keypair(kp)
        classical = mint_robot_identity(
            agent.signer, self.root, make="Acme", model="AR-7", serial="SN-1"
        )
        cred = sign_robot_post_quantum(classical, agent.signer)
        self.assertTrue(verify_robot_post_quantum(cred, kp.public_key_jwk, kp.mldsa_keypair()[0]))
        # Another identity's ML-DSA key does not check it.
        self.assertFalse(
            verify_robot_post_quantum(cred, kp.public_key_jwk, self.kp.mldsa_keypair()[0])
        )

    def test_pq_credential_verifies(self):
        cred = self._identity_pq()
        ml_pub = self.robot.public_key_mldsa()
        self.assertTrue(verify_robot_post_quantum(cred, self.kp.public_key_jwk, ml_pub))

    def test_pq_accepts_mldsa_multikey_string(self):
        cred = self._identity_pq()
        ml_multikey = self.robot.public_key_mldsa_multikey()
        self.assertTrue(ml_multikey.startswith("u"))
        self.assertTrue(verify_robot_post_quantum(cred, self.kp.public_key_jwk, ml_multikey))
        # The same key in base58btc ("z") is refused.
        body = ml_multikey[1:]
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        base58 = "z" + multikey._b58encode(raw)
        self.assertFalse(verify_robot_post_quantum(cred, self.kp.public_key_jwk, base58))

    def test_tampered_pq_credential_fails(self):
        cred = self._identity_pq()
        cred["credentialSubject"]["make"] = "Tampered"
        ml_pub = self.robot.public_key_mldsa()
        self.assertFalse(verify_robot_post_quantum(cred, self.kp.public_key_jwk, ml_pub))

    def test_wrong_pq_key_fails(self):
        cred = self._identity_pq()
        _, other = _robot("other.example.com")
        self.assertFalse(
            verify_robot_post_quantum(cred, self.kp.public_key_jwk, other.public_key_mldsa())
        )


class TestDualVerify(unittest.TestCase):
    def setUp(self):
        self.kp, self.robot = _robot()
        self.root = SoftwareRootOfTrust(kind="TPM")

    def test_dual_verify_handles_classical(self):
        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="S"
        )
        self.assertFalse(is_post_quantum(classical))
        keys = {self.kp.did: self.kp.public_key_jwk}
        # Since 5.0 a classical credential is refused unless the caller opts out.
        self.assertFalse(verify_robot_credential(classical, keys))
        self.assertTrue(verify_robot_credential(classical, keys, require_post_quantum=False))

    def test_dual_verify_handles_hybrid(self):
        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="S"
        )
        pq = sign_robot_post_quantum(classical, self.robot)
        ml_pub = self.robot.public_key_mldsa()
        self.assertTrue(
            verify_robot_credential(
                pq, {self.kp.did: self.kp.public_key_jwk}, mldsa_public_key=ml_pub
            )
        )

    def test_hybrid_without_pq_key_is_refused(self):
        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="S"
        )
        pq = sign_robot_post_quantum(classical, self.robot)
        self.assertFalse(verify_robot_credential(pq, {self.kp.did: self.kp.public_key_jwk}))

    def test_stripped_pq_proof_set_is_not_downgraded_to_classical(self):
        """A post-quantum proof set stripped to its lone Ed25519 proof must not
        be accepted when the caller supplied an ML-DSA-44 key. Supplying the key
        means the caller requires the post-quantum proof, so a downgraded
        credential is rejected even though the extracted Ed25519 proof is
        genuine, with or without the opt-out. It is refused by default with no
        key either, and verifies only when the caller opts out and gives no
        ML-DSA key."""
        classical = mint_robot_identity(
            self.robot, self.root, make="Acme", model="AR-7", serial="S"
        )
        pq = sign_robot_post_quantum(classical, self.robot)
        ml_pub = self.robot.public_key_mldsa()

        # The attacker strips the proof set down to just the standalone
        # eddsa-jcs-2022 proof object, dropping the ML-DSA-44 proof.
        proofs = pq["proof"]
        self.assertEqual(proofs[0]["cryptosuite"], CLASSICAL_CRYPTOSUITE)
        stripped = {k: v for k, v in pq.items() if k != "proof"}
        stripped["proof"] = proofs[0]

        # The extracted Ed25519 proof is itself genuine, so it is not detected
        # as a post-quantum credential any more.
        self.assertFalse(is_post_quantum(stripped))

        # A caller that requires post-quantum (passes the ML-DSA-44 key) must
        # reject the downgraded credential.
        keys = {self.kp.did: self.kp.public_key_jwk}
        for opt in (True, False):
            self.assertFalse(
                verify_robot_credential(
                    stripped, keys, mldsa_public_key=ml_pub, require_post_quantum=opt
                )
            )
        self.assertFalse(verify_robot_credential(stripped, keys))

        # A caller that accepts classical credentials (opts out, no ML-DSA
        # key) still verifies the genuine extracted Ed25519 proof.
        self.assertTrue(verify_robot_credential(stripped, keys, require_post_quantum=False))


class TestMigration(unittest.TestCase):
    def test_migrate_preserves_body_and_upgrades_proof(self):
        kp, robot = _robot()
        root = SoftwareRootOfTrust(kind="TPM")
        classical = mint_robot_identity(robot, root, make="Acme", model="AR-7", serial="SN-9")
        self.assertFalse(is_post_quantum(classical))

        migrated = migrate_to_post_quantum(classical, robot)
        self.assertTrue(is_post_quantum(migrated))
        # The credential body is preserved, only the proof changed.
        self.assertEqual(migrated["credentialSubject"], classical["credentialSubject"])
        self.assertEqual(migrated["type"], classical["type"])
        ml_pub = robot.public_key_mldsa()
        self.assertTrue(
            verify_robot_credential(migrated, {kp.did: kp.public_key_jwk}, mldsa_public_key=ml_pub)
        )


if __name__ == "__main__":
    unittest.main()
