/**
 * Example: Sign an intent through the sidecar
 *
 * The agent keeps no key. It tells the sidecar what it is about to do, and
 * the sidecar signs that intent if its policy allows it. Start the sidecar
 * first with `vouch sidecar --policy vouch-policy.json`.
 */

import { SidecarClient, SidecarError } from '@vouch-protocol-official/sdk';

async function signBasicIntent(sidecar: SidecarClient) {
    const credential = await sidecar.sign({
        action: 'read_database',
        target: 'users_table',
        resource: 'https://api.example.org/v1/users',
    });

    console.log('Intent signed.');
    console.log(`   Issuer: ${String(credential.issuer)}`);
    console.log(`   Valid until: ${String(credential.validUntil)}`);
}

async function signWithShortLife(sidecar: SidecarClient) {
    // Ask for a credential that lives for 60 seconds. The sidecar's policy
    // sets the longest life it will grant.
    const credential = await sidecar.sign(
        {
            action: 'transfer',
            target: 'payments',
            resource: 'https://api.example.org/v1/transfers/42',
        },
        { validSeconds: 60 },
    );

    console.log('Short-lived credential signed.');
    console.log(`   Valid until: ${String(credential.validUntil)}`);
}

async function signUnderAGrant(sidecar: SidecarClient, grant: Record<string, unknown>) {
    // Act under a grant someone gave this agent. The sidecar checks the intent
    // against the grant and builds the delegation links itself. For a longer
    // chain, pass the list of grants, root first.
    const credential = await sidecar.sign(
        {
            action: 'read',
            target: 'reports',
            resource: 'https://api.example.org/v1/reports/1',
        },
        { parentCredential: grant },
    );

    console.log('Signed under a grant.');
    console.log(`   Issuer: ${String(credential.issuer)}`);
}

async function signWithPostQuantumProof(sidecar: SidecarClient) {
    // Separate proofs over the same bytes: Ed25519 and ML-DSA-44, and SLH-DSA
    // too when the sidecar's identity holds that key. postQuantum was called
    // hybrid before; that name still works.
    const credential = await sidecar.sign(
        {
            action: 'read_database',
            target: 'users_table',
            resource: 'https://api.example.org/v1/users',
        },
        { postQuantum: true },
    );

    console.log('Hybrid credential signed.');
    console.log(`   Proofs: ${JSON.stringify(credential.proof).length} bytes of proof data`);
}

async function main() {
    const sidecar = new SidecarClient();

    try {
        console.log('\nExample 1: Sign an intent');
        await signBasicIntent(sidecar);

        console.log('\nExample 2: Short-lived credential');
        await signWithShortLife(sidecar);

        console.log('\nExample 3: Hybrid post-quantum proof set');
        await signWithPostQuantumProof(sidecar);

        // Example 4 needs a grant issued to this agent:
        //   await signUnderAGrant(sidecar, grant);
    } catch (error) {
        if (error instanceof SidecarError) {
            console.log(`The sidecar said no (${error.status}): ${error.reason}`);
        } else {
            throw error;
        }
    }
}

export { signUnderAGrant };

main();
