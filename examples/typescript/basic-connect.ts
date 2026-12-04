/**
 * Example: Connect to the signing sidecar
 *
 * The simplest example: check that the sidecar is running and ask who it is.
 * Start it first with `vouch sidecar --policy vouch-policy.json`.
 */

import { SidecarClient, SidecarError } from '@vouch-protocol-official/sdk';

async function main() {
    // http://127.0.0.1:8877 unless VOUCH_SIDECAR_URL or the `url` option says otherwise
    const sidecar = new SidecarClient();

    try {
        const health = await sidecar.health();
        console.log('The sidecar is running.');
        console.log(`   Health: ${JSON.stringify(health)}`);

        const { did, verificationMethod } = await sidecar.did();
        console.log(`   DID: ${did}`);
        console.log(`   Verification method: ${verificationMethod}`);
    } catch (error) {
        if (error instanceof SidecarError && error.status === 0) {
            // status 0 means no answer at all
            console.log('The sidecar is not running.');
            console.log('   Start it with: vouch sidecar --policy vouch-policy.json');
        } else {
            throw error;
        }
    }
}

main();
