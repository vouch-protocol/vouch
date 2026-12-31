/**
 * Example: Sign a file or other binary data
 *
 * The sidecar signs intents, not file bytes. To vouch for a file, hash it
 * here, then ask the sidecar to sign an intent whose resource names that
 * hash. Anyone holding the file can hash it again and compare.
 *
 * The sidecar's policy must allow the action and target used below.
 */

import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { SidecarClient } from '@vouch-protocol-official/sdk';

function sha256Hex(data: Uint8Array): string {
    return createHash('sha256').update(data).digest('hex');
}

// ============================================================================
// Any bytes (Node.js)
// ============================================================================

async function signBytes(sidecar: SidecarClient, name: string, bytes: Uint8Array) {
    const credential = await sidecar.sign({
        action: 'publish_file',
        target: name,
        resource: `urn:sha256:${sha256Hex(bytes)}`,
    });

    console.log(`Signed ${name} (${bytes.length} bytes).`);
    console.log(`   Issuer: ${String(credential.issuer)}`);
    return credential;
}

// ============================================================================
// A file on disk
// ============================================================================

async function signFileInNode(sidecar: SidecarClient) {
    const filePath = path.join(__dirname, 'sample.txt');

    if (!fs.existsSync(filePath)) {
        fs.writeFileSync(filePath, 'Sample content for Node.js signing test');
    }

    const credential = await signBytes(sidecar, path.basename(filePath), fs.readFileSync(filePath));

    // Keep the credential next to the file it vouches for.
    fs.writeFileSync(`${filePath}.vouch.json`, JSON.stringify(credential, null, 2));
    console.log(`   Credential saved to ${filePath}.vouch.json`);
}

// ============================================================================
// A Blob or File (browser, or Node.js 20 or newer)
// ============================================================================

async function signBlob(sidecar: SidecarClient, blob: Blob, name: string) {
    const bytes = new Uint8Array(await blob.arrayBuffer());
    return signBytes(sidecar, name, bytes);
}

/**
 * Use this with <input type="file">. In a browser page, the sidecar's policy
 * must list the page's origin under network.allowedOrigins, and the client
 * needs the sidecar's token: new SidecarClient({ token }).
 *
 *   input.addEventListener('change', async () => {
 *     const file = input.files![0];
 *     const credential = await signBlob(new SidecarClient({ token }), file, file.name);
 *   });
 */

// ============================================================================
// Text, with a person's consent
// ============================================================================

async function signText(sidecar: SidecarClient) {
    // Only a sidecar started with --consent signs text, after asking the person
    // at the machine. Give it more time than the default 10 seconds.
    const consenting = new SidecarClient({ timeoutSeconds: 60 });
    const result = await consenting.signContent('Hello, World! This text was signed by Vouch Protocol.');

    console.log('Text signed.');
    console.log(`   DID: ${result.did}`);
    console.log(`   Content hash: ${result.content_hash}`);
}

async function main() {
    const sidecar = new SidecarClient();

    console.log('\nExample 1: Sign a blob');
    const blob = new Blob([new TextEncoder().encode('File content to sign')], { type: 'text/plain' });
    await signBlob(sidecar, blob, 'document.txt');

    console.log('\nExample 2: Sign a file on disk');
    await signFileInNode(sidecar);

    // Needs a sidecar started with --consent:
    //   await signText(sidecar);
}

export { signBlob, signBytes, signText };

main().catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
});
