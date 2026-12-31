/**
 * Signed tools, checks for a set of tools, and the key scan.
 *
 * Every function takes the request's members as an object, with the same names
 * in every Vouch Protocol SDK.
 */

import { ruleCall } from '../core';
import { withSecondKeys } from '../record-proofs';
import { rulesRequest, type Members } from '../rules-request';

export type ToolAnswer = Record<string, any>;

function run(fn: string, members: Members, needsNow: boolean): ToolAnswer {
  return ruleCall('toolRules', withSecondKeys(rulesRequest(fn, members, needsNow), ['toolSign'], ['toolCheck']));
}

/**
 * Sign a tool's name, description and input schema (`seedB64`, `did`, `tool` as JSON text).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signTool } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const tool = JSON.stringify({ name: 'read_file', description: 'Reads a file.' });
 * const signed = signTool({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, did: keys.did, tool });
 * console.log(signed.tool); // the tool with its signature
 * ```
 */
export const signTool = (members: Members) => run('toolSign', members, true);
/**
 * Whether to call a tool (`tool`, `publishers`, and as you like `requireSigned`, `approved`).
 *
 * @example
 * ```ts
 * import { generateDidKeyIdentity, signTool, checkTool } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateDidKeyIdentity();
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const seedB64 = seed.toString('base64');
 * const tool = JSON.stringify({ name: 'read_file', description: 'Reads a file.' });
 * const signed = signTool({ seedB64, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey, did: keys.did, tool });
 * console.log(checkTool({ tool: signed.tool, publishers: { [keys.did]: { ed25519: keys.did, mldsa: mldsa.publicKey } } }).allowed); // true
 * ```
 */
export const checkTool = (members: Members) => run('toolCheck', members, false);
/**
 * Check a tool a person is approving. When allowed, keep its `digest` under its `name`.
 *
 * @example
 * ```ts
 * import { approveTool } from '@vouch-protocol-official/sdk';
 *
 * const tool = JSON.stringify({ name: 'read_file', description: 'Reads a file.' });
 * const approved = approveTool({ tool, publishers: {}, requireSigned: false });
 * console.log(approved.name, approved.digest); // keep the digest under the name
 * ```
 */
export const approveTool = (members: Members) => run('toolCheck', { ...members, approve: true }, false);
/**
 * The digest of the parts of a tool that are signed (`tool`).
 *
 * @example
 * ```ts
 * import { toolDigest } from '@vouch-protocol-official/sdk';
 *
 * const tool = JSON.stringify({ name: 'read_file', description: 'Reads a file.' });
 * console.log(toolDigest({ tool }).digest);
 * ```
 */
export const toolDigest = (members: Members) => run('toolDigest', members, false);
/**
 * Whether a set of tools can read private data, take in strange text and send
 * things out (`capabilities`, or a `credential`: the JSON text of a credential,
 * a grant or a grant chain). Throws when the credential cannot be read in full,
 * or names nothing.
 *
 * @example
 * ```ts
 * import { analyzeTrifecta } from '@vouch-protocol-official/sdk';
 *
 * const answer = analyzeTrifecta({ capabilities: ['read_database', 'fetch_url', 'send_email'] });
 * console.log(answer.lethal); // true
 * ```
 */
export const analyzeTrifecta = (members: Members) => run('trifecta', members, false);
/**
 * Find private keys in a text. The answer never holds a letter of a key.
 *
 * @example
 * ```ts
 * import { scanText } from '@vouch-protocol-official/sdk';
 *
 * console.log(scanText('nothing secret here').findings); // []
 * ```
 */
export const scanText = (text: string) => run('scanText', { text }, false);
