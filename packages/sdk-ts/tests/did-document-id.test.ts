/** A DID document that names another DID refuses the credential, also when the caller hands over the issuer's key. */
import { describe, expect, test } from 'vitest';

import { Signer, generateIdentity, resolveDidWebDocument, verify } from '../src';

const DID = 'did:web:issuer.example';

async function setup() {
  const keys = await generateIdentity('issuer.example');
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did: DID });
  const credential = await signer.sign({ action: 'read', target: 't', resource: 'r' });
  const vm = `${DID}#key-1`;
  const document = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: DID,
    verificationMethod: [{ id: vm, type: 'Multikey', controller: DID, publicKeyMultibase: keys.publicKeyMultikey }],
    assertionMethod: [vm],
  };
  const check = (doc: unknown, key?: string) =>
    verify(credential, key, {
      replayStore: false, // one credential, checked many times
      fetchDidDocument: async () => {
        if (doc === undefined) throw new Error('not found');
        return doc;
      },
    } as never);
  return { keys, document, check };
}

describe("the DID document's id", () => {
  test('decides with and without the issuer key handed over', async () => {
    const { keys, document, check } = await setup();
    const { id: _id, ...noId } = document;
    for (const key of [undefined, keys.publicKeyMultikey]) {
      expect((await check(document, key)).isValid).toBe(true);
      for (const doc of [{ ...document, id: 'did:web:other.example' }, noId, { ...document, id: [DID] }, { ...document, id: null }]) {
        expect((await check(doc, key)).isValid, JSON.stringify(doc.id)).toBe(false);
      }
    }
    // No document at all: the key handed over decides, as in every SDK.
    expect((await check(undefined, keys.publicKeyMultikey)).isValid).toBe(true);
    expect((await check(undefined)).isValid).toBe(false);
  });

  test('the exported lookup still refuses a document of another DID', async () => {
    const { document } = await setup();
    await expect(resolveDidWebDocument(DID, async () => ({ ...document, id: 'did:web:other.example' }))).rejects.toThrow(
      "the DID document's id is not the DID"
    );
    expect(await resolveDidWebDocument(DID, async () => document)).toEqual(document);
  });
});
