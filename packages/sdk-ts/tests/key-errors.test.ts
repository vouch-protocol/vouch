/**
 * An error about a key says what is wrong and repeats none of the key.
 * Every key here is made up for the test.
 */
import * as crypto from 'crypto';

import { describe, expect, it } from 'vitest';

import { parseKeyJson } from '../src/key-json';
import { didKeyFor } from '../src/keysource';
import { splitIdentity } from '../src/recovery';
import { Signer } from '../src/signer';
import { Verifier } from '../src/verifier';

const seed = crypto.createHash('sha256').update('a made-up key for this test').digest();
const D = seed.toString('base64url');
const JWK = JSON.stringify({ crv: 'Ed25519', d: D, kty: 'OKP' });

/** A key as it may arrive when something went wrong on the way. */
const BROKEN: Record<string, string> = {
  'the seed alone': D,
  'cut at the start': JWK.slice(JWK.indexOf(D)),
  'cut inside the key': JWK.slice(0, JWK.indexOf(D) + 20),
  'a stray quote': JWK.replace(D, `${D.slice(0, 20)}"${D.slice(20)}`),
  'text after it': `${JWK} ${D}`,
  'single quotes': JWK.replace(/"/g, "'"),
};

const READERS: Record<string, (text: string) => unknown> = {
  parseKeyJson,
  Signer: (text) => new Signer({ privateKey: text, did: 'did:web:agent.example.com' }),
  didKeyFor,
  'splitIdentity text': (text) => splitIdentity(text, { threshold: 2, shares: 3 }),
  'splitIdentity object': (text) => splitIdentity({ privateKeyJwk: text }, { threshold: 2, shares: 3 }),
  addTrustedRoot: (text) => new Verifier().addTrustedRoot('did:web:root.example.com', text),
};

describe('an error about a key', () => {
  for (const [reader, read] of Object.entries(READERS)) {
    it.each(Object.entries(BROKEN))(`${reader}: %s`, (_name, text) => {
      let error: Error | undefined;
      try {
        read(text);
      } catch (e) {
        error = e as Error;
      }
      expect(error).toBeInstanceOf(SyntaxError);
      const said = `${error!.message}\n${error!.stack}\n${String(error!.cause)}`;
      for (let i = 0; i + 5 <= D.length; i++) expect(said).not.toContain(D.slice(i, i + 5));
    });
  }

  it('still reads a good key', () => {
    expect(parseKeyJson(JWK)).toEqual({ crv: 'Ed25519', d: D, kty: 'OKP' });
    expect(didKeyFor(JWK)).toMatch(/^did:key:z6Mk/);
  });
});
