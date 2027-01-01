'use client';

import { useEffect, useState } from 'react';

/** The calls of the Vouch Protocol WASM core the demos in this folder make. */
export type Core = {
  generateEd25519: () => string;
  didKeyFromEd25519: (publicB64: string) => string;
  ed25519Verify: (publicB64: string, messageB64: string, signatureB64: string) => boolean;
  issueCredential: (requestJson: string) => string;
  /** An ML-DSA key pair of a level: "ML-DSA-44" (also when none is given) or "ML-DSA-65". */
  generateMldsa: (level?: string) => string;
  encodeMldsaMultikey: (publicB64: string) => string;
  generateSlhdsa128: () => string;
  verifyWithKeys: (
    credentialJson: string,
    ed25519PublicB64: string,
    mldsaPublicB64: string | null,
    nowIso: string,
    skewSeconds: number,
    trustedRootJson: string,
    requirePostQuantum: boolean,
    slhdsa128PublicB64: string | null,
  ) => string;
  signDual: (
    credentialJson: string,
    ed25519SeedB64: string,
    mldsaSecretB64: string,
    mldsaPublicB64: string,
    ed25519VerificationMethod: string,
    mldsaVerificationMethod: string,
    created: string,
  ) => string;
  recoverySplitIdentity: (seedB64: string, threshold: number, shares: number) => string;
  recoveryRecoverIdentity: (sharesJson: string, did: string) => string;
  checkParentGrants: (requestJson: string) => string;
  grantChainRules: (requestJson: string) => string;
  verifyDecision: (requestJson: string) => string;
  thresholdGenerateKey: (minSigners: number, maxSigners: number) => string;
  thresholdCommit: (keyShareJson: string) => string;
  thresholdSignShare: (messageB64: string, keyShareJson: string, noncesB64: string, commitmentsJson: string) => string;
  thresholdAggregate: (messageB64: string, commitmentsJson: string, sharesJson: string, groupKeyJson: string) => string;
  guardRules: (requestJson: string) => string;
  guardAudit: (requestJson: string) => string;
  policyRules: (requestJson: string) => string;
  accountabilityRules: (requestJson: string) => string;
  jobRules: (requestJson: string) => string;
  attachProof: (credentialJson: string, seedB64: string, verificationMethod: string, created: string) => string;
  canonicalize: (json: string) => string;
  ed25519Sign: (seedB64: string, messageB64: string) => string;
  verifyProof: (credentialJson: string, publicB64: string) => boolean;
  decodeMultikey: (multikey: string) => string;
  canaryCommitment: (secret: string) => string;
  canarySecret: () => string;
  verifyEquivocationProof: (proofJson: string, publicKey: string) => string;
  createDidWebvhLog: (requestJson: string) => string;
  verifyDidWebvhLog: (requestJson: string) => string;
  limitsRules: (requestJson: string) => string;
  identityRules: (requestJson: string) => string;
  mediaRules: (requestJson: string) => string;
  mediaBytes: (requestJson: string, data: Uint8Array) => string;
  toolRules: (requestJson: string) => string;
  transportRules: (requestJson: string) => string;
  roboticsCall: (name: string, requestJson: string) => string;
  roboticsMintIdentity: (robotSeedB64: string, paramsJson: string) => string;
  roboticsVerifyIdentity: (
    credentialJson: string,
    robotPublicB64: string,
    issuerDid: string,
    hardwareRootMultikey: string,
    nowIso: string,
    postQuantumJson: string,
  ) => string;
  roboticsBuildKillswitch: (authoritySeedB64: string, paramsJson: string) => string;
  roboticsVerifyKillswitch: (
    credentialJson: string,
    publicB64: string,
    trustedAuthoritiesJson: string,
    issuerDid: string,
    nowIso: string,
    postQuantumJson: string,
  ) => string;
  roboticsBuildHello: (seedB64: string, paramsJson: string) => string;
  roboticsBuildAccept: (
    seedB64: string,
    helloJson: string,
    helloPublicB64: string,
    policyJson: string,
    paramsJson: string,
    postQuantumJson: string,
  ) => string;
  roboticsVerifyAccept: (
    acceptJson: string,
    acceptPublicB64: string,
    helloJson: string,
    expectedNonce: string,
    policyJson: string,
    responderDid: string,
    nowIso: string,
    postQuantumJson: string,
  ) => string;
  roboticsBuildConfirm: (
    seedB64: string,
    fromDid: string,
    sessionJson: string,
    created: string,
    paramsJson: string,
  ) => string;
  roboticsVerifyConfirm: (
    confirmJson: string,
    confirmPublicB64: string,
    acceptJson: string,
    initiatorDid: string,
    nowIso: string,
    postQuantumJson: string,
  ) => boolean;
  roboticsBuildRangeObservation: (seedB64: string, paramsJson: string) => string;
};

let corePromise: Promise<Record<string, unknown>> | null = null;

function loadModule(): Promise<Record<string, unknown>> {
  if (!corePromise) {
    corePromise = (async () => {
      const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<Record<string, unknown>>;
      const mod = await dynamicImport('/wasm/vouch_core_wasm.js');
      await (mod.default as () => Promise<unknown>)();
      return mod;
    })();
  }
  return corePromise;
}

export type CoreState = { core: Core | null; error: string };

/**
 * The core, once loaded. `needs` names the calls a demo makes: when the loaded
 * core lacks one, the demo says so and runs nothing.
 */
export function useCore(needs: (keyof Core)[]): CoreState {
  const [state, setState] = useState<CoreState>({ core: null, error: '' });
  const wanted = needs.join(',');
  useEffect(() => {
    let active = true;
    loadModule()
      .then((mod) => {
        const missing = wanted.split(',').filter((name) => typeof mod[name] !== 'function');
        if (missing.length) throw new Error(`this site's copy of the core does not have: ${missing.join(', ')}`);
        if (active) setState({ core: mod as unknown as Core, error: '' });
      })
      .catch((e) => {
        if (active) setState({ core: null, error: e instanceof Error ? e.message : String(e) });
      });
    return () => {
      active = false;
    };
  }, [wanted]);
  return state;
}

/** A signer's two keys: the Ed25519 one its did:key names, and the ML-DSA one a verifier pins. */
export type Identity = {
  seed_b64: string;
  public_b64: string;
  multikey: string;
  did_key: string;
  mldsa: { secret_b64: string; public_b64: string; multikey: string };
};
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

export const iso = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');
export const short = (text: string) => (text.length > 30 ? `${text.slice(0, 18)}…${text.slice(-6)}` : text);

/** The calls that make an identity. */
export type KeyCore = Pick<Core, 'generateEd25519' | 'generateMldsa' | 'encodeMldsaMultikey'>;
export const KEY_CALLS = ['generateEd25519', 'generateMldsa', 'encodeMldsaMultikey'] as const;

export function newIdentity(core: KeyCore): Identity {
  const mldsa = JSON.parse(core.generateMldsa()) as { secret_b64: string; public_b64: string };
  return {
    ...JSON.parse(core.generateEd25519()),
    mldsa: { ...mldsa, multikey: core.encodeMldsaMultikey(mldsa.public_b64) },
  };
}

/** The members of an issueCredential request that sign it with both of a signer's keys. */
export const bothKeys = (by: Identity) => ({
  ed25519Seed: by.seed_b64,
  postQuantum: true,
  mldsaSecretKey: by.mldsa.secret_b64,
  mldsaPublicKey: by.mldsa.public_b64,
});

/** What a verifier pins: a did:key names its Ed25519 key alone, so each signer's ML-DSA key is given by DID. */
export const mldsaKeysOf = (...signers: Identity[]): Record<string, string> =>
  Object.fromEntries(signers.map((s) => [s.did_key, s.mldsa.multikey]));

/** Sign a finished credential with both of a signer's keys, under the name `did` (its own unless it lies). */
export function signBoth(core: Pick<Core, 'signDual'>, credential: Json, by: Identity, created: string, did = by.did_key): Json {
  return JSON.parse(
    core.signDual(
      JSON.stringify(credential),
      by.seed_b64,
      by.mldsa.secret_b64,
      by.mldsa.public_b64,
      `${did}#${did.slice('did:key:'.length)}`,
      `${did}#key-2`,
      created,
    ),
  );
}

export function toB64(text: string): string {
  return btoa(String.fromCharCode(...Array.from(new TextEncoder().encode(text))));
}

/** A credential signed with both of `by`'s keys, made at `at`, good for `seconds`. */
export function issue(
  core: Core,
  by: Identity,
  intent: Record<string, unknown>,
  { at = new Date(), seconds = 300, parent }: { at?: Date; seconds?: number; parent?: Json } = {},
): Json {
  return JSON.parse(
    core.issueCredential(
      JSON.stringify({
        issuer: by.did_key,
        intent,
        now: iso(at),
        ...bothKeys(by),
        validSeconds: seconds,
        ...(parent && { parentCredential: parent }),
      }),
    ),
  );
}

/** One rule of the core: a JSON request in, its JSON answer out. */
export function ask<T = Json>(
  core: Core,
  entry: 'limitsRules' | 'identityRules' | 'mediaRules' | 'toolRules' | 'transportRules' | 'guardRules' | 'accountabilityRules' | 'policyRules',
  request: Json,
): T {
  return JSON.parse(core[entry](JSON.stringify(request))) as T;
}

/** The name of a did:key's Ed25519 signing key. */
export const methodOf = (by: Identity) => `${by.did_key}#${by.did_key.slice('did:key:'.length)}`;

/** `record` with one Ed25519 proof of `by`'s, as the records that carry one signature have. */
export const signOne = (core: Core, record: Json, by: Identity, at: string): string =>
  core.attachProof(JSON.stringify(record), by.seed_b64, methodOf(by), at);

/** Both keys of each signer, as a policy file's `trust.keys` names them. */
export const trustKeys = (...signers: Identity[]) =>
  Object.fromEntries(signers.map((s) => [s.did_key, { ed25519: s.multikey, mldsa: s.mldsa.multikey }]));

/** Base64 to base64url with no padding, the form the robotics rules take keys in. */
export const toUrl = (b64: string) => b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
