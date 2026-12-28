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
  slhdsa128Generate: () => string;
  verifyWithKeys: (
    credentialJson: string,
    ed25519PublicB64: string,
    mldsaPublicB64: string | null,
    nowIso: string,
    skewSeconds: number,
    trustedRootsJson: string,
    requirePostQuantum: boolean,
    slhdsa128PublicB64: string | null,
  ) => string;
  sign: (credentialJson: string, seedB64: string, verificationMethod: string, created: string) => string;
  recoverySplitIdentity: (seedB64: string, threshold: number, shares: number) => string;
  recoveryRecoverIdentity: (sharesJson: string, did: string) => string;
  checkParentGrants: (requestJson: string) => string;
  verifyDecision: (requestJson: string) => string;
  thresholdGenerateKey: (minSigners: number, maxSigners: number) => string;
  thresholdCommit: (keyShareJson: string) => string;
  thresholdSignShare: (messageB64: string, keyShareJson: string, noncesB64: string, commitmentsJson: string) => string;
  thresholdAggregate: (messageB64: string, commitmentsJson: string, sharesJson: string, groupKeyJson: string) => string;
  guardRules: (requestJson: string) => string;
  guardAudit: (requestJson: string) => string;
  accountabilityRules: (requestJson: string) => string;
  verifierHelpCase: (reason: string, cause?: string) => string | undefined;
  helpForCase: (reason: string, detail?: string, helpCase?: string, time?: string) => string | undefined;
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

export type Identity = { seed_b64: string; public_b64: string; did_key: string };
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

export const iso = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');
export const short = (text: string) => (text.length > 30 ? `${text.slice(0, 18)}…${text.slice(-6)}` : text);
export const newIdentity = (core: Core) => JSON.parse(core.generateEd25519()) as Identity;

export function toB64(text: string): string {
  return btoa(String.fromCharCode(...Array.from(new TextEncoder().encode(text))));
}

/** A credential signed by `by`, made at `at`, good for `seconds`. */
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
        ed25519Seed: by.seed_b64,
        validSeconds: seconds,
        ...(parent && { parentCredential: parent }),
      }),
    ),
  );
}
