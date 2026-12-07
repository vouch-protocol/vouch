/*
 * Delegation chain verification for the demo, composed from the Vouch Protocol
 * WASM core. The core checks every grant's eddsa-jcs-2022 proof, resolves
 * did:key identities offline, verifies the leaf credential, and runs the
 * non-expansion rule (validateDelegationChain). The order of the checks and the
 * reason codes follow Specification 9.3 and test-vectors/delegation-chain.
 */

export type Core = {
  ed25519FromDidKey: (did: string) => string;
  verifyProof: (credentialJson: string, publicB64: string) => boolean;
  verify: (credentialJson: string, publicB64: string, nowIso: string, skewSeconds: number) => string;
  /**
   * verify with the chain's trusted starting points (a JSON array of DIDs).
   * Newer cores refuse a chained credential in plain verify, since it names
   * no trusted root; older cores (3.0.x) do not have this call.
   */
  verifyWithRoots?: (
    credentialJson: string,
    publicB64: string,
    nowIso: string,
    skewSeconds: number,
    trustedRootsJson: string
  ) => string;
  validateDelegationChain: (requestJson: string) => string;
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const SKEW_SECONDS = 30;

/** RFC 8785 canonical JSON text for plain JSON (the form every grant digest is taken over). */
export function jcs(value: Json): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('not plain JSON');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort(); // UTF-16 code unit order, as RFC 8785 asks
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(value[k])}`).join(',')}}`;
  }
  throw new Error('not plain JSON');
}

/** "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))), proof included (Specification 9.2.1). */
export async function grantDigest(grant: Json): Promise<string> {
  if (!grant || typeof grant !== 'object' || Array.isArray(grant)) throw new Error('a grant is a JSON object');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(jcs(grant))));
  const bytes = new Uint8Array(34);
  bytes.set([0x12, 0x20]);
  bytes.set(hash, 2);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return 'u' + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Every grant is tied to its exact parent, link by link, root first. The first
 * failing link decides: the types of the binding fields, then the root check on
 * the first grant, then (for later grants) the parent's digest, or an older
 * embedded chain equal to the links before it.
 */
async function bindingProblem(chain: Json[]): Promise<string | null> {
  for (let i = 0; i < chain.length; i++) {
    const grant = chain[i].parentCredential;
    const cs = grant.credentialSubject;
    const subject: Json = cs && typeof cs === 'object' && !Array.isArray(cs) ? cs : {};
    const hasDigest = 'parentGrantDigest' in subject;
    if (hasDigest && typeof subject.parentGrantDigest !== 'string') return 'malformed_delegation';
    if ('delegationChain' in subject && !Array.isArray(subject.delegationChain)) return 'malformed_delegation';
    const embedded: Json[] = subject.delegationChain ?? [];
    if (hasDigest && embedded.length > 0) return 'malformed_delegation';
    if (i === 0) {
      if (hasDigest || embedded.length > 0) return 'delegation_parent_mismatch';
      continue;
    }
    let bound = false;
    try {
      if (hasDigest) bound = subject.parentGrantDigest === (await grantDigest(chain[i - 1].parentCredential));
      else if (embedded.length > 0) bound = jcs(embedded) === jcs(chain.slice(0, i));
    } catch {
      return 'malformed_delegation';
    }
    if (!bound) return 'delegation_parent_mismatch';
  }
  return null;
}

function issuerDid(credential: Json): string | null {
  let issuer = credential?.issuer;
  if (Array.isArray(issuer)) issuer = issuer[0];
  if (issuer && typeof issuer === 'object') issuer = issuer.id;
  return typeof issuer === 'string' ? issuer : null;
}

function didKeyPublic(core: Core, did: string): string | null {
  if (!did.startsWith('did:key:')) return null;
  try {
    return core.ed25519FromDidKey(did);
  } catch {
    return null;
  }
}

function proofMembers(grant: Json): Json[] {
  const raw = grant.proof;
  return (Array.isArray(raw) ? raw : [raw]).filter((p) => p && typeof p === 'object');
}

/**
 * True when an Ed25519 proof's verificationMethod names a key of `issuer`: a
 * did:key names its key by its value (did:key:<mb>#<mb>) or by the earlier
 * #key-1, the rule the core applies; any other DID by its DID part.
 */
function namesIssuerKey(vm: string, issuer: string): boolean {
  if (issuer.startsWith('did:key:')) {
    const mb = issuer.slice('did:key:'.length);
    return vm === `${issuer}#${mb}` || vm === `${issuer}#key-1`;
  }
  return vm.split('#')[0] === issuer;
}

function grantProofValid(core: Core, grant: Json, issuer: string, publicB64: string): boolean {
  for (const proof of proofMembers(grant)) {
    if (proof.cryptosuite != null && proof.cryptosuite !== 'eddsa-jcs-2022') continue;
    if (proof.proofPurpose !== 'assertionMethod') continue;
    const vm = proof.verificationMethod;
    if (typeof vm !== 'string' || !namesIssuerKey(vm, issuer)) continue;
    const rest = { ...grant };
    delete rest.proof;
    try {
      if (core.verifyProof(JSON.stringify({ ...rest, proof }), publicB64)) return true;
    } catch {
      continue;
    }
  }
  return false;
}

function proofBinding(grant: Json): string {
  const members = proofMembers(grant);
  const classical = members.find((p) => p.cryptosuite === 'eddsa-jcs-2022');
  const pick = classical ?? members.find((p) => p.proofValue);
  return pick?.proofValue ?? '';
}

function parseTime(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : t;
}

function capabilityView(credential: Json): Json {
  const intent = credential?.credentialSubject?.intent ?? {};
  const view: Json = {
    issuer: issuerDid(credential),
    subject: intent.delegatee,
    intent: {} as Json,
  };
  for (const k of ['action', 'target', 'resource', 'amount']) {
    if (k in intent) view.intent[k] = intent[k];
  }
  for (const k of ['validFrom', 'validUntil']) {
    if (k in credential) view[k] = credential[k];
  }
  for (const k of ['rate', 'policy']) {
    if (k in intent) view[k] = intent[k];
  }
  return view;
}

/** Returns null for a valid chain, otherwise a stable reason code. */
export async function verifyDelegationChain(
  core: Core,
  credential: Json,
  trustedRoots: string[],
  nowIso: string,
): Promise<string | null> {
  const subject = credential?.credentialSubject;
  const chain = subject?.delegationChain;
  // The credential's own binding fields: a digest is a string, and a digest never
  // comes with a non-empty delegationChain.
  if (subject && typeof subject === 'object' && 'parentGrantDigest' in subject) {
    if (typeof subject.parentGrantDigest !== 'string') return 'malformed_delegation';
    if (Array.isArray(chain) && chain.length > 0) return 'malformed_delegation';
  }
  if (subject && typeof subject === 'object' && 'delegationChain' in subject && !Array.isArray(chain)) {
    return 'malformed_delegation';
  }
  if (!Array.isArray(chain) || chain.length === 0) return null;
  const now = Date.parse(nowIso);
  const grants: Json[] = [];

  // From the link fields alone, before any key is looked up.
  // Every link carries its required fields: issuer and subject, the resource it
  // covers, and its validity window (Specification 9.2).
  for (const link of chain) {
    if (
      !link ||
      typeof link !== 'object' ||
      typeof link.issuer !== 'string' ||
      typeof link.subject !== 'string' ||
      !link.intent ||
      typeof link.intent !== 'object' ||
      typeof link.intent.resource !== 'string' ||
      link.intent.resource === '' ||
      parseTime(link.validFrom) === null ||
      parseTime(link.validUntil) === null
    ) {
      return 'malformed_delegation';
    }
  }
  for (let i = 1; i < chain.length; i++) {
    if (chain[i - 1].subject !== chain[i].issuer) return 'delegation_subject_issuer_mismatch';
  }
  if (chain[chain.length - 1].subject !== issuerDid(credential)) return 'delegation_subject_issuer_mismatch';
  // Nobody appears twice: the root and each holder are all different, so the
  // chain never hands authority back to someone already in it.
  const principals = [chain[0].issuer, ...chain.map((link: Json) => link.subject)];
  if (new Set(principals).size !== principals.length) return 'delegation_cycle';
  if (!trustedRoots.includes(chain[0].issuer)) return 'untrusted_principal';
  // Every grant is tied to its exact parent (only when each link carries its grant as an object).
  if (chain.every((link: Json) => link.parentCredential && typeof link.parentCredential === 'object')) {
    const unbound = await bindingProblem(chain);
    if (unbound) return unbound;
  }

  for (const link of chain) {
    const grant = link.parentCredential;
    if (!grant || typeof grant !== 'object' || !grant.proof) return 'delegation_link_unsigned';
    const grantIssuer = issuerDid(grant);
    if (grantIssuer === null || grantIssuer !== link.issuer) return 'delegation_link_issuer_mismatch';
    const publicB64 = didKeyPublic(core, grantIssuer);
    if (!publicB64) return 'delegation_issuer_key_unresolved';
    if (!grantProofValid(core, grant, grantIssuer, publicB64)) return 'delegation_signature_invalid';
    if (link.parentProofValue != null && link.parentProofValue !== proofBinding(grant).slice(0, 64)) {
      return 'delegation_link_tampered';
    }
    const delegatee = grant.credentialSubject?.intent?.delegatee;
    if (!delegatee) return 'delegation_no_delegatee';
    if (delegatee !== link.subject) return 'delegation_subject_mismatch';
    const from = parseTime(grant.validFrom);
    const until = parseTime(grant.validUntil);
    if (from === null || until === null) return 'malformed_delegation';
    if ((now - until) / 1000 > SKEW_SECONDS) return 'delegation_expired';
    if ((from - now) / 1000 > SKEW_SECONDS) return 'delegation_not_yet_valid';
    grants.push(grant);
  }


  // Non-expansion: every grant, then the credential itself, must stay inside its parent.
  const views = [...grants, credential].map(capabilityView);
  // The last view is the action itself: it hands authority to nobody, so it
  // names what it acts on in place of a delegate. Naming the holder again would
  // read as the holder delegating to itself, which the chain rule refuses.
  views[views.length - 1].subject = 'urn:vouch:action';
  const verdict = JSON.parse(
    core.validateDelegationChain(JSON.stringify({ chain: views, nowIso, clockSkewSeconds: SKEW_SECONDS })),
  );
  if (!verdict.valid) {
    return verdict.code === 'scope_exceeds_parent' ? `scope_exceeds_parent:${verdict.dimension}` : verdict.code;
  }
  return null;
}

export type Verdict = {
  allowed: boolean;
  /** Reason code from the chain check, or null when the chain verified. */
  chainReason: string | null;
  /** Whether the holder's own signature and validity window checked out. */
  holderValid: boolean;
  /** The core's own all-in-one verdict (proof, window, and embedded chain). */
  coreAccepts: boolean;
};

/** Verify the way a calendar API would: holder signature, chain, root. */
export async function verifyAction(
  core: Core,
  credential: Json,
  trustedRoots: string[],
  nowIso: string,
): Promise<Verdict> {
  const chainReason = await verifyDelegationChain(core, credential, trustedRoots, nowIso);
  let holderValid = false;
  let coreAccepts = false;
  const pub = didKeyPublic(core, issuerDid(credential) ?? '');
  if (pub) {
    try {
      const text = JSON.stringify(credential);
      // A chained credential needs its trusted starting point: pass the roots
      // when the loaded core can take them, else use plain verify.
      const r = JSON.parse(
        typeof core.verifyWithRoots === 'function'
          ? core.verifyWithRoots(text, pub, nowIso, SKEW_SECONDS, JSON.stringify(trustedRoots))
          : core.verify(text, pub, nowIso, SKEW_SECONDS)
      );
      holderValid = r.proofValid === true && r.timeValid === true;
      coreAccepts = r.valid === true;
    } catch {
      holderValid = false;
    }
  }
  return { allowed: chainReason === null && holderValid && coreAccepts, chainReason, holderValid, coreAccepts };
}

/** Edit the last grant in the chain after it was signed, to show the change is caught. */
export function tamperLastGrant(credential: Json, action: string[]): Json {
  const copy = JSON.parse(JSON.stringify(credential));
  const links = copy.credentialSubject.delegationChain;
  links[links.length - 1].parentCredential.credentialSubject.intent.action = action;
  return copy;
}
