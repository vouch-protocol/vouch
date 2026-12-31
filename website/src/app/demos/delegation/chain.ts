/*
 * Delegation chain verification for the demo, composed from the Vouch Protocol
 * WASM core. A credential is allowed only when the core (verifyWithKeys) accepts
 * it and the step-by-step mirror finds nothing wrong, so an older published core
 * that lacks a rule still gives the right verdict. The
 * step-by-step mirror below follows the core's chain rules in the core's order
 * (Specification 9.3, test-vectors/delegation-chain) so the page can show which
 * step failed. Where the mirror and the core disagree, the page shows the
 * core's reason and does not point at a step.
 */

export type Core = {
  ed25519FromDidKey: (did: string) => string;
  verifyProof: (credentialJson: string, publicB64: string) => boolean;
  /** verify with the chain's trusted starting points (a JSON array of DIDs). */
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
  validateDelegationChain: (requestJson: string) => string;
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

const SKEW_SECONDS = 30;
const VC_CONTEXT_V2 = 'https://www.w3.org/ns/credentials/v2';
const VOUCH_CONTEXT_V1 = 'https://vouch-protocol.com/contexts/v1';
const SUPPORTED_VOUCH_VERSIONS = ['1.0'];
/** The verifier's resource guard: a delegation chain whose JCS form is larger is refused. */
const MAX_CHAIN_BYTES = 1 << 20;
const EDDSA = 'eddsa-jcs-2022';
const SUITES: Record<string, 'eddsa' | 'mldsa' | 'slhdsa128'> = {
  'eddsa-jcs-2022': 'eddsa',
  'mldsa44-jcs-2024': 'mldsa',
  'mldsa44-jcs-2026': 'mldsa',
  'mldsa65-jcs-2024': 'mldsa',
  'slhdsa128-jcs-2024': 'slhdsa128',
};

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

/* ------------------------------------------------------------------ */
/* Protocol time: YYYY-MM-DDTHH:MM:SS[.fraction](Z | +HH:MM | -HH:MM)    */
/* ------------------------------------------------------------------ */

const NS = BigInt(1_000_000_000);
const MIN_NS = BigInt(-62_135_596_800) * NS;
const MAX_NS = BigInt(253_402_300_799) * NS + BigInt(999_999_999);

function daysInMonth(year: number, month: number): number {
  if (month === 2) return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28;
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.trunc((y >= 0 ? y : y - 399) / 400);
  const yoe = y - era * 400;
  const mp = month > 2 ? month - 3 : month + 9;
  const doy = Math.trunc((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.trunc(yoe / 4) - Math.trunc(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

/**
 * A protocol time as exact nanoseconds since 1970, or null when the text does
 * not follow the one grammar every SDK reads (upper-case T and Z, a real
 * calendar day, no leap second, 1 to 9 fraction digits, an offset that is
 * always written, and nothing else in the string).
 */
export function protocolTimeNs(value: unknown): bigint | null {
  if (typeof value !== 'string' || value.length < 20 || value.length > 35) return null;
  const s = value;
  const digits = (i: number, len: number): number | null => {
    let v = 0;
    for (let k = i; k < i + len; k++) {
      const c = s.charCodeAt(k);
      if (c < 48 || c > 57) return null;
      v = v * 10 + (c - 48);
    }
    return v;
  };
  if (s[4] !== '-' || s[7] !== '-' || s[10] !== 'T' || s[13] !== ':' || s[16] !== ':') return null;
  const year = digits(0, 4);
  const month = digits(5, 2);
  const day = digits(8, 2);
  const hour = digits(11, 2);
  const minute = digits(14, 2);
  const second = digits(17, 2);
  if (year === null || month === null || day === null || hour === null || minute === null || second === null) {
    return null;
  }
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  let j = 19;
  let nanos = BigInt(0);
  if (s[j] === '.') {
    j += 1;
    const start = j;
    while (j < s.length && s.charCodeAt(j) >= 48 && s.charCodeAt(j) <= 57) j += 1;
    const n = j - start;
    if (n === 0 || n > 9) return null;
    nanos = BigInt(s.slice(start, j).padEnd(9, '0'));
  }
  if (j >= s.length) return null;
  let offset = 0;
  if (s[j] === 'Z') {
    if (j + 1 !== s.length) return null;
  } else if (s[j] === '+' || s[j] === '-') {
    if (j + 6 !== s.length || s[j + 3] !== ':') return null;
    const oh = digits(j + 1, 2);
    const om = digits(j + 4, 2);
    if (oh === null || om === null || oh > 23 || om > 59) return null;
    offset = (oh * 3600 + om * 60) * (s[j] === '+' ? 1 : -1);
  } else {
    return null;
  }
  const seconds = daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset;
  const total = BigInt(seconds) * NS + nanos;
  return total < MIN_NS || total > MAX_NS ? null : total;
}

type Window = 'ok' | 'expired' | 'not_yet_valid' | 'inverted';

function windowState(now: bigint, from: bigint | null, until: bigint | null): Window {
  const skew = BigInt(SKEW_SECONDS) * NS;
  if (from !== null && until !== null && from > until) return 'inverted';
  if (from !== null && from - now > skew) return 'not_yet_valid';
  if (until !== null && now - until > skew) return 'expired';
  return 'ok';
}

/* ------------------------------------------------------------------ */
/* Credential shape                                                     */
/* ------------------------------------------------------------------ */

const isObject = (v: unknown): v is Record<string, Json> => !!v && typeof v === 'object' && !Array.isArray(v);

/** A DID: "did:", a method of lower-case letters and digits, ":", and a method-specific id with no "#", "?", "/" or space. */
function isDid(v: unknown): v is string {
  return typeof v === 'string' && /^did:[a-z0-9]+:(?:[A-Za-z0-9._:-]|%[0-9A-Fa-f]{2})+$/.test(v);
}

/** The credential's issuer: a string, and nothing else. */
function issuerDid(credential: Json): string | null {
  const issuer = credential?.issuer;
  return typeof issuer === 'string' && issuer !== '' ? issuer : null;
}

/** A principal as the loop check compares it: a did:web or did:webvh host is case-insensitive. */
function principal(did: string): string {
  const parts = did.split(':');
  if (parts[1] === 'web' && parts.length > 2) parts[2] = parts[2].toLowerCase();
  else if (parts[1] === 'webvh' && parts.length > 3) parts[3] = parts[3].toLowerCase();
  return parts.join(':');
}

const isScopeValue = (v: unknown) =>
  (typeof v === 'string' && v !== '') ||
  (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string' && x !== ''));

/**
 * A grant is a Vouch Credential checked as a grant (Specification §5): the VC
 * 2.0 and Vouch Protocol contexts, both types, a subject with a DID id and a
 * supported vouchVersion, and an intent with an action, a DID delegatee, a
 * target when it has one, and a resource.
 */
function grantEnvelopeOk(grant: Json): boolean {
  const ctx = grant['@context'];
  if (!Array.isArray(ctx) || ctx[0] !== VC_CONTEXT_V2 || !ctx.includes(VOUCH_CONTEXT_V1)) return false;
  const type = grant.type;
  if (!Array.isArray(type) || !type.includes('VerifiableCredential') || !type.includes('VouchCredential')) return false;
  const subject = grant.credentialSubject;
  if (!isObject(subject) || !isObject(subject.intent) || !isDid(subject.id)) return false;
  const intent = subject.intent;
  if (!isScopeValue(intent.action)) return false;
  if ('delegatee' in intent && !isDid(intent.delegatee)) return false;
  if (intent.target != null && !isScopeValue(intent.target)) return false;
  if (intent.target == null && !('delegatee' in intent)) return false;
  if (typeof intent.resource !== 'string' || intent.resource === '') return false;
  return typeof subject.vouchVersion === 'string' && SUPPORTED_VOUCH_VERSIONS.includes(subject.vouchVersion);
}

function proofMembers(grant: Json): Json[] {
  const raw = grant.proof;
  return Array.isArray(raw) ? raw : [raw];
}

/**
 * True when a proof's verificationMethod names a key of `issuer`: a did:key's
 * Ed25519 proof names its key by value (did:key:<mb>#<mb>) or as #key-1, and
 * any other proof names the issuer DID before the "#".
 */
function namesIssuerKey(proof: Json, issuer: string): boolean {
  const vm = proof.verificationMethod;
  if (typeof vm !== 'string' || vm === '') return false;
  if (SUITES[proof.cryptosuite] === 'eddsa' && issuer.startsWith('did:key:')) {
    const mb = issuer.slice('did:key:'.length);
    return vm === `${issuer}#${mb}` || vm === `${issuer}#key-1`;
  }
  return vm.split('#')[0] === issuer;
}

/**
 * Every proof member's own fields, before any key is looked up: type
 * DataIntegrityProof, a known cryptosuite, proofPurpose assertionMethod, a
 * method of the issuer, a proofValue, a created time, and an expires (when
 * present) that has not passed. One proof must be eddsa-jcs-2022; a proof set
 * holds one eddsa-jcs-2022 proof, at most one per suite, and a post-quantum one.
 */
function grantProofWellFormed(grant: Json, issuer: string, now: bigint): boolean {
  const members = proofMembers(grant);
  if (members.length === 0) return false;
  for (const p of members) {
    if (!isObject(p) || p.type !== 'DataIntegrityProof' || typeof p.cryptosuite !== 'string') return false;
    if (!(p.cryptosuite in SUITES)) return false;
    if (p.proofPurpose !== 'assertionMethod' || !namesIssuerKey(p, issuer)) return false;
    if (typeof p.proofValue !== 'string' || p.proofValue === '') return false;
    if (protocolTimeNs(p.created) === null) return false;
    if ('expires' in p) {
      const expires = protocolTimeNs(p.expires);
      if (expires === null || windowState(now, null, expires) !== 'ok') return false;
    }
  }
  if (!Array.isArray(grant.proof)) return SUITES[grant.proof.cryptosuite] === 'eddsa';
  const suites = members.map((p) => SUITES[p.cryptosuite]);
  return new Set(suites).size === suites.length && suites.includes('eddsa') && suites.some((s) => s !== 'eddsa');
}

/**
 * Every proof on the grant must verify. The demo's grants come from did:key
 * issuers, which publish no post-quantum key, so a post-quantum proof cannot be
 * checked here and the grant is refused.
 */
function grantProofsVerify(core: Core, grant: Json, publicB64: string): boolean {
  const rest = { ...grant };
  delete rest.proof;
  for (const proof of proofMembers(grant)) {
    if (SUITES[proof.cryptosuite] !== 'eddsa') return false;
    try {
      if (!core.verifyProof(JSON.stringify({ ...rest, proof }), publicB64)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function proofBinding(grant: Json): string {
  const members = proofMembers(grant);
  const classical = members.find((p) => p.cryptosuite === EDDSA);
  const pick = classical ?? members.find((p) => p.proofValue);
  return pick?.proofValue ?? '';
}

function didKeyPublic(core: Core, did: string): string | null {
  if (!did.startsWith('did:key:')) return null;
  try {
    return core.ed25519FromDidKey(did);
  } catch {
    return null;
  }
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
    const subject: Json = isObject(cs) ? cs : {};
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

function linkFieldsOk(link: Json): boolean {
  return (
    isObject(link) &&
    typeof link.issuer === 'string' &&
    typeof link.subject === 'string' &&
    isObject(link.intent) &&
    typeof link.intent.resource === 'string' &&
    link.intent.resource !== '' &&
    protocolTimeNs(link.validFrom) !== null &&
    protocolTimeNs(link.validUntil) !== null
  );
}

/** Returns null for a valid chain, otherwise a stable reason code, in the core's order. */
export async function verifyDelegationChain(
  core: Core,
  credential: Json,
  trustedRoot: string[],
  nowIso: string,
): Promise<string | null> {
  if (!isObject(credential)) return 'malformed_delegation';
  const subject = credential.credentialSubject;
  const chain = isObject(subject) ? subject.delegationChain : undefined;
  // The credential's own binding fields: a digest is a string, and a digest never
  // comes with a non-empty delegationChain.
  if (isObject(subject) && 'parentGrantDigest' in subject) {
    if (typeof subject.parentGrantDigest !== 'string') return 'malformed_delegation';
    if (Array.isArray(chain) && chain.length > 0) return 'malformed_delegation';
  }
  if (isObject(subject) && 'delegationChain' in subject && !Array.isArray(chain)) return 'malformed_delegation';
  if (!Array.isArray(chain) || chain.length === 0) return null;

  // The verifier's budget, before anything else is read.
  let size: number;
  try {
    size = new TextEncoder().encode(jcs(chain)).length;
  } catch {
    return 'malformed_delegation';
  }
  if (size > MAX_CHAIN_BYTES) return 'verifier_budget_exceeded';

  const now = protocolTimeNs(nowIso);
  if (now === null) return 'malformed_delegation';

  // From the link fields alone, before any key is looked up.
  if (!chain.every(linkFieldsOk)) return 'malformed_delegation';
  for (let i = 1; i < chain.length; i++) {
    if (chain[i - 1].subject !== chain[i].issuer) return 'delegation_subject_issuer_mismatch';
  }
  if (chain[chain.length - 1].subject !== issuerDid(credential)) return 'delegation_subject_issuer_mismatch';
  // Nobody appears twice: the root, each holder, and whoever the credential
  // itself hands authority to are all different, so the chain never hands
  // authority back to someone already in it.
  const principals: string[] = [chain[0].issuer, ...chain.map((link: Json) => link.subject)];
  const ownDelegatee = isObject(subject.intent) ? subject.intent.delegatee : undefined;
  if (typeof ownDelegatee === 'string') principals.push(ownDelegatee);
  if (new Set(principals.map(principal)).size !== principals.length) return 'delegation_cycle';
  if (!trustedRoot.includes(chain[0].issuer)) return 'untrusted_principal';
  // Every grant is tied to its exact parent (only when each link carries its grant as an object).
  if (chain.every((link: Json) => isObject(link.parentCredential))) {
    const unbound = await bindingProblem(chain);
    if (unbound) return unbound;
  }

  const grants: Json[] = [];
  for (const link of chain) {
    const grant = link.parentCredential;
    if (!isObject(grant) || !(isObject(grant.proof) || Array.isArray(grant.proof))) return 'delegation_link_unsigned';
    if (issuerDid(grant) !== link.issuer) return 'delegation_link_issuer_mismatch';
    if (!grantEnvelopeOk(grant)) return 'malformed_delegation';
    if (!grantProofWellFormed(grant, link.issuer, now)) return 'delegation_signature_invalid';
    const publicB64 = didKeyPublic(core, link.issuer);
    if (!publicB64) return 'delegation_issuer_key_unresolved';
    if (!grantProofsVerify(core, grant, publicB64)) return 'delegation_signature_invalid';
    // parentProofValue is required on every link.
    if (typeof link.parentProofValue !== 'string') return 'malformed_delegation';
    if (link.parentProofValue !== proofBinding(grant).slice(0, 64)) return 'delegation_link_tampered';
    const delegatee = grant.credentialSubject.intent.delegatee;
    if (typeof delegatee !== 'string' || delegatee === '') return 'delegation_no_delegatee';
    if (delegatee !== link.subject) return 'delegation_subject_mismatch';
    const from = protocolTimeNs(grant.validFrom);
    const until = protocolTimeNs(grant.validUntil);
    if (from === null || until === null) return 'malformed_delegation';
    const state = windowState(now, from, until);
    if (state === 'inverted') return 'malformed_delegation';
    if (state === 'expired') return 'delegation_expired';
    if (state === 'not_yet_valid') return 'delegation_not_yet_valid';
    grants.push(grant);
  }

  // Non-expansion: every grant, then the credential itself, must stay inside its parent.
  const views = [...grants, credential].map(capabilityView);
  // An action hands authority to nobody, so it names what it acts on in place
  // of a delegate. A credential that does name a delegate keeps it.
  const last = views[views.length - 1];
  if (typeof last.subject !== 'string') last.subject = 'urn:vouch:action';
  const verdict = JSON.parse(
    core.validateDelegationChain(JSON.stringify({ chain: views, nowIso, clockSkewSeconds: SKEW_SECONDS })),
  );
  if (!verdict.valid) {
    return verdict.code === 'scope_exceeds_parent' ? `scope_exceeds_parent:${verdict.dimension}` : verdict.code;
  }
  return null;
}

export type Verdict = {
  /** Allowed only when the core accepts and the step-by-step mirror finds nothing wrong. */
  allowed: boolean;
  /** Reason code from the step-by-step mirror, or null when it found nothing wrong. */
  chainReason: string | null;
  /** The core's own reason when it refused (its chain reason, or its error), else null. */
  coreReason: string | null;
  /** Whether the holder's own signature and validity window checked out, by the core. */
  holderValid: boolean;
  /** The core's own all-in-one verdict (proof, window, and embedded chain). */
  coreAccepts: boolean;
};

/** Verify the way a calendar API would: the core decides; the mirror explains which step failed. */
export async function verifyAction(
  core: Core,
  credential: Json,
  trustedRoot: string[],
  nowIso: string,
): Promise<Verdict> {
  const chainReason = await verifyDelegationChain(core, credential, trustedRoot, nowIso);
  let holderValid = false;
  let coreAccepts = false;
  let coreReason: string | null = null;
  const issuer = issuerDid(credential);
  const pub = issuer ? didKeyPublic(core, issuer) : null;
  if (!pub) {
    coreReason = 'no key to check the signature with';
  } else {
    try {
      const r = JSON.parse(
        core.verifyWithKeys(
          JSON.stringify(credential),
          pub,
          null,
          nowIso,
          SKEW_SECONDS,
          JSON.stringify(trustedRoot),
          false,
          null,
        ),
      );
      holderValid = r.proofValid === true && r.timeValid === true;
      coreAccepts = r.valid === true;
      if (!coreAccepts) coreReason = typeof r.chainReason === 'string' ? r.chainReason : null;
    } catch (e) {
      coreReason = e instanceof Error ? e.message : String(e);
    }
  }
  // Allowed only when both agree: an older core may lack a rule the mirror already holds.
  return { allowed: coreAccepts && chainReason === null, chainReason, coreReason, holderValid, coreAccepts };
}

/** Edit the last grant in the chain after it was signed, to show the change is caught. */
export function tamperLastGrant(credential: Json, action: string[]): Json {
  const copy = JSON.parse(JSON.stringify(credential));
  const links = copy.credentialSubject.delegationChain;
  links[links.length - 1].parentCredential.credentialSubject.intent.action = action;
  return copy;
}
