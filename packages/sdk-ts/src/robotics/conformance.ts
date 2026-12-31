/**
 * Regulatory conformance profiles for robots (TypeScript).
 *
 * Mirrors `vouch/robotics/conformance.py` with byte-identical output. A
 * conformance profile is a machine-checkable mapping from Vouch robotics
 * credentials to the clauses of a public safety or AI regulation. Given the
 * credentials a robot presents, the checker reports which clauses are satisfied
 * and cites each one, and an issuer can sign a point-in-time conformance
 * attestation an auditor or notified body can consume.
 *
 * The built-in profiles cover ISO 10218-1/-2 (industrial robots), ISO/TS 15066
 * (collaborative, power and force limiting), the EU Machinery Regulation
 * 2023/1230, the EU AI Act high-risk requirements, and UL 3300 (service and
 * mobile robots). They are a reference crosswalk to make conformance verifiable
 * in the open, not legal advice; a deployment confirms the mapping against the
 * current text of each regulation.
 *
 * This is the open layer: declarative profiles, a deterministic checker, and a
 * signed point-in-time attestation over the full report. Hosted continuous
 * monitoring, maintained and certified profiles, and auditor evidence portals
 * are out of scope for the open layer.
 */

import { coreMessage } from '../core';
import type { Signer } from '../signer';

import { defined, isoSeconds, paramsVerify, rcall, signedBuild, untilOf, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning } from './post-quantum-rule';
import { type Keys, issuerSet } from './verify';

import { RoboticsError } from './identity';

export const CONFORMANCE_ATTESTATION_TYPE = 'RobotConformanceAttestation';

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------
//
// A requirement is satisfied when the presented credential set contains a
// credential whose `type` includes `credential` and whose credentialSubject has
// a non-null value at every path in `fields` (dot-separated, rooted at the
// subject). Profiles are plain data so every language reproduces them
// identically.

/**
 * How well-sourced a requirement's clause citation is. A profile can be a
 * useful crosswalk while its citations are only as good as the sources that
 * were available, and a reader is entitled to know which. Every report and
 * every signed attestation carries these, so a conformance result never
 * implies more authority over the regulation than it has.
 *
 *   verified-primary       the clause text was read from the official
 *                          published source.
 *   unverified-secondary   the mapping is believed sound, but the clause
 *                          number comes from secondary sources rather than the
 *                          standard or official journal itself. The default,
 *                          because it is the honest default.
 *   descriptive            not a clause reference at all, only a description
 *                          of the topic. An assessor cannot look it up.
 */
export const CITATION_VERIFIED_PRIMARY = 'verified-primary';
export const CITATION_UNVERIFIED_SECONDARY = 'unverified-secondary';
export const CITATION_DESCRIPTIVE = 'descriptive';

export const CITATION_STATUSES = [
  CITATION_VERIFIED_PRIMARY,
  CITATION_UNVERIFIED_SECONDARY,
  CITATION_DESCRIPTIVE,
] as const;

export type CitationStatus = (typeof CITATION_STATUSES)[number];

export interface Requirement {
  id: string;
  clause: string;
  title: string;
  credential: string;
  fields: string[];
  /**
   * Paths that must hold an exact value. For requirements where mere presence
   * is not evidence: a heartbeat reporting an envelope breach is not evidence
   * of having stayed inside the envelope.
   */
  expect: Record<string, unknown>;
  /** Provenance of the clause reference above. */
  citation: CitationStatus;
  /**
   * Anything a reader should know about the citation, such as a known conflict
   * between sources.
   */
  citationNote?: string;
}

export interface Profile {
  regime: string;
  version: string;
  requirements: Requirement[];
}

/** The built-in profile ids, in the order the core lists them. */
const PROFILE_IDS = ['iso-10218', 'iso-ts-15066', 'eu-machinery-2023-1230', 'eu-ai-act-high-risk', 'ul-3300'];

/**
 * The built-in conformance profiles, by id. The table lives in the core; each
 * entry is read from it the first time it is used.
 */
export const PROFILES: Record<string, Profile> = {};
for (const id of PROFILE_IDS) {
  let cached: Profile | undefined;
  Object.defineProperty(PROFILES, id, {
    enumerable: true,
    get(): Profile {
      if (cached === undefined) cached = rcall<Profile>('conformance_profile', { params: { profileId: id } });
      return cached;
    },
  });
}

/** The built-in profile `profileId` (from the core); throws RoboticsError for an unknown id. */
export function profile(profileId: string): Profile {
  const prof = typeof profileId === 'string' && PROFILE_IDS.includes(profileId) ? PROFILES[profileId] : undefined;
  if (prof === undefined) {
    throw new RoboticsError(`unknown conformance profile: ${profileId}`);
  }
  return prof;
}

// ---------------------------------------------------------------------------
// Checker
// ---------------------------------------------------------------------------

export interface RequirementResult {
  id: string;
  clause: string;
  title: string;
  satisfied: boolean;
  citation: CitationStatus;
  citationNote?: string;
}

export interface ConformanceReport {
  profileId: string;
  regime: string;
  version: string;
  conforms: boolean;
  satisfiedCount: number;
  totalCount: number;
  /** How many requirements carry each citation provenance. */
  citations: Record<CitationStatus, number>;
  requirements: RequirementResult[];
  /** The robot the report is about, when checkConformance was given one. */
  robotDid?: string;
}

/**
 * Check a credential set against a named profile and return the report. With
 * `robotDid`, only credentials about that robot count and the report carries
 * it. The core checks every requirement.
 */
export function checkConformance(
  credentials: Array<Record<string, unknown>>,
  profileId: string,
  opts: { robotDid?: string } = {}
): ConformanceReport {
  profile(profileId);
  const robotDid = opts.robotDid;
  if (robotDid !== undefined && (typeof robotDid !== 'string' || !robotDid)) {
    throw new RoboticsError('robotDid must be a non-empty DID string');
  }
  if (!Array.isArray(credentials)) throw new RoboticsError('credentials must be a list');
  try {
    return rcall<ConformanceReport>('check_conformance', {
      credentials: robotDid === undefined ? credentials : { credentials, robotDid },
      profileId,
    });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
}

/** Multibase SHA-256 of the JCS form of a report (computed by the core). */
export function reportDigest(report: ConformanceReport): string {
  return rcall<string>('report_digest', { report });
}

// ---------------------------------------------------------------------------
// Signed conformance attestation
// ---------------------------------------------------------------------------

export interface BuildConformanceAttestationOptions extends PostQuantumSigning {
  robotDid: string;
  report: ConformanceReport;
  attestedAt?: Date;
  validSeconds?: number;
}

/** Build a signed RobotConformanceAttestation over a checkConformance report (laid out by the core). */
export async function buildConformanceAttestation(
  signer: Signer,
  opts: BuildConformanceAttestationOptions
): Promise<Record<string, unknown>> {
  const issued = opts.attestedAt ?? new Date();
  return signedBuild(
    'build_conformance_attestation',
    signer,
    {
      params: defined({
        issuerDid: signer.getDid(),
        robotDid: opts.robotDid,
        report: opts.report,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a RobotConformanceAttestation: the proof bound to the issuer, validFrom
 * present and current at `now`, the embedded report matching its digest and
 * the summary fields, the report about the attested robot, and (when given)
 * the robot and the trusted issuers. The rules run in the core.
 */
export function verifyConformanceAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { robotDid?: string; trustedIssuers?: Set<string>; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  let trusted: string[] | undefined;
  if (opts.trustedIssuers !== undefined && opts.trustedIssuers !== null) {
    const t = issuerSet(opts.trustedIssuers);
    if (t === null) return { ok: false };
    trusted = [...t];
  }
  const subject = paramsVerify(
    'verify_conformance_attestation_params',
    credential,
    keys,
    { robotDid: opts.robotDid, trustedIssuers: trusted },
    opts
  );
  return subject ? { ok: true, subject } : { ok: false };
}
