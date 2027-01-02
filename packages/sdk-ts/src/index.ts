/**
 * Vouch Protocol TypeScript SDK
 *
 * The official TypeScript SDK for Vouch Protocol, the open standards-aligned
 * standard for cryptographic identity and provenance of AI agents.
 *
 * Two surfaces are exported from this package:
 *
 * 1. Cryptographic SDK (v1.0+): Verifiable Credentials issuance
 *  and verification with Data Integrity proofs (`eddsa-jcs-2022`),
 *  Multikey verification methods, post-quantum by default (a proof set of
 *  `eddsa-jcs-2022` and `mldsa44-jcs-2024` or `mldsa65-jcs-2024`). Use for issuing and
 *  verifying Vouch credentials directly.
 *
 * 2. Daemon Client: A client library for communicating with the Vouch
 *  Bridge Daemon over HTTP/fetch. Works in both Browser and Node.js.
 *  Use for delegating signing operations to a locally-running daemon.
 *
 * Both surfaces share the same agent identity model (DIDs, Multikey)
 * and can be used together: issue credentials cryptographically via
 * the SDK, or delegate to the daemon for centrally-managed key
 * material.
 *
 * @packageDocumentation
 */

// ---------------------------------------------------------------------------
// Cryptographic SDK (v1.0+)
// ---------------------------------------------------------------------------

export { checkParentGrants, knownGrantKeys } from './parent-check';
export type { GrantCheck, GrantKey, GrantKeySet, GrantKeySource, UncheckedGrant } from './parent-check';
export { Signer, delegationLinks, generateDidKeyIdentity, generateIdentity, sign } from './signer';
export {
  Verifier,
  verify,
  verifyDelegationChain,
  parentProofBinding,
  SUPPORTED_VOUCH_VERSIONS,
  MAX_CHAIN_BYTES,
  REASON_NO_KEY,
  REASON_UNPINNED_DID_KEY,
  REASON_UNTRUSTED_START,
  REASON_START_NOT_LISTED,
  untrustedRootReason,
  REASON_BUDGET,
} from './verifier';
export type { VerifyOptions, PublicKeyInput, StructureOnlyOptions, TrustedRoot } from './verifier';

// Flat delegation chains: a sub-grant names its parent grant by digest, and a
// delegatee is handed the grant chain (a list of grants, root first).
export {
  grantDigest,
  grantChain,
  GrantDigestError,
  REASON_PARENT_MISMATCH,
  REASON_MALFORMED,
  PARENT_GRANT_DIGEST,
  NAMES_PARENT_GRANT,
  SUB_GRANT_NOTE,
  PARENT_NOT_PLAIN_JSON,
  bindingFieldsProblem,
  chainBindingProblem,
  presentedChainProblem,
  chainLinks,
  checkGrantChain,
  chainCapability,
  parentGrants,
  isGrantIntent,
  isReplicaGrant,
  REPLICA_OF,
  agentLine,
  readAgentLine,
  type DelegateeKeys,
} from './grant-chain';

// Replay protection: give a verifier a store and it accepts each credential once.
export { MemoryReplayStore, ReplayStoreError, replayKey, replayExpiryMs } from './replay';
export type { ReplayStore, MemoryReplayStoreOptions } from './replay';

// Trusted starting points for delegation chains (`vouch trust yourcompany.com`).
export {
  normalizeRoot,
  TrustedRootError,
  NO_TRUSTED_ROOTS_MESSAGE,
} from './trusted-roots';

// One strict grammar for every protocol time.
export {
  parseProtocolTimeNs,
  parseProtocolTime,
  tryParseProtocolTimeNs,
  isProtocolTime,
  compareProtocolTimes,
  checkClockSkew,
  windowState,
  formatProtocolTime,
  ProtocolTimeError,
  MAX_CLOCK_SKEW_SECONDS,
} from './timefmt';
export type { WindowState } from './timefmt';

// Issuer key resolution and the careful fetcher it uses.
export {
  didWebToUrl,
  parseDidWeb,
  resolveDidWebDocument,
  ed25519KeyFromDidKey,
  ed25519KeyFromDocument,
  mldsaKeyFromDocument,
  publishesMlDsaKey,
  assertionKey,
  DidResolutionError,
} from './did-resolve';
export type { KeyAlgorithm } from './did-resolve';
// did:webvh v1.0: the DID, offline log verification, and resolution over the
// careful fetcher.
export {
  parseDidWebvh,
  didWebvhToUrl,
  isDidWebvh,
  verifyDidWebvhLog,
  resolveDidWebvh,
  resolveDidWebvhDocument,
  createDidWebvhLog,
  webvhLimits,
  MemoryVersionRecord,
  DEFAULT_WEBVH_RECORD,
  DidWebvhError,
  DEFAULT_WEBVH_LIMITS,
  DID_WEBVH_ERROR_CODES,
  DID_WEBVH_PREFIX,
  DID_WEBVH_METHOD,
  DID_WEBVH_ACCEPT,
  DID_WEBVH_HARD_MAX_BYTES,
  DID_WEBVH_HARD_MAX_ENTRIES,
  DID_WEBVH_HARD_MAX_PROOFS,
  DID_WEBVH_HARD_MAX_UPDATE_KEYS,
  DID_WEBVH_HARD_MAX_NEXT_KEY_HASHES,
  DID_WEBVH_MAX_CACHE_SECONDS,
  DID_WEBVH_MAX_DEPTH,
  DID_WEBVH_MAX_FUTURE_SECONDS,
} from './did-webvh';
export type {
  DidWebvhParts,
  DidWebvhErrorCode,
  DidLogFetcher,
  WebvhLimits,
  WebvhMetadata,
  WebvhResolution,
  VerifyDidWebvhLogOptions,
  ResolveDidWebvhOptions,
  VersionRecord,
  CreatedDidWebvh,
  DidWebvhCreateKey,
} from './did-webvh';
export { safeFetchJson, safeFetchBytes, SafeFetchError } from './safe-fetch';
export type { JsonFetcher, SafeFetchOptions } from './safe-fetch';
export { isWeakEd25519Point, isStrictEd25519Signature } from './ed25519-strict';
export { AgentIdentity } from './agent';
export type { AgentCardOptions, AgentCreateOptions, AgentVerifyOptions, SignedCall } from './agent';
export { Credential } from './credential';
// Help for refusals and errors: what to do next, in plain words. And the fixed
// codes for a problem with a chain of grants and for a credential used twice.
export { helpFor, helpForMessage, helpForGroup, codeFor, REFUSAL_CODES } from './help';
export type { RefusalCode } from './help';
// The receiving side: one guard engine reading one policy.
export {
  Guard,
  REASONS,
  BODY_BOUND_METHODS,
  argsDigest,
  callResource,
  httpResource,
  refusalPayload,
  Refused,
  guardHandler as requireGuard,
  requireAll,
  checkRequest,
  refusalResponse,
  statusFor,
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  LIVE_PASS_META_KEY,
  SESSION_PROOF_META_KEY,
  SESSION_PROOF_HEADER,
  INTENT_META_KEY,
  checkResource,
  resourceProblem,
  checkAmount,
  callSpend,
  GRANT_EPOCH_KEY,
  checkAgentCard,
  A2A_EXTENSION_URI,
  checkToolCall,
  HasuraWebhook,
} from './guard/index';
export type {
  AuthorityFacts,
  AuthoritySource,
  Call,
  Decision,
  GuardLogSink,
  GuardOptions,
  RequireOptions,
  CheckRequestOptions,
  PeerCertificateOptions,
  Resource,
  Amount,
  EpochSource,
  AuditOptions,
  AuditSetting,
  RevocationCheck,
  CheckAgentCardOptions,
  CheckToolCallOptions,
  HasuraHeaders,
  HasuraWebhookOptions,
  RoleMapping,
} from './guard/index';
// Every decision recorded in an audit trail by default (new in SDK 6.0.0): the
// refusal when the policy requires an entry and it could not be written.
export { REASON_AUDIT_NOT_WRITTEN } from './guard/index';
// Which DIDs are revoked: a registry of your own and the domain's published list.
export {
  RevocationRegistry,
  MemoryRevocationStore,
  HTTPRevocationStore,
  RevocationUnavailable,
} from './revocation-registry';
export type { RevocationRecord, RevocationStore } from './revocation-registry';

// Stop an agent, or one grant, at this server from code, and let it in again
// (new in SDK 6.0.0, Node only): the same list `vouch revoke` changes.
export { revoke, unrevoke, revoked } from './guard/index';
export type { RevokeResult, RevokedEntry, RevokeWhat } from './guard/index';
// A reference epoch source, kept in memory: the highest epoch per DID from published AuthorityStates.
export { AuthorityEpochs } from './authority-epochs';
// The SPIFFE bridge: an mTLS peer's SPIFFE ID, a signed binding to an agent DID, and the guard's check.
export {
  SpiffeBindings,
  SpiffeError,
  issueBinding,
  verifyBinding,
  bindingDigest,
  parseSpiffeId,
  peerSpiffeIdFromCertificate,
  peerSpiffeIdFromSocket,
  PeerSpiffe,
  BINDING_TYPE,
  REASON_SVID_MALFORMED,
  REASON_SVID_EXPIRED,
  REASON_SVID_NOT_YET_VALID,
  REASON_SVID_UNTRUSTED,
  REASON_SVID_UNAVAILABLE,
} from './spiffe';
export type {
  BindingCheck,
  BundleCertificate,
  BindingSigner,
  IssueBindingOptions,
  PeerSpiffeOptions,
  SpiffeBindingsOptions,
  SpiffeId,
  TlsSocketLike,
  VerifyBindingOptions,
} from './spiffe';
export {
  PolicyError,
  policyFromObject,
  loadPolicy,
  resolvePolicy,
  checkSigner,
  signerMaySign,
  grantTooLong,
  cliPolicyPath,
  vouchDir,
  chainRoots,
  delegatesAccepted,
  DEFAULT_MAX_LIFETIME,
} from './policy/index';
export type {
  Policy,
  TrustPolicy as PolicyTrust,
  TierPolicy,
  PinnedKey,
  SigningPolicy,
  HeartbeatPolicy,
  VitalsPolicy,
  AuditPolicy,
} from './policy/index';
export {
  MemoryKeyStore,
  EncryptedFileKeyStore,
  openKeystore,
  IdentityError,
  IdentityLockedError,
  WrongPasswordError,
  IdentityDamagedError,
  IdentityExposedError,
  IdentityExistsError,
  IdentityNotFoundError,
  VaultError,
  NoVaultError,
  sidecarVault,
  findVault,
} from './keystore';
export type { KeyStore, StoredIdentity, StoredKey, Vault, VaultLock } from './keystore';
export { enrollDevice, verifyDelegatedChain, DeviceRegistry } from './fleet';
export type {
  EnrollDeviceOptions,
  FleetResult,
  VerifyDelegatedChainOptions,
} from './fleet';
export {
  splitSecret,
  combineShares,
  splitIdentity,
  recoverIdentity,
  SHARE_PREFIX as RECOVERY_SHARE_PREFIX,
} from './recovery';
export type { SplitOptions, RecoveredIdentity, RecoveryKey, SplittableIdentity } from './recovery';
export {
  ThresholdError,
  ThresholdSigner,
  groupPublicKeyMultikey,
  generateKey as thresholdGenerateKey,
  commit as thresholdCommit,
  signShare as thresholdSignShare,
  aggregate as thresholdAggregate,
} from './threshold';
export type { KeyShare, GroupPublicKey, GenerateKeyResult, Round1 } from './threshold';

export type {
  Passport,
  CredentialPassport,
  VerifyOutcome,
  SignerConfig,
  VerifierConfig,
  JWKKey,
  SignOptions,
} from './types';

export type {
  VouchCredential,
  Intent,
  DelegationLink,
  CredentialSubject,
} from './vc';
export {
  VC_CONTEXT_V2,
  VOUCH_CONTEXT_V1,
  VC_TYPE,
  VOUCH_CREDENTIAL_TYPE,
  PROTOCOL_VERSION,
  buildVouchCredential,
} from './vc';
export { INVALID_VALID_SECONDS, checkValidSeconds } from './lifetime';

export {
  canonicalize,
  canonicalizeToString,
} from './jcs';
export {
  encodeEd25519Public,
  encodeMLDSAPublic,
  encodeSLHDSA128Public,
  decode as decodeMultikey,
  algorithmOf as multikeyAlgorithm,
  multicodecVarint,
  MAX_BASE58_LEN,
  REASON_PQ_KEY_NOT_BASE64URL,
} from './multikey';
export {
  buildProof,
  verifyProof,
  hashData,
  legacyProofDigest,
  signerVerificationMethod,
  proofNamesIssuer,
  CRYPTOSUITE_ID as DATA_INTEGRITY_CRYPTOSUITE,
  PROOF_TYPE as DATA_INTEGRITY_PROOF_TYPE,
} from './data-integrity';
export type { DataIntegrityProof } from './data-integrity';
export {
  buildDualProof,
  signDual,
  verifyDualProof,
  isMlDsaCryptosuite,
  buildProofSet,
  signProofSet,
  verifyProofSet,
  proofSuites,
  generateMLDSAKeyPair,
  generateSLHDSA128KeyPair,
  slhdsa128PublicKey,
  slhdsa128Sign,
  slhdsa128Verify,
  hybridVerificationMethodPair,
  slhdsa128VerificationMethodFor,
  MLDSA44_CRYPTOSUITE_ID,
  MLDSA65_CRYPTOSUITE_ID,
  MLDSA87_CRYPTOSUITE_ID,
  mldsaSuiteOfPublic,
  SLHDSA128_CRYPTOSUITE_ID,
  PROOF_SET_SUITES,
  REASON_SUITE_NOT_DEFINED,
  REASON_UNSUPPORTED_CRYPTOSUITE,
  REASON_REQUIRED_SUITE_MISSING,
} from './data-integrity-hybrid';
export type {
  HybridKeyPair,
  BuildDualProofOptions,
  BuildProofSetOptions,
  ProofSetKeys,
} from './data-integrity-hybrid';

// Robotics (Phase 5): hardware-rooted robot identity and embodied-agent
// credentials, byte-identical with the Python `vouch.robotics` package.
export {
  ROBOT_IDENTITY_TYPE,
  RoboticsError,
  SoftwareRootOfTrust,
  mintRobotIdentity,
  verifyRobotIdentity,
  lifecycleEvent,
} from './robotics/identity';
export type {
  HardwareRootOfTrust,
  MintRobotIdentityOptions,
} from './robotics/identity';
export {
  MODEL_PROVENANCE_TYPE,
  configHash,
  buildProvenanceAttestation,
  verifyProvenanceAttestation,
} from './robotics/provenance';
export type { BuildProvenanceOptions } from './robotics/provenance';
export {
  PHYSICAL_SCOPE_TYPE,
  buildPhysicalScopeCredential,
  checkPhysicalAction,
  checkSignedPhysicalAction,
  SCOPE_NOT_VERIFIED,
  attenuates,
} from './robotics/capability';
export type {
  PhysicalAction,
  CheckResult,
  ShiftWindow,
  BuildPhysicalScopeOptions,
  CheckSignedPhysicalActionOptions,
} from './robotics/capability';
export {
  HELLO,
  ACCEPT,
  CONFIRM,
  HandshakeError,
  TrustPolicy,
  buildHello,
  buildAccept,
  verifyAccept,
  buildConfirm,
  verifyConfirm,
} from './robotics/handshake';
export type {
  BoundedSession,
  BuildHelloOptions,
  BuildAcceptOptions,
} from './robotics/handshake';
export {
  KILLSWITCH_TYPE,
  BLACKBOX_VERSION,
  EMERGENCY_STOP,
  GENESIS_PREV_HASH,
  BlackBoxError,
  BlackBoxLog,
  openEntry,
  verifyBlackboxChain,
  buildKillswitchCredential,
  verifyKillswitchCredential,
} from './robotics/blackbox';
export type { BuildKillswitchOptions } from './robotics/blackbox';
export {
  ROBOT_PASSPORT_TYPE,
  PASSPORT_URI_SCHEME,
  STATUS_ACTIVE,
  STATUS_SUSPENDED,
  STATUS_DECOMMISSIONED,
  PassportError,
  buildPassport,
  encodePassport,
  decodePassport,
  verifyPassport,
} from './robotics/passport';
export type { BuildPassportOptions, PassportSummary } from './robotics/passport';
export {
  ROBOT_HEARTBEAT_TYPE,
  DEFAULT_GRACE_INTERVALS,
  MotionCollector,
  validateMotionDigest,
  buildRobotHeartbeat,
  verifyRobotHeartbeat,
  isLive,
} from './robotics/liveness';
export type {
  MotionSample,
  MotionDigest,
  RecordMotionOptions,
  BuildHeartbeatOptions,
  IsLiveOptions,
} from './robotics/liveness';
export {
  StatusListError as RoboticsStatusListError,
  buildStatusListCredential as buildRoboticsStatusListCredential,
  buildStatusListEntry as buildRoboticsStatusListEntry,
  attachCredentialStatus,
  checkCredentialStatus,
  checkRobotCredentialStatus,
  KEYS_NEEDED,
} from './robotics/revocation';
export type {
  AttachCredentialStatusOptions,
  CheckCredentialStatusOptions,
  CheckRobotCredentialStatusOptions,
} from './robotics/revocation';
export {
  SAFETY_RECORD_TYPE,
  SAFETY_LOG_VERSION,
  EVENT_TYPES,
  SEVERITIES,
  SafetyEventLog,
  verifySafetyLog,
  summarizeEntries,
  buildSafetyRecord,
  verifySafetyRecord,
  validateSafetySummary,
} from './robotics/safety_record';
export type {
  Severity,
  SafetySummary,
  AppendEventOptions,
  BuildSafetyRecordOptions,
} from './robotics/safety_record';
export {
  PERCEPTION_TYPE,
  PERCEPTION_LOG_VERSION,
  MODALITIES,
  hashFrame,
  PerceptionLog,
  verifyPerceptionLog,
  buildPerceptionAttestation,
  verifyPerceptionAttestation,
} from './robotics/perception';
export type {
  RecordFrameOptions,
  BuildPerceptionAttestationOptions,
} from './robotics/perception';
export {
  DELEGATION_LEASE_TYPE,
  buildDelegationLease,
  verifyDelegationLease,
  leasePermits,
} from './robotics/lease';
export type {
  BuildDelegationLeaseOptions,
  VerifyDelegationLeaseOptions,
  LeasePermitsOptions,
} from './robotics/lease';
export {
  APPROVAL_TYPE,
  APPROVE,
  REJECT,
  buildActionApproval,
  verifyActionAuthorization,
} from './robotics/physical_quorum';
export type {
  BuildActionApprovalOptions,
  VerifyActionAuthorizationOptions,
} from './robotics/physical_quorum';
export {
  OWNERSHIP_TRANSFER_TYPE,
  KEY_ROTATION_TYPE,
  DECOMMISSION_TYPE,
  buildOwnershipTransfer,
  verifyOwnershipTransfer,
  buildOwnershipHead,
  verifyOwnershipChain,
  buildKeyRotation,
  verifyKeyRotation,
  verifyKeyHistory,
  buildDecommission,
  verifyDecommission,
} from './robotics/lifecycle';
export type {
  BuildOwnershipTransferOptions,
  BuildOwnershipHeadOptions,
  VerifyOwnershipChainOptions,
  BuildKeyRotationOptions,
  BuildDecommissionOptions,
  VerifyDecommissionOptions,
} from './robotics/lifecycle';

// Halos safety-evidence recorder (NVIDIA Halos integration): a robot-signed
// credential sealing a tamper-evident black-box of Halos safety events to the
// robot's identity and certified stack, byte-identical with the Python module.
export {
  HALOS_SAFETY_EVIDENCE_TYPE,
  HALOS_EVENT_SOURCES,
  HalosError,
  SafetyEventRecorder,
  buildSafetyEvidence,
  verifySafetyEvidence,
} from './robotics/halos';
export type { BuildSafetyEvidenceOptions } from './robotics/halos';

// Regulatory conformance profiles, deterministic checker, and signed
// point-in-time attestation, byte-identical with the Python module.
export {
  CONFORMANCE_ATTESTATION_TYPE,
  CITATION_VERIFIED_PRIMARY,
  CITATION_UNVERIFIED_SECONDARY,
  CITATION_DESCRIPTIVE,
  CITATION_STATUSES,
  PROFILES,
  profile,
  checkConformance,
  reportDigest,
  buildConformanceAttestation,
  verifyConformanceAttestation,
} from './robotics/conformance';
export type {
  CitationStatus,
  Requirement,
  Profile,
  RequirementResult,
  ConformanceReport,
  BuildConformanceAttestationOptions,
} from './robotics/conformance';

// Cross-embodiment identity continuity: signed embodiment credentials,
// continuity-chain verification, and software fork detection, byte-identical
// with the Python module.
export {
  EMBODIMENT_TYPE,
  buildEmbodiment,
  verifyEmbodiment,
  verifyContinuityChain,
  checkNoFork,
} from './robotics/embodiment';
export type {
  BuildEmbodimentOptions,
  VerifyContinuityChainOptions,
  CheckNoForkConflict,
} from './robotics/embodiment';

// Physical custody handoff: signed handoff credentials, chain verification, a
// holder-at-time helper, and software condition localization, byte-identical
// with the Python module.
export {
  CUSTODY_HANDOFF_TYPE,
  buildHandoff,
  verifyHandoff,
  verifyHandoffChain,
  holderAt,
  locateConditionChange,
} from './robotics/custody';
export type {
  BuildHandoffOptions,
  VerifyHandoffChainOptions,
  ConditionChange,
} from './robotics/custody';

// Robot-to-infrastructure bounded access: signed grants and requests, an
// offline authorize decision, and shrink-only attenuation, byte-identical with
// the Python module.
export {
  ACCESS_GRANT_TYPE,
  ACCESS_REQUEST_TYPE,
  buildAccessGrant,
  verifyAccessGrant,
  buildAccessRequest,
  authorizeAccess,
  attenuatesGrant,
} from './robotics/access';
export type {
  BuildAccessGrantOptions,
  BuildAccessRequestOptions,
  AuthorizeResult,
} from './robotics/access';

// Fused-sensor provenance: a signed attestation binding a fused output to its
// input frame hashes and a fusion method, with a deterministic digest over the
// ordered inputs, byte-identical with the Python module.
export {
  FUSED_PERCEPTION_TYPE,
  hashFusedOutput,
  fusionInputsDigest,
  buildFusedAttestation,
  verifyFusedAttestation,
  verifyFusionInputs,
} from './robotics/fusion';
export type { BuildFusedAttestationOptions } from './robotics/fusion';

// Robot wear and degradation attestation: a signed, hash-linked wear history and
// a physical scope narrowed for the attested wear level, byte-identical with the
// Python module.
export {
  WEAR_ATTESTATION_TYPE,
  buildWearAttestation,
  verifyWearAttestation,
  verifyWearChain,
  attenuateForWear,
} from './robotics/wear';
export type { BuildWearAttestationOptions } from './robotics/wear';

// Bystander-consent evidence: a bystander-signed consent token bound to one
// capture and one robot, and a robot-signed evidence credential binding a
// capture hash to a consent basis and the tokens that cover it, byte-identical
// with the Python module.
export {
  CONSENT_EVIDENCE_TYPE,
  CONSENT_TOKEN_TYPE,
  CONSENT_BASES,
  hashCapture,
  buildConsentToken,
  verifyConsentToken,
  buildConsentEvidence,
  verifyConsentEvidence,
} from './robotics/consent';
export type {
  BuildConsentTokenOptions,
  BuildConsentEvidenceOptions,
} from './robotics/consent';

// Robot post-quantum signing (Ed25519 + ML-DSA proof set, Specification §13.2)
export {
  CLASSICAL_CRYPTOSUITE,
  PQ_CRYPTOSUITE,
  verifyRobotCredential,
  signRobotPostQuantum,
  verifyRobotPostQuantum,
  isPostQuantum,
  migrateToPostQuantum,
} from './robotics/pq';
export type { VerifyRobotCredentialOptions } from './robotics/pq';

// Authority Freshness: authority state as a first-class input to trust
// freshness. A signed AuthorityState credential (monotonic authorityEpoch +
// status) plus the epoch-collapse rule, byte-identical with the Python module
// and the Rust core.
export {
  AUTHORITY_STATE_TYPE,
  STATUS_ACTIVE as AUTHORITY_STATUS_ACTIVE,
  STATUS_SUSPENDED as AUTHORITY_STATUS_SUSPENDED,
  STATUS_INCIDENT as AUTHORITY_STATUS_INCIDENT,
  STATUS_EXPOSURE_BREACHED as AUTHORITY_STATUS_EXPOSURE_BREACHED,
  STATUS_REVOKED as AUTHORITY_STATUS_REVOKED,
  VALID_AUTHORITY_STATUSES,
  CONSEQUENCE_ROUTINE,
  CONSEQUENCE_SENSITIVE,
  CONSEQUENCE_CRITICAL,
  VALID_CONSEQUENCE_TIERS,
  AUTHORITY_FRESHNESS_POLICY,
  AuthorityStateError,
  buildAuthorityState,
  signAuthorityState,
  verifyAuthorityState,
  readAuthorityEpoch,
  readAuthorityStatus,
  evaluateAuthorityFreshness,
  AUTHORITY_STATE_MISSING,
  AUTHORITY_STATE_DIGEST_MISMATCH,
  AUTHORITY_ISSUER_UNTRUSTED,
  MAX_AUTHORITY_STATE_BYTES,
  LIVE_PASS_AUTHORITY_FIELDS,
  parseJsonNoDuplicates,
  authorityStateDigest,
  trustedAuthorityKeys,
  verifyAuthorityStateBound,
  livePassAuthorityProblem,
  livePassAuthority,
  livePassAuthorityEpoch,
  checkAttachedAuthorityState,
  EMPTY_TRUSTED_AUTHORITIES,
} from './authority-state';
export type {
  AuthorityStatePassport,
  AuthorityBinding,
  AuthorityKeys,
  AuthorityStateSigning,
  TrustedAuthorities,
  LivePassAuthority,
  AttachedAuthorityVerdict,
  AuthorityStateCredential,
  AuthorityStateCredentialSubject,
  BuildAuthorityStateOptions,
  AuthorityVerifyResult,
  FreshnessRule,
  AuthorityFreshnessVerdict,
} from './authority-state';

// How a signed record is signed and checked with two keys
export type { RecordChecking, RecordKeys, RecordSigning } from './record-proofs';

// Heartbeats: the agent's session, the vitals service and the canary chain.
export {
  CanaryChain,
  HeartbeatRefused,
  HeartbeatSession,
  Vitals,
  vitalsAt,
} from './heartbeat';
export type { AgentPin, CanaryStep, HeartbeatIdentity, HeartbeatSigning, HeartbeatTarget, VitalsOptions } from './heartbeat';

// Heartbeat session lineage: the equivocation proof (two openings of one
// agent that follow the same session in different sessions), byte-identical
// with the Python module and the Rust core.
export {
  GENESIS as LINEAGE_GENESIS,
  EQUIVOCATION_TYPE,
  EQUIVOCATION_PROVEN,
  predecessorProblem,
  predecessorKey,
  heartbeatRequestProblem,
  verifyEquivocationProof,
  proofAppliesTo,
} from './lineage';
export type { EquivocationVerdict, EquivocationKey } from './lineage';

// LivePass checks for a verifier: one vitals service or M of N, the window,
// no self-issued live pass, and the decayed trust (run in the Rust core).
export { verifyLivePass, evaluateTrust } from './live-pass';
export {
  enableTelemetry,
  disableTelemetry,
  telemetryEnabled,
  fixedReason,
  logDigest,
  showableAction,
  ACTION_STAND_IN,
  ATTR_OPERATION,
  ATTR_DID,
  ATTR_ACTION,
  ATTR_CREDENTIAL_ID,
  ATTR_PROOF,
  ATTR_DECISION,
  ATTR_REASON,
  ATTR_DETAIL,
  ATTR_REFUSED_ISSUER,
  ATTR_DELEGATEE,
  ATTR_TRANSPORT,
  ATTR_RULE_ID,
  ATTR_TIER,
  ATTR_SESSION_ID,
  EVENT_DECISION,
} from './telemetry';
export type { TelemetryTracer, TelemetrySpan, TelemetryOptions } from './telemetry';
export type {
  TrustedVitals,
  VerifyLivePassOptions,
  LivePassVerdict,
  TrustEvaluation as SessionTrustEvaluation,
} from './live-pass';

// The Rust core every rule runs in. In Node it loads itself; elsewhere call
// initCore once with the .wasm bytes before using the SDK.
export { initCore } from './core';
export type { RoboticsLimits, RoboticsLimitsSource } from './core';

// BitstringStatusList (VC-BITSTRING-STATUS-LIST, Specification §11.2)
export {
  StatusList,
  StatusListError,
  buildStatusListCredential,
  buildStatusListEntry,
  verifyStatus,
  decodeBitstring,
  // The full status check a verifier makes (fetch, list signature, issuer,
  // window, strict profile, bit). Named so it does not clash with the robotics
  // helper of the same short name.
  checkCredentialStatus as verifyCredentialStatus,
  defaultStatusKeyResolver,
  MAX_DECODED_BITSTRING_BYTES,
  MAX_STATUS_ENTRIES,
  STATUS_OK as STATUS_RESULT_OK,
  STATUS_NONE as STATUS_RESULT_NONE,
  STATUS_REVOKED as STATUS_RESULT_REVOKED,
  STATUS_SUSPENDED as STATUS_RESULT_SUSPENDED,
  STATUS_UNAVAILABLE as STATUS_RESULT_UNAVAILABLE,
  DEFAULT_BITSTRING_LENGTH,
  STATUS_PURPOSE_REVOCATION,
  STATUS_PURPOSE_SUSPENSION,
  STATUS_PURPOSE_MESSAGE,
  VALID_STATUS_PURPOSES,
  BITSTRING_STATUS_LIST_CREDENTIAL_TYPE,
  BITSTRING_STATUS_LIST_SUBJECT_TYPE,
  BITSTRING_STATUS_LIST_ENTRY_TYPE,
  MULTIBASE_BASE64URL_PREFIX,
} from './status-list';
export type {
  StatusPurpose,
  BitstringStatusListCredential,
  BitstringStatusListEntry,
  StatusListOptions,
  BuildStatusListCredentialOptions,
  BuildStatusListEntryOptions,
  VerifyStatusOptions,
  StatusListStateDict,
  StatusCheckResult,
  StatusKeyResolver,
  CheckCredentialStatusOptions as VerifyCredentialStatusOptions,
} from './status-list';

// Root of Trust for Machine Identity (Specification §18): Vouch Protocol as the
// trust anchor for AI agent and robot identity, byte-identical with the Python
// module.
export {
  ROOT_OF_TRUST_TYPE,
  RECOGNIZED_ISSUER_TYPE,
  AGENT_IDENTITY_TYPE,
  ACTION_ISSUE_AGENT_IDENTITY,
  ACTION_ISSUE_ROBOT_IDENTITY,
  buildRootOfTrust,
  buildRecognizedIssuer,
  buildAgentIdentityCredential,
  verifyIdentityChain,
  registerRecognizedIssuer,
} from './root-of-trust';
export type {
  IdentityChainResult,
  BuildRootOfTrustOptions,
  BuildRecognizedIssuerOptions,
  BuildAgentIdentityCredentialOptions,
  VerifyIdentityChainOptions,
} from './root-of-trust';

// Root of Trust for robot identity: bind a hardware-rooted robot to a
// recognized manufacturer, anchored to one pinned Vouch root, matching the
// Python `vouch.robotics.root_identity` module.
export {
  buildRobotIdentityCredential,
  verifyRobotIdentityChain,
} from './robotics/root-identity';
export type {
  RobotIdentityChainResult,
  BuildRobotIdentityCredentialOptions,
  VerifyRobotIdentityChainOptions,
} from './robotics/root-identity';

// Disconnected-edge / DTN trust primitives (PAD-106 to PAD-124), byte-identical
// with the Python vouch.robotics disconnected-edge modules and the Rust core.
export * from './robotics/dtn';

// Long robotics logs and embodiment histories, checked one segment at a time.
export * from './robotics/segments';

// ---------------------------------------------------------------------------
// Sidecar client
// ---------------------------------------------------------------------------

export {
  SidecarClient,
  SidecarError,
  DEFAULT_SIDECAR_URL,
  resolveSidecarToken,
} from './vouch-client';
export type { SidecarClientConfig, SidecarSignOptions, ContentSignature } from './vouch-client';

// ---------------------------------------------------------------------------
// Package version
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Policy rules (action / target / resource, with globs on resource)
// ---------------------------------------------------------------------------

export {
  ANY,
  TIERS,
  loadPolicyRules,
  ALLOWED,
  REASON_INVALID_RESOURCE,
  REASON_MALFORMED_RULES,
  REASON_NO_MATCHING_RULE,
  REASON_RESOURCE_OUTSIDE_SCOPE,
  REASON_UNKNOWN_DID,
  RuleError,
  RuleSet,
  loadRules,
  normalizePattern,
  normalizeResource,
  parseRules,
  resourceMatches,
} from './policy/rules';

export type { RuleDecision, Rule } from './policy/rules';

// The version of this package, kept equal to package.json (src/version.ts is
// written from it by scripts/write-version.mjs, first thing in the build).
export { VERSION } from './version';

// Robotics issuer binding: every robotics verifier binds a credential's proof
// to its issuer DID through this helper, and threshold predicates count
// verified issuers.
export {
  ASSERTION_METHOD as ROBOTICS_ASSERTION_METHOD,
  MAX_CREDENTIAL_BYTES as ROBOTICS_MAX_CREDENTIAL_BYTES,
  MAX_NESTING as ROBOTICS_MAX_NESTING,
  PinnedIssuer,
  anyDid,
  collectVerified,
  keyFor,
  pinned,
  verifyRoboticsCredential,
} from './robotics/verify';
export type {
  Keys as RoboticsKeys,
  VerifiedPair,
  VerifyOptions as RoboticsVerifyOptions,
  VerifyResult as RoboticsVerifyResult,
  Window as RoboticsWindow,
} from './robotics/verify';
// Robot credentials carry two proofs, Ed25519 and ML-DSA, by default: how a
// builder signs, how a check treats the ML-DSA proof, and how one record
// refers to another.
export { proofReference } from './robotics/post-quantum-rule';
export type { MldsaKeys, PostQuantumCheck, PostQuantumSigning } from './robotics/post-quantum-rule';
export {
  CAP_KEYS,
  SCOPE_KEYS,
  parseHm,
  parseWindows,
  parseZones,
  scopeProblems,
  validCap,
  verifyPhysicalScopeCredential,
} from './robotics/capability';
export {
  DEFAULT_HANDSHAKE_SKEW_SECONDS,
  DEFAULT_MAX_HELLO_AGE_SECONDS,
  DEFAULT_MAX_SESSION_SECONDS,
  sessionIsCurrent,
} from './robotics/handshake';
export {
  BLACKBOX_HEAD_TYPE,
  BLACKBOX_LEGACY_VERSION,
  MAX_LOG_BYTES,
  buildBlackboxHead,
  verifyBlackboxHead,
  verifyChainAgainstHead,
} from './robotics/blackbox';
export { MAX_INTERVAL_SECONDS } from './robotics/liveness';
export { verifyPerceptionSegment } from './robotics/perception';
export { verifyLeaseChain } from './robotics/lease';
export { DEFAULT_APPROVAL_SECONDS, MAX_APPROVAL_SECONDS } from './robotics/physical_quorum';
export { CUSTODY_RELEASE_TYPE, buildRelease } from './robotics/custody';
export type { VerifyHandoffOptions } from './robotics/custody';
export { DEFAULT_MAX_REQUEST_AGE_SECONDS } from './robotics/access';
export type { AuthorizeAccessOptions } from './robotics/access';
export { INPUTS_DIGEST_V1, INPUTS_DIGEST_V2 } from './robotics/fusion';
export { provenanceAttestationId, verifyProvenanceChain } from './robotics/provenance';
export type { VerifyEmbodimentOptions } from './robotics/embodiment';
export type { VerifySafetyRecordOptions } from './robotics/safety_record';
export type {
  VerifyKeyRotationOptions,
  VerifyOwnershipTransferOptions,
} from './robotics/lifecycle';

// Robotics parity with the Python reference: ODD, human handover, PAD-120
// validity witness, the verified snapshot freshness gate.
export {
  OPERATING_DOMAIN_TYPE,
  ODD_CONFORMANCE_TYPE,
  HUMAN_HANDOVER_TYPE,
  HANDOVER_ACK_TYPE,
  buildOddCredential,
  verifyOddCredential,
  checkInDomain,
  ODD_DIMENSIONS,
  buildOddConformance,
  verifyOddConformance,
  handoverInEnvelope,
  buildHumanHandover,
  verifyHumanHandover,
  buildHandoverAck,
  verifyHandoverAck,
  SWARM_MEMBERSHIP_TYPE,
  COLLECTIVE_ACTION_TYPE,
  buildSwarmMembership,
  verifySwarmMembership,
  buildCollectiveAction,
  verifyCollectiveAction,
  CONTROL_HANDOFF_TYPE,
  CONTROL_MODES,
  buildControlHandoff,
  verifyControlHandoff,
  verifyControlChain,
  controllerAt,
  checkControlContinuity,
} from './robotics/domain';
export type { OddResult } from './robotics/domain';

// Vercel AI SDK tools, signed before they run (the `ai` package is an
// optional peer dependency; this module never imports it).
export {
  signAiSdkTools,
  AiSdkSigningRefused,
  aiSdkRefusalText,
} from './integrations/ai-sdk';
export type { AiSdkSignOptions, AiSdkIntentField, IntentSigner } from './integrations/ai-sdk';

// Mastra tools, signed before they run (`@mastra/core` is an optional peer
// dependency; this module never imports it).
export { signMastraTools } from './integrations/mastra';
export { signTools, type SignableTool } from './sign-tools';

// Gemini Robotics-ER 2 tool calls, checked before the robot moves
// (`@google/genai` is an optional peer dependency; this module never imports it).
export {
  checkMotorCommand,
  currentRobotOrder,
  guardRobotTools,
  issueRobotGrant,
  robotPeerMessage,
  robotRefusalWords,
  RobotTools,
  ROBOT_GRANT_TYPE,
  ROBOT_PEER_MESSAGE_TYPE,
} from './integrations/gemini-robotics';
export type {
  CheckMotorCommandOptions,
  MotorCheck,
  RobotAmount,
  RobotApprovalRequest,
  RobotWorldValues,
  FunctionDeclarationLike,
  FunctionResponseBody,
  GuardRobotToolsOptions,
  IssueRobotGrantOptions,
  RobotDecision,
  RobotToolDefinition,
  RobotTool,
} from './integrations/gemini-robotics';

// VOUCH_KEY and the key file, as the Python SDK and the sidecar read them.
export {
  KEY_ENV,
  DID_ENV,
  PASSPHRASE_ENV,
  REMOVED_KEY_ENVS,
  KeySourceError,
  KeyFileError,
  parseKeySpec,
  keySpec,
  loadPrivateKey,
  readKeyFile,
  keyFileText,
  privateMultikeyToJwk,
  didKeyFor,
  signerFromVouchKey,
} from './keysource';
export type { KeySpec, KeyFile, LoadedKey } from './keysource';

// The event-triggered intent recheck (secondary seal).
export { checkIntentFreshness, INTENT_TIERS, referenceIntentMaxAge } from './intent-freshness';
export type { IntentFreshnessOptions, IntentTier } from './intent-freshness';

// Replica identities: one DID per running copy of an agent.
export { issueReplicaIdentity } from './replica';
export type { ReplicaOptions, ReplicaParent } from './replica';

// A live authority co-sign: the authority's quorum signs one action as it happens.
export {
  buildLiveAuthorityCosign,
  verifyLiveAuthorityCosign,
  LIVE_COSIGN_TYPE,
  DEFAULT_COSIGN_MAX_AGE_SECONDS,
} from './live-cosign';
export type { LiveAuthorityCosign, LiveCosignOptions, LiveCosignResult, CosignSign } from './live-cosign';

// Policy rules written in code, and one signed call to a guarded MCP server.
export { Rules, type RuleOptions, type RulesOptions } from './policy/builder';
export { CallNotSent, callMcpTool, type McpCallOptions, type McpClient } from './mcp-call';

// The audit trail, outcomes, history, limits on a permission and actions that wait.
export * from './accountability';
export * from './reasoning';
// Media, transport and tool checks (also at ./media, ./transport and ./tools).
export * from './media';
export * from './transport';
export * from './tools';

// Job cards: one owner-signed grant for a whole job, and its counter. An
// owner signs one with AgentIdentity.jobCard; everything else is the core's.
export {
  MemoryJobStore,
  checkJobCall,
  jobAnswer,
  jobCallDigest,
  jobPassContext,
  jobVitalsKeys,
  sessionProof,
  sessionKeyOf,
  sessionProofProblem,
  jobCallResource,
  jobCardFromText,
  jobCardText,
  jobFamily,
  jobLookAlike,
  newJobIds,
  showJobCard,
  signJobApproval,
  signJobPause,
  signJobStop,
} from './job';
export { FileJobStore, jobsFolder } from './job-file';
export { VitalsJobStore, countsSignedCalls, DEFAULT_VITALS_TIMEOUT_MS, MAX_VITALS_ANSWER_BYTES } from './job-vitals';
export type { LastLook, CountedCall, SignedCallCounter, VitalsJobStoreOptions } from './job-vitals';
export type {
  JobCardBody,
  SessionProofOptions,
  JobCardLine,
  JobCheck,
  JobContact,
  JobDecision,
  JobRequest,
  JobStore,
  JobStoreState,
  JobSuggestRequest,
  JobTaken,
  JobTool,
} from './job';

// Limits: the store their running totals are kept in, and budgets.
export {
  MemoryLimitStore,
  FileLimitStore,
  LimitRefusedError,
  defaultLimitStore,
  type LimitStore,
} from './limits/store';
export {
  BudgetVerifier,
  buildBudgetCredential,
  verifyMandateWithinBudget,
  type BudgetAmount,
  type BudgetVerdict,
  type BudgetPublicKey,
  type BudgetVerifierOptions,
  type BudgetCredentialOptions,
  type PaymentOptions,
} from './limits/budgets';

// Graduated pace control and weight-bound load authorization.
export {
  paceEpoch,
  epochDigest,
  endorseEpoch,
  QuorumPolicy,
  verifyEpoch,
  selectEpoch,
  effectiveLambda,
  effectiveStanding,
  permittedClasses,
  permits,
  halfLifeSeconds,
  PaceKeeper,
  canonicalTensorDigest,
  deriveWeightIdentifier,
  identifierFor,
  loadAuthorization,
  authorizationDigest,
  endorseAuthorization,
  runtimeAttestation,
  attenuateEnvelope,
  isAttenuation,
  checkLoad,
  type PacingTime,
  type PaceEpochOptions,
  type EffectiveLambdaOptions,
  type PaceAnswer,
  type PaceKeeperOptions,
  type Tensor,
  type LoadAuthorizationOptions,
  type CheckLoadOptions,
  type LoadDecision,
  enrollCensusDevice,
  decommissionCensusDevice,
  buildCensus,
  chainCensus,
  censusDeviceDids,
  Census,
  type CensusAnswer,
} from './limits/pacing';

// Which record came first, shown by a public log.
export {
  logHeadFailure,
  logCurrentSize,
  type VerifiedLogHeadOptions,
  verifiedLogHead,
  type ConsistentWithLogHeadOptions,
  consistentWithLogHead,
  type LogEvidenceOptions,
  logEvidence,
  type ScanEvidenceOptions,
  scanEvidence,
  recordFromEntry,
  isOpaqueEntry,
  signedForm,
  positionKey,
  contentKey,
  type ProvenPositionsOptions,
  provenPositions,
  type ProvePositionOptions,
  provePosition,
  type ReadLogOptions,
  readLog,
  type AssertedIndexOptions,
  assertedIndex,
  type ClaimedIndexConflictsOptions,
  claimedIndexConflicts,
  type EvidenceForOptions,
  evidenceFor,
} from './limits/ordering';

// How far a piece of work is from the last person who looked at it.
export {
  type AuthorshipCredentialOptions,
  authorshipCredential,
  type HumanReviewOptions,
  humanReview,
  type HumanDistancesOptions,
  humanDistances,
  type PipelineStepCredentialOptions,
  pipelineStepCredential,
  type CheckPipelineStepOptions,
  checkPipelineStep,
} from './limits/recursion';

// A delay that has to be worked through before a system grows.
export {
  type RequiredDelayStepsOptions,
  requiredDelaySteps,
  type DeriveDelaySeedOptions,
  deriveDelaySeed,
  type EvaluateDelayOptions,
  evaluateDelay,
  type VerifyDelayOptions,
  verifyDelay,
  type AdvancementCredentialOptions,
  advancementCredential,
  type CheckAdvancementOptions,
  checkAdvancement,
  type StageUnlockOptions,
  stageUnlock,
} from './limits/fuse';

// Sealed concerns that can be released later.
export {
  type ConcernObjectOptions,
  concernObject,
  type SubjectTagOptions,
  subjectTag,
  type SealConcernOptions,
  sealConcern,
  type UnsealConcernOptions,
  unsealConcern,
  escrowKeypair,
  type RegisterConcernOptions,
  registerConcern,
  type CorroborationCountOptions,
  corroborationCount,
  type LivenessChainOptions,
  livenessChain,
  type PulseLivenessChainOptions,
  pulseLivenessChain,
  type LivenessLapsedOptions,
  livenessLapsed,
  type EvaluateConcernReleaseOptions,
  evaluateConcernRelease,
  type VerifyConcernReleaseOptions,
  verifyConcernRelease,
} from './limits/dissent';

// Steps registered before they begin.
export {
  configurationDigest,
  evaluationPlanDigest,
  stepRegistrationDigest,
  type RegisterStepOptions,
  registerStep,
  type ObjectToStepOptions,
  objectToStep,
  type IssueExecutionOptions,
  issueExecution,
  objectionWindowClosesAt,
  type DecideStepAdmissionOptions,
  decideStepAdmission,
  type PublishStepResultsOptions,
  publishStepResults,
  type CheckStepResultsOptions,
  checkStepResults,
} from './limits/prereg';

// Red lines committed before anyone measures against them.
export {
  redlineThreshold,
  redlineThresholdFromValue,
  type ThresholdCrossedOptions,
  thresholdCrossed,
  type CommitRedlinePolicyOptions,
  commitRedlinePolicy,
  redlinePolicyRoot,
  type OpenThresholdOptions,
  openThreshold,
  type VerifyOpenedThresholdOptions,
  verifyOpenedThreshold,
  type PublishRedlinePolicyOptions,
  publishRedlinePolicy,
  type MeasurementRecordOptions,
  measurementRecord,
  type CheckRedlineOrderingOptions,
  checkRedlineOrdering,
  type VerifyPolicyAmendmentsOptions,
  verifyPolicyAmendments,
} from './limits/redline';

// Comparing measurements without either side seeing the other first.
export {
  type OpenDisclosureRoundOptions,
  openDisclosureRound,
  descriptorDigest,
  type MeasurementCommitmentPayloadOptions,
  measurementCommitmentPayload,
  type CommitMeasurementOptions,
  commitMeasurement,
  type RevealMeasurementOptions,
  revealMeasurement,
  type DisclosureRoundClosedOptions,
  disclosureRoundClosed,
  type CollectDisclosureRoundOptions,
  collectDisclosureRound,
  type DisclosureClosureRecordOptions,
  disclosureClosureRecord,
  type EvaluateDisclosurePredicateOptions,
  evaluateDisclosurePredicate,
  type AbsoluteFromOrdinalOptions,
  absoluteFromOrdinal,
} from './limits/disclosure';

// Oversight work measured against the compute it watches.
export {
  type OversightReceiptKeyOptions,
  oversightReceiptKey,
  type OversightReceiptOptions,
  oversightReceipt,
  type RegisterOversightMeasureOptions,
  registerOversightMeasure,
  type AvailableOversightOptions,
  availableOversight,
  type SpendOversightOptions,
  spendOversight,
  type AccumulateOversightOptions,
  accumulateOversight,
  type CheckOversightRatioOptions,
  checkOversightRatio,
  type AuthorizeOversightStepOptions,
  authorizeOversightStep,
  type VerifyOversightAuthorizationOptions,
  verifyOversightAuthorization,
  receiptNonces,
} from './limits/oversight';

// Compute counted in two books, the operator's and the provider's.
export {
  type ComputeMandateOptions,
  computeMandate,
  mandateId,
  type AllocationReceiptOptions,
  allocationReceipt,
  type AdmissionLimitOptions,
  admissionLimit,
  type AdmitWorkloadOptions,
  admitWorkload,
  type DeclaredComputeLedgerOptions,
  declaredComputeLedger,
  type ReconcileComputeOptions,
  reconcileCompute,
  type ProviderAggregateOptions,
  providerAggregate,
} from './limits/custody';

// Proof that no workload went past a ceiling.
export {
  type WorkloadCommitmentOptions,
  workloadCommitment,
  type WorkRecordOptions,
  workRecord,
  type PeriodAccountingOptions,
  periodAccounting,
  newSampleSeed,
  sampleSeedDigest,
  type SampleSeedCommitmentOptions,
  sampleSeedCommitment,
  type SampleSeedRevealOptions,
  sampleSeedReveal,
  type SampleSeedForOptions,
  sampleSeedFor,
  type SampleWorkloadsOptions,
  sampleWorkloads,
  type RequiredSampleSizeOptions,
  requiredSampleSize,
  type BuildRestraintOpeningsOptions,
  buildRestraintOpenings,
  type AttestRestraintOptions,
  attestRestraint,
  type VerifyRestraintOptions,
  verifyRestraint,
} from './limits/restraint';

// Reputation: a kept score, signed receipts, a ledger and proofs of a score.
export {
  ReputationEngine,
  ReputationLedger,
  buildStateReceipt,
  buildPenaltyReceipt,
  verifyStateReceipt,
  verifyPenaltyReceipt,
  receiptDigest,
  buildDispute,
  buildDisputeResolution,
  verifyDispute,
  verifyDisputeResolution,
  buildReputationCredential,
  verifyReputationCredential,
  buildReputationProof,
  verifyReputationProof,
  policyForStakes,
  evaluateReputation,
  reputationPointer,
  type ReputationScore,
  type ReputationConfig,
  type ReputationPolicy,
  type ReputationValue,
  type ReputationDecision,
  type StateReceiptOptions,
  type PenaltyReceiptOptions,
  type ReputationCredentialOptions,
  type ReputationProofOptions,
  type ScorePredicate,
  type RecordCheck,
  type ScoreOptions,
  type LedgerScore,
  type SignedRecord,
} from './limits/reputation';

// The task governor: task grants, the check at the tool, the worker's epoch and decision records.
export {
  inputPolicy,
  toolPolicy,
  contentHash,
  inputResource,
  signOwnerRequest,
  peerGrant,
  signPeerMessage,
  InputLevels,
  compileTask,
  signGovernedCall,
  TaskGrantGuard,
  publishTo,
  endWorkerAuthority,
  IssuingEpochs,
  buildDecisionRecord,
  signDecisionRecord,
  verifyDecisionRecord,
  appendDecisionRecord,
  type TaskContent,
  type InputLevelsOptions,
  type TaskPlan,
  type CompileTaskOptions,
  type GovernedCall,
  type GovernedCallOptions,
  type TaskGrantGuardOptions,
  type TaskDecision,
  type PublishEpoch,
  type DecisionRecordOptions,
} from './limits/governor';
