package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

/**
 * Java SDK for the Vouch Protocol core (#33).
 *
 * A thin JNA layer over the canonical Rust core's C ABI (the cbindgen-generated
 * {@code vouch_core.h}), so the JVM verifies credentials with the exact same
 * bytes as every other Vouch Protocol SDK. Binary values are base64 strings; credentials
 * and proofs are JSON strings.
 *
 * Kotlin users may prefer the generated UniFFI binding (vouch_core.kt) bundled
 * in this module; this Java class needs no Kotlin runtime.
 */
public final class Vouch {

    /** Direct mapping of the C ABI. Functions return a heap C string (freed here). */
    interface Lib extends Library {
        Pointer vouch_version();
        /** Fixed string owned by the library (never freed), or null. */
        Pointer vouch_help_for(String reason, String detail);
        /** Fixed string owned by the library (never freed), or null. */
        Pointer vouch_code_for(String reason, String detail);
        Pointer vouch_canonicalize(String json, PointerByReference err);
        Pointer vouch_generate_ed25519(PointerByReference err);
        Pointer vouch_sign(String cred, String seedB64, String vm, String created, PointerByReference err);
        Pointer vouch_build_proof(String cred, String seedB64, String vm, String created, PointerByReference err);
        Pointer vouch_verify_proof(String cred, String pubB64, PointerByReference err);
        Pointer vouch_verify(String cred, String pubB64, String nowIso, long skew, PointerByReference err);
        Pointer vouch_verify_dual(String cred, String edPubB64, String mldsaPubB64, PointerByReference err);
        Pointer vouch_verify_proof_set(String cred, String edPubB64, String mldsaPubB64, String slhdsaPubB64, PointerByReference err);
        Pointer vouch_slhdsa128_generate(String requestJson, PointerByReference err);
        Pointer vouch_slhdsa128_public_key(String requestJson, PointerByReference err);
        Pointer vouch_slhdsa128_sign(String requestJson, PointerByReference err);
        Pointer vouch_slhdsa128_verify(String requestJson, PointerByReference err);
        Pointer vouch_verify_status(String csJson, String slJson, PointerByReference err);
        Pointer vouch_replay_key(String issuer, String proofValue, PointerByReference err);
        Pointer vouch_grant_digest(String grantJson, PointerByReference err);
        Pointer vouch_authority_state_digest(String credentialJson, PointerByReference err);
        Pointer vouch_verify_authority_state_bound(String credentialJson, String requestJson, PointerByReference err);
        Pointer vouch_live_pass_authority(String livePassJson, PointerByReference err);
        Pointer vouch_check_attached_authority_state(String stateJson, String requestJson, PointerByReference err);
        Pointer vouch_verify_equivocation_proof(String proofJson, String publicKey, PointerByReference err);
        Pointer vouch_parse_did_webvh(String did, PointerByReference err);
        Pointer vouch_verify_did_webvh_log(String requestJson, PointerByReference err);
        Pointer vouch_verify_with_did_webvh_log(String requestJson, PointerByReference err);
        Pointer vouch_verify_credential_request(String requestJson, PointerByReference err);
        Pointer vouch_presented_chain_problem(String credentialsJson, PointerByReference err);
        Pointer vouch_verify_delegated_chain(String credentialsJson, String trustedRootsJson, String optionsJson, PointerByReference err);
        Pointer vouch_fleet_revocation_candidates(String credentialsJson, PointerByReference err);
        Pointer vouch_verify_with_keys(String cred, String edPubB64, String mldsaPubB64, String slhdsaPubB64, String nowIso, long skew, String rootsJson, int requirePq, PointerByReference err);
        Pointer vouch_verify_with_roots(String cred, String pubB64, String nowIso, long skew, String rootsJson, PointerByReference err);
        Pointer vouch_verify_with_root_keys(String cred, String pubB64, String nowIso, long skew, String rootKeysJson, PointerByReference err);
        Pointer vouch_check_credential_status(String cred, String listsJson, String issuerPubB64, String issuerMldsaPubB64, String nowIso, long skew, PointerByReference err);
        Pointer vouch_build_delegation_link(String issuer, String subject, String intentJson, String validFrom, String validUntil, String parentProofValue, PointerByReference err);
        Pointer vouch_verify_chain_time_bound(String chainJson, String nowIso, long skew, PointerByReference err);
        Pointer vouch_threshold_generate_key(short minSigners, short maxSigners, PointerByReference err);
        Pointer vouch_threshold_commit(String keyShareJson, PointerByReference err);
        Pointer vouch_threshold_sign_share(String messageB64, String keyShareJson, String noncesB64, String commitmentsJson, PointerByReference err);
        Pointer vouch_threshold_aggregate(String messageB64, String commitmentsJson, String sharesJson, String groupPublicKeyJson, PointerByReference err);
        Pointer vouch_recovery_split_secret(String secretB64, short threshold, short shares, PointerByReference err);
        Pointer vouch_recovery_combine_shares(String sharesJson, PointerByReference err);
        Pointer vouch_recovery_split_identity(String seedB64, short threshold, short shares, PointerByReference err);
        Pointer vouch_recovery_split_identity_keys(String identityJson, short threshold, short shares, PointerByReference err);
        Pointer vouch_recovery_recover_identity(String sharesJson, String did, PointerByReference err);
        Pointer vouch_verify_decision(String requestJson, PointerByReference err);
        Pointer vouch_verify_inputs_needed(String requestJson, PointerByReference err);
        Pointer vouch_issue_credential(String requestJson, PointerByReference err);
        Pointer vouch_check_parent_grants(String requestJson, PointerByReference err);
        Pointer vouch_replay_identity(String requestJson, PointerByReference err);
        Pointer vouch_authority_state_rules(String requestJson, PointerByReference err);
        Pointer vouch_evaluate_authority_freshness(String requestJson, PointerByReference err);
        Pointer vouch_sign_authority_state(String requestJson, PointerByReference err);
        Pointer vouch_reasoning_rules(String requestJson, PointerByReference err);
        Pointer vouch_lineage_rules(String requestJson, PointerByReference err);
        Pointer vouch_live_pass_authority_problem(String subjectJson, PointerByReference err);
        Pointer vouch_generate_mldsa44(PointerByReference err);
        Pointer vouch_mldsa44_sign(String secretB64, String publicB64, String messageB64, PointerByReference err);
        Pointer vouch_mldsa44_verify(String publicB64, String messageB64, String signatureB64, PointerByReference err);
        Pointer vouch_sign_dual(String cred, String ed25519SeedB64, String mldsaSecretB64, String mldsaPublicB64, String ed25519Vm, String mldsaVm, String created, PointerByReference err);
        void vouch_string_free(Pointer s);
    }

    private static final Lib LIB = NativeText.load(Lib.class);

    /** Thrown when the core reports an error. */
    public static final class VouchException extends RuntimeException {
        private final String help;
        private final String code;

        public VouchException(String message) {
            super(message);
            // A message with no row of its own still gets a next step. One holding a
            // zero character gets none, as in every other language.
            String own = helpFor(message, null);
            this.help = own != null || (message != null && message.indexOf('\0') >= 0)
                    ? own : helpFor("the call was refused", null);
            this.code = codeFor(message, null);
        }

        /** What to do next, in one or two plain sentences. A message with no help of its own gets a general line. Fixed text from the core's table. */
        public String help() { return help; }

        public String getHelp() { return help; }

        /**
         * One fixed word when a chain of grants was refused or a credential was
         * already used, such as {@code scope_exceeds_parent}, or null when there
         * is none. It is spelled the same in every language.
         */
        public String code() { return code; }

        public String getCode() { return code; }
    }

    /**
     * Help for a refusal reason (and its detail): one or two plain sentences on
     * what to do next, or null when the core has none. Fixed text; it never
     * repeats what the caller sent.
     */
    public static String helpFor(String reason, String detail) {
        return fixedText(LIB::vouch_help_for, reason, detail);
    }

    /**
     * The fixed code for a refusal reason (and its detail), such as
     * {@code scope_exceeds_parent} or {@code nonce_replay}: one word, spelled the
     * same in every language, or null when the refusal has none. Use it to show,
     * log or test a refusal. The check itself decides whether a call may run.
     */
    public static String codeFor(String reason, String detail) {
        return fixedText(LIB::vouch_code_for, reason, detail);
    }

    private static String fixedText(java.util.function.BiFunction<String, String, Pointer> lookup, String reason, String detail) {
        if (reason == null || reason.isEmpty()) return null;
        // The core reads text up to a zero byte. Text holding one gets no answer,
        // as in every other language, so a cut-off prefix is never looked up.
        if (reason.indexOf('\0') >= 0 || (detail != null && detail.indexOf('\0') >= 0)) return null;
        Pointer p;
        try {
            p = lookup.apply(reason, (detail == null || detail.isEmpty()) ? null : detail);
        } catch (VouchException refused) {
            // Text that is not valid Unicode is never sent to the core, so it gets no help.
            return null;
        } catch (UnsatisfiedLinkError older) {
            // A core library built before this lookup existed. The error itself still reaches the caller.
            return null;
        }
        return p == null ? null : NativeText.read(p);
    }

    private Vouch() {}

    private static String take(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer e = err.getValue();
            String msg = (e == null) ? "unknown error" : NativeText.read(e);
            if (e != null) LIB.vouch_string_free(e);
            throw new VouchException(msg);
        }
        String s = NativeText.read(result);
        LIB.vouch_string_free(result);
        return s;
    }

    private static boolean asBool(String s) { return "true".equals(s); }

    /** Version of the underlying core. */
    public static String version() {
        Pointer p = LIB.vouch_version();
        String s = NativeText.read(p);
        LIB.vouch_string_free(p);
        return s;
    }

    /** RFC 8785 canonicalization of a JSON string. */
    public static String canonicalize(String json) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_canonicalize(json, err), err);
    }

    /** Generate an Ed25519 key pair as JSON {seed_b64, public_b64, multikey, did_key}. */
    public static String generateEd25519() {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_generate_ed25519(err), err);
    }

    /**
     * Add one signature (Ed25519, the eddsa-jcs-2022 cryptosuite) to a finished
     * credential, and return the credential with that proof on it. A proof that
     * was already there is replaced. Every Vouch Protocol SDK that has this call
     * names it attachProof. {@link #sign} is the earlier name for the same call.
     */
    public static String attachProof(String credentialJson, String seedB64, String verificationMethod, String created) {
        return sign(credentialJson, seedB64, verificationMethod, created);
    }

    /** Sign a finished credential with one signature (Ed25519, the eddsa-jcs-2022 cryptosuite), returning the credential with a proof attached. {@link #attachProof} is the same call under the name every SDK shares. */
    public static String sign(String credentialJson, String seedB64, String verificationMethod, String created) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_sign(credentialJson, seedB64, verificationMethod, created, err), err);
    }

    /** Build a detached eddsa-jcs-2022 proof object (JSON). */
    public static String buildProof(String credentialJson, String seedB64, String verificationMethod, String created) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_build_proof(credentialJson, seedB64, verificationMethod, created, err), err);
    }

    /** Verify an eddsa-jcs-2022 proof. */
    public static boolean verifyProof(String credentialJson, String publicB64) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_verify_proof(credentialJson, publicB64, err), err));
    }

    /** Verify proof, validity window and delegation chain, as JSON {proofValid, timeValid, chainValid, valid, chainReason}. A credential carrying a delegation chain needs verifyWithRoots. credentialStatus is not checked here (call checkCredentialStatus), and replay protection is the caller's (see replayKey). */
    public static String verify(String credentialJson, String publicB64, String nowIso, long clockSkewSeconds) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify(credentialJson, publicB64, nowIso, clockSkewSeconds, err), err);
    }

    /** The replay key for a credential (hex of SHA-256(issuer || 0x00 || SHA-256(proofValue))). The core keeps no state: keep a replay store keyed by this. */
    public static String replayKey(String issuer, String proofValue) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_replay_key(issuer, proofValue, err), err);
    }

    /** The digest of a signed grant (a JSON object, proof included): "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). A sub-grant carries its direct parent grant's digest in credentialSubject.parentGrantDigest; digests compare as exact strings. */
    public static String grantDigest(String grantJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_grant_digest(grantJson, err), err);
    }

    /** The content digest of an AuthorityState: "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without proof))), what a heartbeat signs as authorityStateDigest and a LivePass records. Text that names a key twice is refused. */
    public static String authorityStateDigest(String credentialJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_authority_state_digest(credentialJson, err), err);
    }

    /** Verify an AuthorityState under its own issuer's key. requestJson is {trustedAuthorities?, publicKeyB64?, issuerDid?, nowIso, clockSkewSeconds?}: trustedAuthorities is {DID: base64 key, or null for a did:key} or a list of did:key DIDs. Returns JSON {valid, passport}. */
    public static String verifyAuthorityStateBound(String credentialJson, String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_authority_state_bound(credentialJson, requestJson, err), err);
    }

    /** A LivePass's authority fields: JSON {authority, problem}. The four fields are all or nothing; a lone authorityEpoch counts as no authority. */
    public static String livePassAuthority(String livePassJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_live_pass_authority(livePassJson, err), err);
    }

    /** Check the AuthorityState attached to a call (null for none) against requestJson {trustedAuthorities, livePass?, caller?, nowIso, clockSkewSeconds?}. Returns JSON {ok, reason, passport}; reasons authority_state_missing, authority_issuer_untrusted, authority_state_digest_mismatch. */
    public static String checkAttachedAuthorityState(String stateJson, String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_check_attached_authority_state(stateJson, requestJson, err), err);
    }

    /** Check a heartbeat equivocation proof against the agent's key (a did:key DID or the raw key in base64). Returns JSON {valid, reason}. */
    public static String verifyEquivocationProof(String proofJson, String publicKey) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_equivocation_proof(proofJson, publicKey, err), err);
    }

    /** A did:webvh DID (DIF did:webvh v1.0) split into its parts: JSON {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL of the DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused DID. The core never fetches: fetch the log from url (https only, no redirects, a size cap). */
    public static String parseDidWebvh(String did) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_parse_did_webvh(did, err), err);
    }

    /** Verify a did:webvh log you fetched and resolve one version of it, offline. The request is JSON {"did", "log" or "logB64", "now", "options"} (options: at most one of versionId, versionTime and versionNumber, plus seenVersionId and limits). Returns JSON {"document", "metadata", "versionNumber", "latestVersionId"}, or {"error": {"code", "text", "entry"}} when the DID or the log is refused. Throws on a malformed request. */
    public static String verifyDidWebvhLog(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_did_webvh_log(requestJson, err), err);
    }

    /** Verify a credential whose issuer is a did:webvh DID, with the issuer's log (which you fetched): the key comes from the latest verified state, listed in its assertionMethod, and a state that lists an ML-DSA-44 assertion key requires the post-quantum proof. The request is JSON {"credential", "issuerLog" or "issuerLogB64", "seenVersionId"} plus the members of {@link #verifyCredentialRequest}. Every log is checked against the system clock (or "logNow"), never against the credential's now. Returns JSON {"proofValid", "timeValid", "chainValid", "valid", "chainReason", "issuerVersionId", "issuerLogError", "grantVersionIds", "grantLogErrors"}; remember issuerVersionId, and each DID in grantVersionIds, as the version seen for that DID. */
    public static String verifyWithDidWebvhLog(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_with_did_webvh_log(requestJson, err), err);
    }

    /** Verify a credential with the issuer's keys you hold, as one JSON request that keeps a delegation chain's grant keys apart from its trusted roots: {"credential", "publicKey" (base64 Ed25519), "mldsa44PublicKey" (optional; giving it requires the post-quantum proof), "now", "clockSkewSeconds", "trustedRoots", "requirePostQuantum", "grantKeys" (DID to base64 key: resolves a grant signature, never makes a trusted root), "grantMldsa44Keys", "grantLogs" or "grantLogsB64" (DID to a did:webvh grant issuer's did.jsonl, which you fetched), "grantSeenVersionIds", "limits", "logNow"}. Returns JSON {"proofValid", "timeValid", "chainValid", "valid", "chainReason", "grantVersionIds", "grantLogErrors"}. Throws on a malformed request. */
    public static String verifyCredentialRequest(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_credential_request(requestJson, err), err);
    }

    /** The binding rule for credentials presented one by one, root first (a fleet chain): "null" when the chain is bound, else JSON {index, code, reason} for the first credential that breaks it. Credential 0 is a root grant (no parentGrantDigest, no non-empty delegationChain); a later credential with a digest carries the digest of the credential before it, and one with a non-empty delegationChain ends it with a link whose grant is the credential before it. A text that is not a JSON object, or a binding field of the wrong shape, is malformed_delegation. Run it before any credential is verified. */
    public static String presentedChainProblem(java.util.List<String> credentials) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_presented_chain_problem(credentialTexts(credentials), err), err);
    }

    /** The fleet verifier (credentials presented one by one, root first): trustedRoot says who may issue the first credential, as a map from each root DID to its base64 Ed25519 key, and optionsJson is {"nowIso", "clockSkewSeconds", "revoked", "requireAction", "requireTarget", "requireResource", "checkStatus", "statusLists"} (nowIso required). Returns JSON {ok, reason, leaf, rootDid}. {@link VouchFleet#verifyDelegatedChain} is the idiomatic entry point. */
    public static String verifyDelegatedChain(java.util.List<String> credentials, java.util.Map<String, String> trustedRoot, String optionsJson) {
        StringBuilder roots = new StringBuilder("{");
        for (java.util.Map.Entry<String, String> e : trustedRoot.entrySet()) {
            if (roots.length() > 1) {
                roots.append(',');
            }
            roots.append(VouchCredentials.str(e.getKey())).append(':').append(VouchCredentials.str(e.getValue()));
        }
        roots.append('}');
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_delegated_chain(credentialTexts(credentials), roots.toString(), optionsJson, err), err);
    }

    /** Every identifier the fleet revocation check asks about (each credential's issuer and id, then each delegatee). */
    public static java.util.List<String> fleetRevocationCandidates(java.util.List<String> credentials) {
        PointerByReference err = new PointerByReference();
        Object ids = JsonReader.parse(take(LIB.vouch_fleet_revocation_candidates(credentialTexts(credentials), err), err));
        java.util.List<String> out = new java.util.ArrayList<>();
        for (Object id : (java.util.List<?>) ids) {
            out.add((String) id);
        }
        return out;
    }

    /** A JSON array of credential texts; a missing credential is no JSON object. */
    private static String credentialTexts(java.util.List<String> credentials) {
        StringBuilder array = new StringBuilder("[");
        for (int i = 0; i < credentials.size(); i++) {
            if (i > 0) {
                array.append(',');
            }
            String c = credentials.get(i);
            array.append(VouchCredentials.str(c == null ? "" : c));
        }
        array.append(']');
        return array.toString();
    }

    /**
     * Verify a credential with the keys you hold, with named options. This is
     * the form every Vouch Protocol SDK shares: C++, .NET and Swift use the
     * same option names. It checks the signatures, the dates and the chain of
     * grants. The Ed25519 signature is always needed. Every other signature on
     * the credential (ML-DSA-44, SLH-DSA) must check out too, with its key
     * from the options, and giving one of those keys makes that signature
     * required. {@code trustedRoot} says who may start a chain of grants: one
     * DID, a list of DIDs, or a map from DID to key. With none, a credential
     * that carries a chain is refused. A map of keys cannot be used together
     * with a post-quantum key or {@code requirePostQuantum}: for that, use
     * {@link #verifyCredentialRequest} with {@code grantKeys}. Status is not
     * checked here (see {@link #checkCredentialStatus}) and used credentials
     * are not remembered (see {@link #replayKey}). Returns JSON {proofValid,
     * timeValid, chainValid, valid, chainReason}. The positional
     * {@code verifyWithKeys}, {@link #verifyWithRoots} and
     * {@link #verifyWithRootKeys} are the earlier forms of this call and give
     * the same answer.
     *
     * @throws IllegalArgumentException when the public key is missing, or a map
     *     of keys is given together with a post-quantum option
     */
    public static String verifyWithKeys(String credentialJson, VerifyOptions options) {
        if (options == null) {
            throw new IllegalArgumentException("options are required");
        }
        if (options.publicKeyB64 == null || options.publicKeyB64.isEmpty()) {
            throw new IllegalArgumentException("publicKeyB64 is required: give the issuer's Ed25519 public key");
        }
        String now = options.now != null ? options.now : VouchAgent.iso(java.time.Instant.now());
        if (options.trustedRootKeys != null) {
            if (options.mldsa44PublicKeyB64 != null || options.slhdsa128PublicKeyB64 != null || options.requirePostQuantum) {
                throw new IllegalArgumentException(
                        "a trusted root given as a map of keys cannot be used with mldsa44PublicKeyB64, slhdsa128PublicKeyB64 or requirePostQuantum: use verifyCredentialRequest, with the roots in trustedRoots and their keys in grantKeys");
            }
            return verifyWithRootKeys(credentialJson, options.publicKeyB64, now, options.clockSkewSeconds, options.trustedRootKeys);
        }
        StringBuilder roots = new StringBuilder("[");
        for (String did : options.trustedRootDids) {
            if (roots.length() > 1) {
                roots.append(',');
            }
            // A missing DID goes to the core as it is, and the core refuses the list.
            roots.append(did == null ? "null" : VouchCredentials.str(did));
        }
        roots.append(']');
        return verifyWithKeys(credentialJson, options.publicKeyB64, options.mldsa44PublicKeyB64, options.slhdsa128PublicKeyB64,
                now, options.clockSkewSeconds, roots.toString(), options.requirePostQuantum);
    }

    /** The earlier, positional form of {@link #verifyWithKeys(String, VerifyOptions)}, without an SLH-DSA key. It verifies one Ed25519 signature (eddsa-jcs-2022) or two signatures (Ed25519 and ML-DSA-44): pass the ML-DSA-44 key, or null, and a supplied key means that signature is required. The earlier composite proof is refused. requirePostQuantum also requires a post-quantum signature of every grant. Status and replay are the caller's. */
    public static String verifyWithKeys(String credentialJson, String ed25519PublicB64, String mldsaPublicB64, String nowIso, long clockSkewSeconds, String rootsJson, boolean requirePostQuantum) {
        return verifyWithKeys(credentialJson, ed25519PublicB64, mldsaPublicB64, null, nowIso, clockSkewSeconds, rootsJson, requirePostQuantum);
    }

    /** {@link #verifyWithKeys(String, String, String, String, long, String, boolean)} with the issuer's SLH-DSA-SHA2-128s key (base64, 32 bytes, or null) for a proof set that carries an slhdsa128-jcs-2024 proof. A supplied post-quantum key means that suite's proof is required, and a set member with no key is refused. */
    public static String verifyWithKeys(String credentialJson, String ed25519PublicB64, String mldsaPublicB64, String slhdsaPublicB64, String nowIso, long clockSkewSeconds, String rootsJson, boolean requirePostQuantum) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_with_keys(credentialJson, ed25519PublicB64, mldsaPublicB64, slhdsaPublicB64, nowIso, clockSkewSeconds, rootsJson, requirePostQuantum ? 1 : 0, err), err);
    }

    /** Verify with the trusted starting points (root DIDs) a delegation chain must begin from. rootsJson is a JSON array, for example ["did:web:yourcompany.com"]. */
    public static String verifyWithRoots(String credentialJson, String publicB64, String nowIso, long clockSkewSeconds, String rootsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_with_roots(credentialJson, publicB64, nowIso, clockSkewSeconds, rootsJson, err), err);
    }

    /** verifyWithRoots the way a fleet verifier checks each presented credential: rootKeys is the fleet's trusted roots, root DID to base64 Ed25519 key. Its DIDs are the trusted starting points an embedded delegation chain must begin from, and its keys resolve chain grants whose issuer is not a did:key. Every key here also makes its DID a trusted root: for grant issuers that are not trusted roots, use {@link #verifyCredentialRequest} ("grantKeys"). Returns JSON {proofValid, timeValid, chainValid, valid, chainReason}. */
    public static String verifyWithRootKeys(String credentialJson, String publicB64, String nowIso, long clockSkewSeconds, java.util.Map<String, String> rootKeys) {
        StringBuilder object = new StringBuilder("{");
        for (java.util.Map.Entry<String, String> e : rootKeys.entrySet()) {
            if (object.length() > 1) {
                object.append(',');
            }
            object.append(VouchCredentials.str(e.getKey())).append(':').append(VouchCredentials.str(e.getValue()));
        }
        object.append('}');
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_with_root_keys(credentialJson, publicB64, nowIso, clockSkewSeconds, object.toString(), err), err);
    }

    /** Verify a dual proof (Ed25519 + ML-DSA-44). */
    public static boolean verifyDual(String credentialJson, String ed25519PublicB64, String mldsaPublicB64) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_verify_dual(credentialJson, ed25519PublicB64, mldsaPublicB64, err), err));
    }

    /** Verify a proof set with the issuer's keys (base64): the Ed25519 proof and every post-quantum proof in it (ML-DSA-44, SLH-DSA-SHA2-128s) must verify. Pass null for a post-quantum key that is not known: a proof of that suite then fails the set. */
    public static boolean verifyProofSet(String credentialJson, String ed25519PublicB64, String mldsaPublicB64, String slhdsaPublicB64) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_verify_proof_set(credentialJson, ed25519PublicB64, mldsaPublicB64, slhdsaPublicB64, err), err));
    }

    /** Make an SLH-DSA key pair (SLH-DSA-SHA2-128s, FIPS 205), the signature of the slhdsa128-jcs-2024 cryptosuite. Returns JSON {"publicKey", "secretKey"} (base64: 32 and 64 bytes) and "publicKeyMultibase" (the Multikey: "u" plus base64url). It is named like {@link #generateEd25519} and {@link #generateMldsa44}. {@link #slhdsa128Generate} is the earlier name for the same call. */
    public static String generateSlhdsa128() {
        return slhdsa128Generate();
    }

    /** Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair, the signature of the slhdsa128-jcs-2024 cryptosuite. Returns JSON {"publicKey", "secretKey"} (base64: 32 and 64 bytes) and "publicKeyMultibase" (the Multikey: "u" plus base64url). {@link #generateSlhdsa128} is the same call under the name every SDK shares. */
    public static String slhdsa128Generate() {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_slhdsa128_generate("{}", err), err);
    }

    /** The public key of a saved SLH-DSA-SHA2-128s secret key: request JSON {"secretKey"} (base64, 64 bytes) to JSON {"publicKey", "publicKeyMultibase"}. A secret key that does not hold its own public key is refused. */
    public static String slhdsa128PublicKey(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_slhdsa128_public_key(requestJson, err), err);
    }

    /** Sign a message with SLH-DSA-SHA2-128s: request JSON {"secretKey" (base64, 64 bytes), "message" (base64)} to JSON {"signature"} (base64, 7856 bytes). Signing is hedged, so two signatures over one message differ. */
    public static String slhdsa128Sign(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_slhdsa128_sign(requestJson, err), err);
    }

    /** Verify an SLH-DSA-SHA2-128s signature: request JSON {"publicKey" (base64, 32 bytes) or "publicKeyMultibase", "message", "signature" (base64)} to JSON {"valid"}. A key or a signature of the wrong length is not valid. */
    public static String slhdsa128Verify(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_slhdsa128_verify(requestJson, err), err);
    }

    /** Apply the strict status list profile and read the bit. A verifier must call checkCredentialStatus, which also checks the list's signature, issuer and window. */
    public static boolean verifyStatus(String credentialStatusJson, String statusListCredentialJson) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_verify_status(credentialStatusJson, statusListCredentialJson, err), err));
    }

    /** The full status check for a credential that carries credentialStatus. statusListsJson maps each list URL to the fetched list; pass null keys for a did:key issuer. Returns JSON {ok, reason, detail}. */
    public static String checkCredentialStatus(String credentialJson, String statusListsJson, String issuerPublicB64, String issuerMldsaPublicB64, String nowIso, long clockSkewSeconds) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_check_credential_status(credentialJson, statusListsJson, issuerPublicB64, issuerMldsaPublicB64, nowIso, clockSkewSeconds, err), err);
    }

    /**
     * Build a delegation link. Pass null for any of validFrom, validUntil,
     * parentProofValue to omit it. Returns the link as JSON.
     */
    public static String buildDelegationLink(String issuer, String subject, String intentJson,
            String validFrom, String validUntil, String parentProofValue) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_build_delegation_link(issuer, subject, intentJson, validFrom, validUntil, parentProofValue, err), err);
    }

    /** Validate the time-bound rule over a delegation chain (a JSON array of links). */
    public static boolean verifyChainTimeBound(String chainJson, String nowIso, long clockSkewSeconds) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_verify_chain_time_bound(chainJson, nowIso, clockSkewSeconds, err), err));
    }

    // -- FROST(Ed25519) threshold signing (RFC 9591) --------------------------
    // The aggregated signature is a standard Ed25519 signature, verifiable with
    // verify()/verifyProof() like any other; no new proof type. See
    // vouch_core::threshold for the ceremony and why the full private key is
    // never reconstructed. The ceremony is thresholdGenerateKey, then
    // thresholdCommit and thresholdSignShare for each signer, then
    // thresholdAggregate.

    public static String thresholdGenerateKey(int minSigners, int maxSigners) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_threshold_generate_key((short) minSigners, (short) maxSigners, err), err);
    }

    public static String thresholdCommit(String keyShareJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_threshold_commit(keyShareJson, err), err);
    }

    public static String thresholdSignShare(String messageB64, String keyShareJson, String noncesB64, String commitmentsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_threshold_sign_share(messageB64, keyShareJson, noncesB64, commitmentsJson, err), err);
    }

    public static String thresholdAggregate(String messageB64, String commitmentsJson, String sharesJson, String groupPublicKeyJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_threshold_aggregate(messageB64, commitmentsJson, sharesJson, groupPublicKeyJson, err), err);
    }

    // -- Root-identity recovery by Shamir secret sharing -----------------------
    // Distinct from FROST above: the seed IS reconstructed here, deliberately,
    // for cold recovery of a root identity, not for hot signing. See
    // vouch_core::recovery. Back up a whole identity (its DID, Ed25519 seed and
    // ML-DSA-44 key) with recoverySplitIdentityKeys, and bring it back with
    // recoveryRecoverIdentity.

    // Refuse values the native call would truncate, so 65538 never turns into 2.
    private static void checkSplit(int threshold, int shares) {
        if (threshold < 2 || shares < threshold || shares > 255) {
            throw new IllegalArgumentException("require 2 <= threshold <= shares <= 255");
        }
    }

    public static String recoverySplitSecret(String secretB64, int threshold, int shares) {
        checkSplit(threshold, shares);
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_recovery_split_secret(secretB64, (short) threshold, (short) shares, err), err);
    }

    public static String recoveryCombineShares(String sharesJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_recovery_combine_shares(sharesJson, err), err);
    }

    public static String recoverySplitIdentity(String seedB64, int threshold, int shares) {
        checkSplit(threshold, shares);
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_recovery_split_identity(seedB64, (short) threshold, (short) shares, err), err);
    }

    /**
     * Split a whole identity: {@code identityJson} is {"did"?, "seed", "keys"?: [{"id", "alg",
     * "public_key", "private_key"}]}, so the DID and the ML-DSA-44 key come back on recovery.
     */
    public static String recoverySplitIdentityKeys(String identityJson, int threshold, int shares) {
        checkSplit(threshold, shares);
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_recovery_split_identity_keys(identityJson, (short) threshold, (short) shares, err), err);
    }

    /**
     * Recover an identity from a JSON array of recovery shares. Pass an empty {@code did} to use
     * the DID the shares carry, or the did:key of the recovered key when they carry none; a DID
     * that disagrees with the shares is an error. Shares from before the "vouch-recovery-2:"
     * format do not hold the DID, so they need {@code did}: with an empty one they are refused.
     * Returns JSON {did, seed, public_key, keys}.
     */
    public static String recoveryRecoverIdentity(String sharesJson, String did) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_recovery_recover_identity(sharesJson, did, err), err);
    }

    // -- The verifier's decision and the reference issuer, JSON in and out ----

    /** Decide whether to accept a credential, with everything the caller fetched in one JSON request. Returns JSON {"valid", "reason", "passport", "replay"}. */
    public static String verifyDecision(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_decision(requestJson, err), err);
    }

    /** What to fetch before verifyDecision: the same request plus "phase" ("documents" or "statusLists"). */
    public static String verifyInputsNeeded(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_verify_inputs_needed(requestJson, err), err);
    }

    /** Issue a Vouch Protocol credential as the reference Signer does; returns the signed credential. */
    public static String issueCredential(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_issue_credential(requestJson, err), err);
    }

    /**
     * Check the signatures of a parent grant or grant chain with the keys at hand, as issueCredential
     * does before it signs under one; returns {"refusal", "unchecked"}. Nothing is fetched.
     */
    public static String checkParentGrants(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_check_parent_grants(requestJson, err), err);
    }

    /** The replay key and keep-until of a credential that has verified: {"key", "expiresAt", "singleUse"}. */
    public static String replayIdentity(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_replay_identity(requestJson, err), err);
    }

    // -- Authority state, heartbeat lineage and reasoned actions ---------------

    /** AuthorityState rules, {"fn": "build" | "verify" | "readEpoch" | "readStatus" | "freshnessRule", ...}. */
    public static String authorityStateRules(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_authority_state_rules(requestJson, err), err);
    }

    /** Authority Freshness: {"tier", "livePassEpoch", "lastSeenEpoch", "currentStatus", "liveCosignOk"} to {"allow", "tier", "reason"}. */
    public static String evaluateAuthorityFreshness(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_evaluate_authority_freshness(requestJson, err), err);
    }

    /** Build and sign an AuthorityState (seed base64). */
    public static String signAuthorityState(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_sign_authority_state(requestJson, err), err);
    }

    /** Why a live pass's authority fields are not well formed: {"problem"} (null when they are). */
    public static String livePassAuthorityProblem(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_live_pass_authority_problem(requestJson, err), err);
    }

    /** Heartbeat lineage rules, {"fn", ...} to {"ok"}. */
    public static String lineageRules(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_lineage_rules(requestJson, err), err);
    }

    /** Reasoned actions and the event-triggered intent recheck, {"fn": "checkReasonedAction" | "recheckIntentFreshness" | ..., ...}. */
    public static String reasoningRules(String requestJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_reasoning_rules(requestJson, err), err);
    }

    // -- Post-quantum keys and the proof set ----------------------------------

    /** Generate an ML-DSA-44 key pair as JSON {secret_b64, public_b64, multikey}. */
    public static String generateMldsa44() {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_generate_mldsa44(err), err);
    }

    /** Sign bytes (base64) with an ML-DSA-44 key; returns the signature, base64. */
    public static String mldsa44Sign(String secretB64, String publicB64, String messageB64) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_mldsa44_sign(secretB64, publicB64, messageB64, err), err);
    }

    /** Verify an ML-DSA-44 signature (all base64). */
    public static boolean mldsa44Verify(String publicB64, String messageB64, String signatureB64) {
        PointerByReference err = new PointerByReference();
        return asBool(take(LIB.vouch_mldsa44_verify(publicB64, messageB64, signatureB64, err), err));
    }

    /** Attach the post-quantum proof set (an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof). */
    public static String signDual(String credentialJson, String ed25519SeedB64, String mldsaSecretB64, String mldsaPublicB64,
            String ed25519VerificationMethod, String mldsaVerificationMethod, String created) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_sign_dual(credentialJson, ed25519SeedB64, mldsaSecretB64, mldsaPublicB64,
                ed25519VerificationMethod, mldsaVerificationMethod, created, err), err);
    }
}
