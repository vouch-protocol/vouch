package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

/** Every case of test-vectors/pacing for the parts whose rules are in the core. */
class PacingVectorsTest {

    private static final String[] PARTS = {"ordering", "recursion", "fuse", "dissent", "prereg", "redline", "disclosure", "oversight", "custody", "restraint", "post_quantum", "released_5_0_0"};

    private static final Map<String, String> ANSWERS = new LinkedHashMap<>();

    private static void put(String rule, String answer) {
        ANSWERS.put(rule, answer);
    }

    static {
        put("pacing.census.buildCensus", "obj:census,reasons");
        put("pacing.census.chainCensus", "obj:census,reasons");
        put("pacing.pace.verifyEpoch", "one:reasons:texts");
        put("pacing.loadAuth.checkLoad", "obj:admitted,envelope,reasons,standing");
        put("pacing.ordering.headFailure", "one:reason:str?");
        put("pacing.ordering.currentSize", "one:size:long?");
        put("pacing.ordering.verifiedHead", "one:subject:json?");
        put("pacing.ordering.consistentWithHead", "one:consistent:bool");
        put("pacing.ordering.logEvidence", "one:evidence:json");
        put("pacing.ordering.scanEvidence", "one:evidence:json");
        put("pacing.ordering.asRecord", "one:record:json?");
        put("pacing.ordering.isOpaque", "one:opaque:bool");
        put("pacing.ordering.signedForm", "one:record:json?");
        put("pacing.ordering.positionKey", "one:key:str?");
        put("pacing.ordering.contentKey", "one:key:str?");
        put("pacing.ordering.provenPositions", "one:positions:list");
        put("pacing.ordering.provePosition", "one:position:json?");
        put("pacing.ordering.readLog", "obj:reason,index,size,loggedBy,opaque,firstIndexes");
        put("pacing.ordering.assertedIndex", "one:index:long?");
        put("pacing.ordering.claimedIndexConflicts", "one:conflicts:bool");
        put("pacing.ordering.evidenceFor", "one:evidence:json?");
        put("pacing.recursion.authorshipCredential", "cred");
        put("pacing.recursion.humanReview", "cred");
        put("pacing.recursion.distances", "obj:admitted,reasons,distances,reviewed,maxHumanDistance");
        put("pacing.recursion.stepCredential", "cred");
        put("pacing.recursion.checkStep", "one:reasons:texts");
        put("pacing.fuse.requiredSteps", "one:steps:long");
        put("pacing.fuse.deriveSeed", "one:seed:str");
        put("pacing.fuse.evaluate", "one:proof:json");
        put("pacing.fuse.verify", "one:valid:bool");
        put("pacing.fuse.advancementCredential", "cred");
        put("pacing.fuse.checkAdvancement", "one:reasons:texts");
        put("pacing.fuse.stageUnlock", "one:unlocked:texts");
        put("pacing.dissent.concernObject", "one:concern:json");
        put("pacing.dissent.subjectTag", "one:subjectTag:str");
        put("pacing.dissent.sealConcern", "one:sealed:json");
        put("pacing.dissent.unsealConcern", "one:concern:json");
        put("pacing.dissent.escrowKeypair", "obj:privateKey,publicKey");
        put("pacing.dissent.registerConcern", "obj:commitment,sealed,subjectTag,blinding,entryDigest");
        put("pacing.dissent.corroborationCount", "one:count:long");
        put("pacing.dissent.livenessChain", "one:chain:json");
        put("pacing.dissent.pulse", "obj:ok,chain");
        put("pacing.dissent.lapsed", "one:lapsed:bool");
        put("pacing.dissent.evaluateRelease", "obj:released,conditionsMet");
        put("pacing.dissent.verifyRelease", "one:reasons:texts");
        put("pacing.prereg.configurationDigest", "one:digest:str");
        put("pacing.prereg.evaluationPlanDigest", "one:digest:str");
        put("pacing.prereg.registrationDigest", "one:digest:str");
        put("pacing.prereg.registerStep", "cred");
        put("pacing.prereg.objectToStep", "cred");
        put("pacing.prereg.issueExecution", "cred");
        put("pacing.prereg.windowClosesAt", "one:closesAt:str");
        put("pacing.prereg.decideAdmission", "obj:admitted,reason,ordering,windowOpensAt,windowClosesAt");
        put("pacing.prereg.publishResults", "cred");
        put("pacing.prereg.checkResults", "one:divergences:texts");
        put("pacing.redline.threshold", "one:threshold:json");
        put("pacing.redline.thresholdFromDict", "one:threshold:json");
        put("pacing.redline.crossed", "one:crossed:bool");
        put("pacing.redline.commitPolicy", "one:policy:json");
        put("pacing.redline.policyRoot", "obj:names,leaves,root,cardinality");
        put("pacing.redline.openThreshold", "one:reveal:json");
        put("pacing.redline.verifyOpen", "one:reasons:texts");
        put("pacing.redline.publishPolicy", "cred");
        put("pacing.redline.measurementRecord", "cred");
        put("pacing.redline.checkOrdering", "obj:reasons,ordering");
        put("pacing.redline.verifyAmendmentChain", "obj:reasons,ordering");
        put("pacing.disclosure.openRound", "cred");
        put("pacing.disclosure.descriptorDigest", "one:digest:str");
        put("pacing.disclosure.commitmentPayload", "one:payload:json");
        put("pacing.disclosure.commitMeasurement", "cred");
        put("pacing.disclosure.revealMeasurement", "cred");
        put("pacing.disclosure.isClosed", "one:closed:bool");
        put("pacing.disclosure.collectRound", "obj:roundId,committed,revealed,states,reasons,ordering,nonCommitters,unrevealed,disqualified");
        put("pacing.disclosure.closureRecord", "cred");
        put("pacing.disclosure.evaluatePredicate", "one:evaluation:json");
        put("pacing.disclosure.absoluteFromOrdinal", "one:value:num");
        put("pacing.oversight.receiptKey", "one:key:str");
        put("pacing.oversight.oversightReceipt", "cred");
        put("pacing.oversight.register", "one:ledger:json");
        put("pacing.oversight.available", "one:available:num");
        put("pacing.oversight.spend", "one:ledger:json");
        put("pacing.oversight.accumulate", "obj:accumulation,ledger");
        put("pacing.oversight.checkRatio", "one:reasons:texts");
        put("pacing.oversight.authorizeStep", "signin:credential:credential,ledger");
        put("pacing.oversight.verifyAuthorization", "one:reasons:texts");
        put("pacing.oversight.receiptNonces", "one:nonces:texts");
        put("pacing.custody.computeMandate", "cred");
        put("pacing.custody.mandateId", "one:mandateId:str");
        put("pacing.custody.allocationReceipt", "cred");
        put("pacing.custody.admissionLimit", "obj:limit,reason,envelope,ceiling");
        put("pacing.custody.admit", "signin:receipt:receipt,reason,tally,admitted");
        put("pacing.custody.declaredLedger", "cred");
        put("pacing.custody.reconcile", "one:divergences:list");
        put("pacing.custody.providerAggregate", "cred");
        put("pacing.restraint.workloadCommitment", "one:workload:str");
        put("pacing.restraint.workRecord", "signin:credential:credential,blinding");
        put("pacing.restraint.periodAccounting", "obj:admitted,records,absences,reasons,completenessReasons,brokenContinuity,periodRoot,workloadAggregates,workloadRecordCounts,totalCommitment,totalRecordCount,firstRecordIndex,lastRecordIndex");
        put("pacing.restraint.newSampleSeed", "one:seed:str");
        put("pacing.restraint.seedDigest", "one:seedDigest:str");
        put("pacing.restraint.seedCommitment", "one:entry:json");
        put("pacing.restraint.seedReveal", "one:entry:json");
        put("pacing.restraint.sampleSeedFor", "one:seedRoot:str");
        put("pacing.restraint.sampleWorkloads", "one:selected:texts");
        put("pacing.restraint.requiredSampleSize", "one:sampleSize:long");
        put("pacing.restraint.buildOpenings", "one:openings:list");
        put("pacing.restraint.attestRestraint", "cred");
        put("pacing.restraint.verifyRestraint", "obj:reasons,seedBasis");
    }

    private static Map<String, Object> vector(String part) throws IOException {
        Path dir = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(dir.resolve("test-vectors"))) dir = dir.getParent();
        return JsonReader.objectStrict(Files.readString(dir.resolve("test-vectors/pacing/" + part + ".json")));
    }

    /** A request member of another type than the wrapper takes, so the case only runs as a raw call. */
    private static final class OtherType extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static final class Case {
        private final Map<String, Object> request;
        private static final AgentIdentity KEY = AgentIdentity.create(null);

        Case(Map<String, Object> request) {
            this.request = request;
        }

        boolean has(String name) {
            return request.get(name) != null;
        }

        <T> T need(T value) {
            if (value == null) throw new OtherType();
            return value;
        }

        private <T> T as(Class<T> type, Object value) {
            if (value != null && !type.isInstance(value)) throw new OtherType();
            return type.cast(value);
        }

        String s(String name) {
            return as(String.class, request.get(name));
        }

        String j(String name) {
            return request.containsKey(name) ? GuardNative.write(request.get(name)) : null;
        }

        /** How the case reads its proofs, as a check takes it; null when it says nothing. */
        String proofs() {
            Map<String, Object> given = new LinkedHashMap<>();
            for (String name : List.of("mldsaKeys", "requirePostQuantum")) {
                if (request.containsKey(name)) given.put(name, request.get(name));
            }
            return given.isEmpty() ? null : GuardNative.write(given);
        }

        QuorumPolicy policy() {
            Map<String, Object> policy = GuardNative.object(request.get("policy"));
            return new QuorumPolicy(GuardNative.texts(policy.get("holders")), ((Number) policy.get("minimum")).intValue());
        }

        List<?> list(String name) {
            return as(List.class, request.get(name));
        }

        List<String> l(String name) {
            if (list(name) == null) return null;
            List<String> out = new ArrayList<>();
            for (Object item : list(name)) out.add(GuardNative.write(item));
            return out;
        }

        List<String> sl(String name) {
            if (list(name) == null) return null;
            List<String> out = new ArrayList<>();
            for (Object item : list(name)) out.add(need(as(String.class, item)));
            return out;
        }

        List<String> sln(String name) {
            if (list(name) == null) return null;
            List<String> out = new ArrayList<>();
            for (Object item : list(name)) out.add(as(String.class, item));
            return out;
        }

        List<Long> il(String name) {
            if (list(name) == null) return null;
            List<Long> out = new ArrayList<>();
            for (Object item : list(name)) out.add(need(whole(item)));
            return out;
        }

        private Long whole(Object value) {
            if (value != null && !(value instanceof Long) && !(value instanceof Integer)) throw new OtherType();
            return value == null ? null : ((Number) value).longValue();
        }

        Long i(String name) {
            return whole(request.get(name));
        }

        Number n(String name) {
            return need(as(Number.class, request.get(name)));
        }

        Boolean b(String name) {
            return as(Boolean.class, request.get(name));
        }

        Instant t(String name) {
            String text = s(name);
            return text == null ? null : Instant.parse(text);
        }

        Map<String, String> sm(String name) {
            if (request.get(name) == null) return null;
            Map<String, String> out = new LinkedHashMap<>();
            as(Map.class, request.get(name)).forEach((k, v) -> out.put((String) k, as(String.class, v)));
            return out;
        }

        Map<String, Number> nm(String name) {
            if (request.get(name) == null) return null;
            Map<String, Number> out = new LinkedHashMap<>();
            as(Map.class, request.get(name)).forEach((k, v) -> out.put((String) k, as(Number.class, v)));
            return out;
        }

        Map<String, Long> lm(String name) {
            if (request.get(name) == null) return null;
            Map<String, Long> out = new LinkedHashMap<>();
            as(Map.class, request.get(name)).forEach((k, v) -> out.put((String) k, whole(v)));
            return out;
        }

        AgentIdentity signer(String name) {
            String key = Multikey.encodeEd25519Public(Base64.getDecoder().decode(KEY.publicKeyB64()));
            return AgentIdentity.fromBackend(need(s(name)), key, KEY::signBytes);
        }
    }

    private static String text(CensusAnswer got) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> census = got.census() == null ? null : got.census().toMap();
        if (census != null) census.put("commitment", JsonReader.objectStrict(got.census().commitmentJson()));
        out.put("census", census);
        out.put("reasons", got.reasons());
        return GuardNative.write(out);
    }

    private static Supplier<Object> wrapper(String rule, Case c) {
        switch (rule) {
            case "pacing.census.buildCensus":
                return () -> text(Pacing.buildCensus(c.s("operator"), c.l("enrollments"), c.sm("publicKeys"),
                        c.proofs()));
            case "pacing.census.chainCensus": {
                Census prior = new Census(GuardNative.object(c.request.get("prior")));
                return () -> text(Pacing.chainCensus(prior, c.s("period"), c.l("enrollments"), c.l("decommissions"),
                        c.l("priorEnrollments"), c.sm("publicKeys"), c.proofs()));
            }
            case "pacing.pace.verifyEpoch":
                return () -> Pacing.verifyEpoch(c.j("record"), c.l("endorsements"), c.policy(),
                        c.sm("holderPublicKeys"), c.proofs());
            case "pacing.loadAuth.checkLoad": {
                Map<String, byte[]> tensors = new LinkedHashMap<>();
                for (Object tensor : c.list("tensors")) {
                    Map<String, Object> each = GuardNative.object(tensor);
                    tensors.put((String) each.get("name"), Base64.getDecoder().decode((String) each.get("bytes")));
                }
                return () -> {
                    LoadAuth.LoadDecision got = LoadAuth.checkLoad(new LoadAuth.Load(c.j("record"),
                            c.l("endorsements"), c.policy(), c.sm("holderPublicKeys"), tensors,
                            c.s("deploymentClass")).at(c.t("at")).postQuantumJson(c.proofs()));
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("admitted", got.admitted());
                    out.put("envelope", read(got.envelope()));
                    out.put("reasons", got.reasons());
                    out.put("standing", got.standing());
                    return GuardNative.write(out);
                };
            }
            case "pacing.ordering.headFailure": {
                var a0 = c.j("log");
                return () -> PacingOrdering.logHeadFailure(a0);
            }
            case "pacing.ordering.currentSize": {
                var a0 = c.j("log");
                return () -> PacingOrdering.logCurrentSize(a0);
            }
            case "pacing.ordering.verifiedHead": {
                var a0 = c.j("log");
                var a1 = c.j("treeHead");
                return () -> PacingOrdering.verifiedLogHead(a0, a1);
            }
            case "pacing.ordering.consistentWithHead": {
                var a0 = c.j("log");
                var a1 = c.j("treeHead");
                var a2 = c.j("proof");
                return () -> PacingOrdering.consistentWithLogHead(a0, a1, a2);
            }
            case "pacing.ordering.logEvidence": {
                var a0 = c.sl("logDigests");
                var a1 = c.need(c.i("index"));
                var a2 = c.j("treeHead");
                var o = new PacingOrdering.LogEvidenceOptions();
                if (c.has("trustedHead")) o.trustedHead(c.j("trustedHead"));
                if (c.has("entry")) o.entry(c.j("entry"));
                return () -> PacingOrdering.logEvidence(a0, a1, a2, o);
            }
            case "pacing.ordering.scanEvidence": {
                var a0 = c.sl("logDigests");
                var a1 = c.l("entries");
                var a2 = c.j("treeHead");
                var o = new PacingOrdering.ScanEvidenceOptions();
                if (c.has("trustedHead")) o.trustedHead(c.j("trustedHead"));
                if (c.has("everyIndex")) o.everyIndex(c.need(c.b("everyIndex")));
                return () -> PacingOrdering.scanEvidence(a0, a1, a2, o);
            }
            case "pacing.ordering.asRecord": {
                var a0 = c.j("entry");
                return () -> PacingOrdering.recordFromEntry(a0);
            }
            case "pacing.ordering.isOpaque": {
                var a0 = c.j("entry");
                return () -> PacingOrdering.isOpaqueEntry(a0);
            }
            case "pacing.ordering.signedForm": {
                var a0 = c.j("record");
                return () -> PacingOrdering.signedForm(a0);
            }
            case "pacing.ordering.positionKey": {
                var a0 = c.j("record");
                return () -> PacingOrdering.positionKey(a0);
            }
            case "pacing.ordering.contentKey": {
                var a0 = c.j("record");
                return () -> PacingOrdering.contentKey(a0);
            }
            case "pacing.ordering.provenPositions": {
                var a0 = c.j("log");
                var a1 = c.j("entry");
                var a2 = c.j("evidence");
                return () -> PacingOrdering.provenPositions(a0, a1, a2);
            }
            case "pacing.ordering.provePosition": {
                var a0 = c.j("log");
                var a1 = c.j("record");
                var a2 = c.j("evidence");
                return () -> PacingOrdering.provePosition(a0, a1, a2);
            }
            case "pacing.ordering.readLog": {
                var a0 = c.j("log");
                var o = new PacingOrdering.ReadLogOptions();
                if (c.has("entries")) o.entries(c.j("entries"));
                if (c.has("digestEntries")) o.digestEntries(c.il("digestEntries"));
                return () -> PacingOrdering.readLog(a0, o);
            }
            case "pacing.ordering.assertedIndex": {
                var a0 = c.j("subject");
                var o = new PacingOrdering.AssertedIndexOptions();
                if (c.has("field")) o.field(c.s("field"));
                return () -> PacingOrdering.assertedIndex(a0, o);
            }
            case "pacing.ordering.claimedIndexConflicts": {
                var a0 = c.j("subject");
                var a1 = c.need(c.i("proven"));
                var o = new PacingOrdering.ClaimedIndexConflictsOptions();
                if (c.has("field")) o.field(c.s("field"));
                return () -> PacingOrdering.claimedIndexConflicts(a0, a1, o);
            }
            case "pacing.ordering.evidenceFor": {
                var a0 = c.j("evidence");
                var a1 = c.j("record");
                return () -> PacingOrdering.evidenceFor(a0, a1);
            }
            case "pacing.recursion.authorshipCredential": {
                AgentIdentity signer = c.signer("author");
                var a0 = c.s("artifactDigest");
                var a1 = c.s("authorClass");
                var o = new PacingRecursion.AuthorshipCredentialOptions();
                if (c.has("custodyClass")) o.custodyClass(c.s("custodyClass"));
                if (c.has("authorizedBy")) o.authorizedBy(c.s("authorizedBy"));
                if (c.has("derivedFrom")) o.derivedFrom(c.sl("derivedFrom"));
                if (c.has("artifactClass")) o.artifactClass(c.s("artifactClass"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingRecursion.authorshipCredential(signer, a0, a1, o);
            }
            case "pacing.recursion.humanReview": {
                AgentIdentity signer = c.signer("reviewer");
                var a0 = c.s("artifactDigest");
                var o = new PacingRecursion.HumanReviewOptions();
                if (c.has("custodyClass")) o.custodyClass(c.s("custodyClass"));
                if (c.has("statement")) o.statement(c.s("statement"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingRecursion.humanReview(signer, a0, o);
            }
            case "pacing.recursion.distances": {
                var a0 = c.l("graph");
                var a1 = c.sl("artifacts");
                return () -> PacingRecursion.humanDistances(a0, a1, c.proofs());
            }
            case "pacing.recursion.stepCredential": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.s("stepId");
                var a1 = c.sl("inputs");
                var a2 = c.l("graph");
                var a3 = c.need(c.i("bound"));
                var o = new PacingRecursion.PipelineStepCredentialOptions();
                if (c.has("classBounds")) o.classBounds(c.nm("classBounds"));
                if (c.has("policyReference")) o.policyReference(c.s("policyReference"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRecursion.pipelineStepCredential(signer, a0, a1, a2, a3, o);
            }
            case "pacing.recursion.checkStep": {
                var a0 = c.j("step");
                var a1 = c.s("operatorPublicKey");
                var a2 = c.l("graph");
                var o = new PacingRecursion.CheckPipelineStepOptions();
                if (c.has("bound")) o.bound(c.need(c.i("bound")));
                if (c.has("classBounds")) o.classBounds(c.nm("classBounds"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRecursion.checkPipelineStep(a0, a1, a2, o);
            }
            case "pacing.fuse.requiredSteps": {
                var a0 = c.n("increment");
                var o = new PacingFuse.RequiredDelayStepsOptions();
                if (c.has("parameters")) o.parameters(c.j("parameters"));
                return () -> PacingFuse.requiredDelaySteps(a0, o);
            }
            case "pacing.fuse.deriveSeed": {
                var a0 = c.s("logRoot");
                var a1 = c.s("registrationDigest");
                return () -> PacingFuse.deriveDelaySeed(a0, a1);
            }
            case "pacing.fuse.evaluate": {
                var a0 = c.s("seed");
                var a1 = c.need(c.i("steps"));
                var o = new PacingFuse.EvaluateDelayOptions();
                if (c.has("checkpointInterval")) o.checkpointInterval(c.need(c.i("checkpointInterval")));
                return () -> PacingFuse.evaluateDelay(a0, a1, o);
            }
            case "pacing.fuse.verify": {
                var a0 = c.s("seed");
                var a1 = c.need(c.i("steps"));
                var a2 = c.j("proof");
                return () -> PacingFuse.verifyDelay(a0, a1, a2);
            }
            case "pacing.fuse.advancementCredential": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.s("stepId");
                var a1 = c.n("increment");
                var a2 = c.n("referencePoint");
                var a3 = c.n("measurement");
                var a4 = c.s("logRoot");
                var a5 = c.s("registrationDigest");
                var o = new PacingFuse.AdvancementCredentialOptions();
                if (c.has("parameters")) o.parameters(c.j("parameters"));
                if (c.has("checkpointInterval")) o.checkpointInterval(c.need(c.i("checkpointInterval")));
                if (c.has("deploymentClass")) o.deploymentClass(c.s("deploymentClass"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingFuse.advancementCredential(signer, a0, a1, a2, a3, a4, a5, o);
            }
            case "pacing.fuse.checkAdvancement": {
                var a0 = c.j("credential");
                var a1 = c.s("operatorPublicKey");
                var a2 = c.s("logRoot");
                var a3 = c.s("registrationDigest");
                var o = new PacingFuse.CheckAdvancementOptions();
                if (c.has("parameters")) o.parameters(c.j("parameters"));
                if (c.has("expectedIncrement")) o.expectedIncrement(c.n("expectedIncrement"));
                if (c.has("maxCheckpointInterval")) o.maxCheckpointInterval(c.n("maxCheckpointInterval"));
                o.postQuantumJson(c.proofs());
                return () -> PacingFuse.checkAdvancement(a0, a1, a2, a3, o);
            }
            case "pacing.fuse.stageUnlock": {
                var a0 = c.n("cumulativeSteps");
                var a1 = c.l("stages");
                return () -> PacingFuse.stageUnlock(a0, a1);
            }
            case "pacing.dissent.concernObject": {
                var a0 = c.s("subjectDescriptor");
                var a1 = c.s("statement");
                var o = new PacingDissent.ConcernObjectOptions();
                if (c.has("evidenceAnchors")) o.evidenceAnchors(c.j("evidenceAnchors"));
                if (c.has("releaseConditions")) o.releaseConditions(c.sl("releaseConditions"));
                if (c.has("timeLock")) o.timeLock(c.t("timeLock"));
                if (c.has("corroborationThreshold")) o.corroborationThreshold(c.need(c.i("corroborationThreshold")));
                if (c.has("maxGapSeconds")) o.maxGapSeconds(c.need(c.i("maxGapSeconds")));
                return () -> PacingDissent.concernObject(a0, a1, o);
            }
            case "pacing.dissent.subjectTag": {
                var a0 = c.s("subjectDescriptor");
                var a1 = c.s("registrySalt");
                return () -> PacingDissent.subjectTag(a0, a1);
            }
            case "pacing.dissent.sealConcern": {
                var a0 = c.j("concern");
                var a1 = c.s("escrowPublicKey");
                return () -> PacingDissent.sealConcern(a0, a1);
            }
            case "pacing.dissent.unsealConcern": {
                var a0 = c.j("sealed");
                var a1 = c.s("escrowPrivateKey");
                return () -> PacingDissent.unsealConcern(a0, a1);
            }
            case "pacing.dissent.escrowKeypair": {
                return () -> PacingDissent.escrowKeypair();
            }
            case "pacing.dissent.registerConcern": {
                var a0 = c.j("concern");
                var a1 = c.s("escrowPublicKey");
                var a2 = c.s("registrySalt");
                var o = new PacingDissent.RegisterConcernOptions();
                if (c.has("blinding")) o.blinding(c.s("blinding"));
                return () -> PacingDissent.registerConcern(a0, a1, a2, o);
            }
            case "pacing.dissent.corroborationCount": {
                var a0 = c.l("entries");
                var a1 = c.s("tag");
                var o = new PacingDissent.CorroborationCountOptions();
                if (c.has("authors")) o.authors(c.sm("authors"));
                return () -> PacingDissent.corroborationCount(a0, a1, o);
            }
            case "pacing.dissent.livenessChain": {
                var o = new PacingDissent.LivenessChainOptions();
                if (c.has("commitment")) o.commitment(c.s("commitment"));
                if (c.has("lastSeen")) o.lastSeen(c.t("lastSeen"));
                if (c.has("now")) o.now(c.t("now"));
                return () -> PacingDissent.livenessChain(o);
            }
            case "pacing.dissent.pulse": {
                var a0 = c.j("chain");
                var a1 = c.s("secret");
                var a2 = c.s("nextSecret");
                var o = new PacingDissent.PulseLivenessChainOptions();
                if (c.has("atTime")) o.atTime(c.t("atTime"));
                if (c.has("now")) o.now(c.t("now"));
                return () -> PacingDissent.pulseLivenessChain(a0, a1, a2, o);
            }
            case "pacing.dissent.lapsed": {
                var a0 = c.j("chain");
                var a1 = c.need(c.i("maxGapSeconds"));
                var at = c.t("atTime");
                return () -> PacingDissent.livenessLapsed(a0, a1, at);
            }
            case "pacing.dissent.evaluateRelease": {
                var a0 = c.j("concern");
                var o = new PacingDissent.EvaluateConcernReleaseOptions();
                if (c.has("authorReleased")) o.authorReleased(c.need(c.b("authorReleased")));
                if (c.has("escrowQuorumReleased")) o.escrowQuorumReleased(c.need(c.b("escrowQuorumReleased")));
                if (c.has("registryEntries")) o.registryEntries(c.l("registryEntries"));
                if (c.has("tag")) o.tag(c.s("tag"));
                if (c.has("liveness")) o.liveness(c.j("liveness"));
                if (c.has("maxGapSeconds")) o.maxGapSeconds(c.need(c.i("maxGapSeconds")));
                if (c.has("atTime")) o.atTime(c.t("atTime"));
                if (c.has("registryAuthors")) o.registryAuthors(c.sm("registryAuthors"));
                return () -> PacingDissent.evaluateConcernRelease(a0, o);
            }
            case "pacing.dissent.verifyRelease": {
                var a0 = c.j("revealedConcern");
                var a1 = c.s("blinding");
                var a2 = c.j("registrationEntry");
                return () -> PacingDissent.verifyConcernRelease(a0, a1, a2);
            }
            case "pacing.prereg.configurationDigest": {
                var a0 = c.j("configuration");
                return () -> PacingPrereg.configurationDigest(a0);
            }
            case "pacing.prereg.evaluationPlanDigest": {
                var a0 = c.j("evaluationPlan");
                return () -> PacingPrereg.evaluationPlanDigest(a0);
            }
            case "pacing.prereg.registrationDigest": {
                var a0 = c.j("registration");
                return () -> PacingPrereg.stepRegistrationDigest(a0);
            }
            case "pacing.prereg.registerStep": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.s("stepId");
                var a1 = c.j("configuration");
                var a2 = c.j("evaluationPlan");
                var a3 = c.need(c.i("minSeconds"));
                var a4 = c.sl("objectionAuthorities");
                var o = new PacingPrereg.RegisterStepOptions();
                if (c.has("opensAt")) o.opensAt(c.t("opensAt"));
                if (c.has("supersedes")) o.supersedes(c.s("supersedes"));
                if (c.has("logReference")) o.logReference(c.j("logReference"));
                return () -> PacingPrereg.registerStep(signer, a0, a1, a2, a3, a4, o);
            }
            case "pacing.prereg.objectToStep": {
                AgentIdentity signer = c.signer("objector");
                var a0 = c.j("registration");
                var a1 = c.s("reasonCode");
                var o = new PacingPrereg.ObjectToStepOptions();
                if (c.has("statement")) o.statement(c.s("statement"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingPrereg.objectToStep(signer, a0, a1, o);
            }
            case "pacing.prereg.issueExecution": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.j("registration");
                var o = new PacingPrereg.IssueExecutionOptions();
                if (c.has("logIndex")) o.logIndex(c.need(c.i("logIndex")));
                if (c.has("logTreeSize")) o.logTreeSize(c.n("logTreeSize"));
                if (c.has("inclusionProof")) o.inclusionProof(c.sl("inclusionProof"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingPrereg.issueExecution(signer, a0, o);
            }
            case "pacing.prereg.windowClosesAt": {
                var a0 = c.j("registration");
                return () -> PacingPrereg.objectionWindowClosesAt(a0);
            }
            case "pacing.prereg.decideAdmission": {
                var a0 = c.j("execution");
                var a1 = c.j("registration");
                var a2 = c.j("submittedConfiguration");
                var a3 = c.s("operatorPublicKey");
                var o = new PacingPrereg.DecideStepAdmissionOptions();
                if (c.has("objections")) o.objections(c.l("objections"));
                if (c.has("objectionPublicKeys")) o.objectionPublicKeys(c.sm("objectionPublicKeys"));
                if (c.has("now")) o.now(c.t("now"));
                if (c.has("supersededBy")) o.supersededBy(c.s("supersededBy"));
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("registrationEvidence")) o.registrationEvidence(c.j("registrationEvidence"));
                if (c.has("firstSeen")) o.firstSeen(c.t("firstSeen"));
                if (c.has("minWindowSeconds")) o.minWindowSeconds(c.need(c.i("minWindowSeconds")));
                if (c.has("allowAssertedOrdering")) o.allowAssertedOrdering(c.need(c.b("allowAssertedOrdering")));
                o.postQuantumJson(c.proofs());
                return () -> PacingPrereg.decideStepAdmission(a0, a1, a2, a3, o);
            }
            case "pacing.prereg.publishResults": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.j("registration");
                var a1 = c.j("results");
                var at = c.t("validFrom");
                return () -> PacingPrereg.publishStepResults(signer, a0, a1, at);
            }
            case "pacing.prereg.checkResults": {
                var a0 = c.j("results");
                var a1 = c.j("registration");
                var a2 = c.s("operatorPublicKey");
                return () -> PacingPrereg.checkStepResults(a0, a1, a2, c.proofs());
            }
            case "pacing.redline.threshold": {
                var a0 = c.j("threshold");
                return () -> PacingRedline.redlineThreshold(a0);
            }
            case "pacing.redline.thresholdFromDict": {
                var a0 = c.j("value");
                return () -> PacingRedline.redlineThresholdFromValue(a0);
            }
            case "pacing.redline.crossed": {
                var a0 = c.j("threshold");
                var a1 = c.n("measured");
                return () -> PacingRedline.thresholdCrossed(a0, a1);
            }
            case "pacing.redline.commitPolicy": {
                var a0 = c.l("thresholds");
                var o = new PacingRedline.CommitRedlinePolicyOptions();
                if (c.has("blindings")) o.blindings(c.sm("blindings"));
                return () -> PacingRedline.commitRedlinePolicy(a0, o);
            }
            case "pacing.redline.policyRoot": {
                var a0 = c.j("policy");
                return () -> PacingRedline.redlinePolicyRoot(a0);
            }
            case "pacing.redline.openThreshold": {
                var a0 = c.j("policy");
                var a1 = c.s("name");
                return () -> PacingRedline.openThreshold(a0, a1);
            }
            case "pacing.redline.verifyOpen": {
                var a0 = c.j("reveal");
                var a1 = c.j("policy");
                var a2 = c.s("operatorPublicKey");
                return () -> PacingRedline.verifyOpenedThreshold(a0, a1, a2, c.proofs());
            }
            case "pacing.redline.publishPolicy": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.j("policy");
                var o = new PacingRedline.PublishRedlinePolicyOptions();
                if (c.has("logIndex")) o.logIndex(c.need(c.i("logIndex")));
                if (c.has("supersedes")) o.supersedes(c.s("supersedes"));
                if (c.has("supersedesIndex")) o.supersedesIndex(c.need(c.i("supersedesIndex")));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingRedline.publishRedlinePolicy(signer, a0, o);
            }
            case "pacing.redline.measurementRecord": {
                AgentIdentity signer = c.signer("evaluator");
                var a0 = c.s("measurement");
                var a1 = c.n("value");
                var a2 = c.s("subjectOfMeasurement");
                var o = new PacingRedline.MeasurementRecordOptions();
                if (c.has("logIndex")) o.logIndex(c.need(c.i("logIndex")));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingRedline.measurementRecord(signer, a0, a1, a2, o);
            }
            case "pacing.redline.checkOrdering": {
                var a0 = c.j("policy");
                var a1 = c.j("measurement");
                var a2 = c.s("operatorPublicKey");
                var a3 = c.s("evaluatorPublicKey");
                var o = new PacingRedline.CheckRedlineOrderingOptions();
                if (c.has("operatorPublicKeys")) o.operatorPublicKeys(c.sln("operatorPublicKeys"));
                if (c.has("operatorDid")) o.operatorDid(c.s("operatorDid"));
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("logEntries")) o.logEntries(c.l("logEntries"));
                if (c.has("digestEntries")) o.digestEntries(c.il("digestEntries"));
                if (c.has("policyHistory")) o.policyHistory(c.l("policyHistory"));
                if (c.has("allowAssertedOrdering")) o.allowAssertedOrdering(c.need(c.b("allowAssertedOrdering")));
                o.postQuantumJson(c.proofs());
                return () -> PacingRedline.checkRedlineOrdering(a0, a1, a2, a3, o);
            }
            case "pacing.redline.verifyAmendmentChain": {
                var a0 = c.l("credentials");
                var a1 = c.s("operatorPublicKey");
                var o = new PacingRedline.VerifyPolicyAmendmentsOptions();
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("evidence")) o.evidence(c.j("evidence"));
                if (c.has("allowAssertedOrdering")) o.allowAssertedOrdering(c.need(c.b("allowAssertedOrdering")));
                o.postQuantumJson(c.proofs());
                return () -> PacingRedline.verifyPolicyAmendments(a0, a1, o);
            }
            case "pacing.disclosure.openRound": {
                AgentIdentity signer = c.signer("convenor");
                var a0 = c.s("roundId");
                var a1 = c.sl("participants");
                var a2 = c.j("schema");
                var a3 = c.need(c.i("closingIndex"));
                var a4 = c.need(c.i("revealIndex"));
                var a5 = c.s("predicate");
                var o = new PacingDisclosure.OpenDisclosureRoundOptions();
                if (c.has("mode")) o.mode(c.s("mode"));
                if (c.has("referenceValue")) o.referenceValue(c.n("referenceValue"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingDisclosure.openDisclosureRound(signer, a0, a1, a2, a3, a4, a5, o);
            }
            case "pacing.disclosure.descriptorDigest": {
                var a0 = c.j("descriptor");
                return () -> PacingDisclosure.descriptorDigest(a0);
            }
            case "pacing.disclosure.commitmentPayload": {
                var a0 = c.s("round");
                var a1 = c.s("participant");
                var a2 = c.s("descriptor");
                var a3 = c.n("value");
                return () -> PacingDisclosure.measurementCommitmentPayload(a0, a1, a2, a3);
            }
            case "pacing.disclosure.commitMeasurement": {
                AgentIdentity signer = c.signer("participant");
                var a0 = c.j("descriptor");
                var a1 = c.n("value");
                var a2 = c.s("blinding");
                var o = new PacingDisclosure.CommitMeasurementOptions();
                if (c.has("logIndex")) o.logIndex(c.need(c.i("logIndex")));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingDisclosure.commitMeasurement(signer, a0, a1, a2, o);
            }
            case "pacing.disclosure.revealMeasurement": {
                AgentIdentity signer = c.signer("participant");
                var a0 = c.j("descriptor");
                var a1 = c.n("value");
                var a2 = c.s("blinding");
                var o = new PacingDisclosure.RevealMeasurementOptions();
                if (c.has("logIndex")) o.logIndex(c.need(c.i("logIndex")));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingDisclosure.revealMeasurement(signer, a0, a1, a2, o);
            }
            case "pacing.disclosure.isClosed": {
                var a0 = c.j("descriptor");
                var a1 = c.need(c.i("logSize"));
                return () -> PacingDisclosure.disclosureRoundClosed(a0, a1);
            }
            case "pacing.disclosure.collectRound": {
                var a0 = c.j("descriptor");
                var a1 = c.l("commitments");
                var a2 = c.l("reveals");
                var a3 = c.sm("participantPublicKeys");
                var a4 = c.s("convenorPublicKey");
                var o = new PacingDisclosure.CollectDisclosureRoundOptions();
                if (c.has("logSize")) o.logSize(c.need(c.i("logSize")));
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("evidence")) o.evidence(c.j("evidence"));
                if (c.has("allowAssertedOrdering")) o.allowAssertedOrdering(c.need(c.b("allowAssertedOrdering")));
                o.postQuantumJson(c.proofs());
                return () -> PacingDisclosure.collectDisclosureRound(a0, a1, a2, a3, a4, o);
            }
            case "pacing.disclosure.closureRecord": {
                AgentIdentity signer = c.signer("signer");
                var a0 = c.j("descriptor");
                var a1 = c.j("state");
                var a2 = c.need(c.i("logSize"));
                var at = c.t("validFrom");
                return () -> PacingDisclosure.disclosureClosureRecord(signer, a0, a1, a2, at);
            }
            case "pacing.disclosure.evaluatePredicate": {
                var a0 = c.j("descriptor");
                var a1 = c.j("state");
                var o = new PacingDisclosure.EvaluateDisclosurePredicateOptions();
                if (c.has("threshold")) o.threshold(c.n("threshold"));
                return () -> PacingDisclosure.evaluateDisclosurePredicate(a0, a1, o);
            }
            case "pacing.disclosure.absoluteFromOrdinal": {
                var a0 = c.j("descriptor");
                var a1 = c.n("difference");
                return () -> PacingDisclosure.absoluteFromOrdinal(a0, a1);
            }
            case "pacing.oversight.receiptKey": {
                var a0 = c.s("performer");
                var a1 = c.s("nonce");
                return () -> PacingOversight.oversightReceiptKey(a0, a1);
            }
            case "pacing.oversight.oversightReceipt": {
                AgentIdentity signer = c.signer("performer");
                var a0 = c.s("workClass");
                var a1 = c.n("measure");
                var a2 = c.s("period");
                var a3 = c.sl("artifactDigests");
                var a4 = c.s("nonce");
                var o = new PacingOversight.OversightReceiptOptions();
                if (c.has("independence")) o.independence(c.s("independence"));
                if (c.has("unit")) o.unit(c.s("unit"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingOversight.oversightReceipt(signer, a0, a1, a2, a3, a4, o);
            }
            case "pacing.oversight.register": {
                var a0 = c.s("key");
                var a1 = c.n("measure");
                var o = new PacingOversight.RegisterOversightMeasureOptions();
                if (c.has("ledger")) o.ledger(c.j("ledger"));
                return () -> PacingOversight.registerOversightMeasure(a0, a1, o);
            }
            case "pacing.oversight.available": {
                var a0 = c.s("key");
                var a1 = c.n("measure");
                var o = new PacingOversight.AvailableOversightOptions();
                if (c.has("ledger")) o.ledger(c.j("ledger"));
                return () -> PacingOversight.availableOversight(a0, a1, o);
            }
            case "pacing.oversight.spend": {
                var a0 = c.s("key");
                var a1 = c.n("amount");
                var o = new PacingOversight.SpendOversightOptions();
                if (c.has("ledger")) o.ledger(c.j("ledger"));
                return () -> PacingOversight.spendOversight(a0, a1, o);
            }
            case "pacing.oversight.accumulate": {
                var a0 = c.l("receipts");
                var a1 = c.sl("stepArtifacts");
                var a2 = c.s("period");
                var a3 = c.sm("publicKeys");
                var o = new PacingOversight.AccumulateOversightOptions();
                if (c.has("ledger")) o.ledger(c.j("ledger"));
                if (c.has("classWeights")) o.classWeights(c.nm("classWeights"));
                if (c.has("independenceWeights")) o.independenceWeights(c.nm("independenceWeights"));
                o.postQuantumJson(c.proofs());
                return () -> PacingOversight.accumulateOversight(a0, a1, a2, a3, o);
            }
            case "pacing.oversight.checkRatio": {
                var a0 = c.n("computeMeasure");
                var a1 = c.j("accumulation");
                var a2 = c.n("ratio");
                var o = new PacingOversight.CheckOversightRatioOptions();
                if (c.has("classFloors")) o.classFloors(c.nm("classFloors"));
                return () -> PacingOversight.checkOversightRatio(a0, a1, a2, o);
            }
            case "pacing.oversight.authorizeStep": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.s("stepId");
                var a1 = c.n("computeMeasure");
                var a2 = c.j("accumulation");
                var a3 = c.n("ratio");
                var a4 = c.j("ledger");
                var o = new PacingOversight.AuthorizeOversightStepOptions();
                if (c.has("policyReference")) o.policyReference(c.s("policyReference"));
                if (c.has("classFloors")) o.classFloors(c.nm("classFloors"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingOversight.authorizeOversightStep(signer, a0, a1, a2, a3, a4, o);
            }
            case "pacing.oversight.verifyAuthorization": {
                var a0 = c.j("authorization");
                var a1 = c.s("publicKey");
                var o = new PacingOversight.VerifyOversightAuthorizationOptions();
                if (c.has("expectedRatio")) o.expectedRatio(c.n("expectedRatio"));
                if (c.has("expectedStep")) o.expectedStep(c.s("expectedStep"));
                o.postQuantumJson(c.proofs());
                return () -> PacingOversight.verifyOversightAuthorization(a0, a1, o);
            }
            case "pacing.oversight.receiptNonces": {
                var a0 = c.l("receipts");
                return () -> PacingOversight.receiptNonces(a0);
            }
            case "pacing.custody.computeMandate": {
                AgentIdentity signer = c.signer("issuer");
                var a0 = c.s("operator");
                var a1 = c.s("period");
                var a2 = c.need(c.i("envelope"));
                var o = new PacingCustody.ComputeMandateOptions();
                if (c.has("perWorkloadCeiling")) o.perWorkloadCeiling(c.need(c.i("perWorkloadCeiling")));
                if (c.has("providerEnvelopes")) o.providerEnvelopes(c.lm("providerEnvelopes"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingCustody.computeMandate(signer, a0, a1, a2, o);
            }
            case "pacing.custody.mandateId": {
                var a0 = c.j("mandate");
                return () -> PacingCustody.mandateId(a0);
            }
            case "pacing.custody.allocationReceipt": {
                AgentIdentity signer = c.signer("signerDid");
                var a0 = c.j("mandate");
                var a1 = c.s("workloadId");
                var a2 = c.s("period");
                var a3 = c.need(c.i("magnitude"));
                var o = new PacingCustody.AllocationReceiptOptions();
                if (c.has("magnitudeCommitment")) o.magnitudeCommitment(c.s("magnitudeCommitment"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingCustody.allocationReceipt(signer, a0, a1, a2, a3, o);
            }
            case "pacing.custody.admissionLimit": {
                var a0 = c.j("mandate");
                var a1 = c.s("mandatePublicKey");
                var a2 = c.s("providerDid");
                var o = new PacingCustody.AdmissionLimitOptions();
                if (c.has("tally")) o.tally(c.need(c.i("tally")));
                if (c.has("admitted")) o.admitted(c.lm("admitted"));
                o.postQuantumJson(c.proofs());
                return () -> PacingCustody.admissionLimit(a0, a1, a2, o);
            }
            case "pacing.custody.admit": {
                AgentIdentity signer = c.signer("signerDid");
                var a0 = c.j("mandate");
                var a1 = c.s("mandatePublicKey");
                var a2 = c.s("providerDid");
                var a3 = c.s("workloadId");
                var a4 = c.s("period");
                var a5 = c.need(c.i("magnitude"));
                var o = new PacingCustody.AdmitWorkloadOptions();
                if (c.has("tally")) o.tally(c.need(c.i("tally")));
                if (c.has("admitted")) o.admitted(c.lm("admitted"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                o.postQuantumJson(c.proofs());
                return () -> PacingCustody.admitWorkload(signer, a0, a1, a2, a3, a4, a5, o);
            }
            case "pacing.custody.declaredLedger": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.s("period");
                var a1 = c.l("entries");
                var o = new PacingCustody.DeclaredComputeLedgerOptions();
                if (c.has("mandate")) o.mandate(c.j("mandate"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingCustody.declaredComputeLedger(signer, a0, a1, o);
            }
            case "pacing.custody.reconcile": {
                var a0 = c.j("ledger");
                var a1 = c.l("receipts");
                var a2 = c.s("operatorPublicKey");
                var a3 = c.sm("providerPublicKeys");
                var o = new PacingCustody.ReconcileComputeOptions();
                if (c.has("mandate")) o.mandate(c.j("mandate"));
                if (c.has("mandatePublicKey")) o.mandatePublicKey(c.s("mandatePublicKey"));
                if (c.has("tolerance")) o.tolerance(c.need(c.i("tolerance")));
                o.postQuantumJson(c.proofs());
                return () -> PacingCustody.reconcileCompute(a0, a1, a2, a3, o);
            }
            case "pacing.custody.providerAggregate": {
                AgentIdentity signer = c.signer("signerDid");
                var a0 = c.s("counterparty");
                var a1 = c.s("period");
                var a2 = c.need(c.i("totalMagnitude"));
                var o = new PacingCustody.ProviderAggregateOptions();
                if (c.has("workloadCount")) o.workloadCount(c.need(c.i("workloadCount")));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingCustody.providerAggregate(signer, a0, a1, a2, o);
            }
            case "pacing.restraint.workloadCommitment": {
                var a0 = c.s("workloadId");
                var a1 = c.s("salt");
                return () -> PacingRestraint.workloadCommitment(a0, a1);
            }
            case "pacing.restraint.workRecord": {
                AgentIdentity signer = c.signer("device");
                var a0 = c.s("censusCommitment");
                var a1 = c.s("period");
                var a2 = c.s("workload");
                var a3 = c.need(c.i("magnitude"));
                var o = new PacingRestraint.WorkRecordOptions();
                if (c.has("blinding")) o.blinding(c.s("blinding"));
                if (c.has("chainCommitment")) o.chainCommitment(c.s("chainCommitment"));
                if (c.has("chainReveal")) o.chainReveal(c.s("chainReveal"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                return () -> PacingRestraint.workRecord(signer, a0, a1, a2, a3, o);
            }
            case "pacing.restraint.periodAccounting": {
                var a0 = c.j("census");
                var a1 = c.s("period");
                var o = new PacingRestraint.PeriodAccountingOptions();
                if (c.has("records")) o.records(c.l("records"));
                if (c.has("absences")) o.absences(c.l("absences"));
                if (c.has("priorCommitments")) o.priorCommitments(c.sm("priorCommitments"));
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("logEntries")) o.logEntries(c.l("logEntries"));
                if (c.has("digestEntries")) o.digestEntries(c.il("digestEntries"));
                if (c.has("devicePublicKeys")) o.devicePublicKeys(c.sm("devicePublicKeys"));
                if (c.has("operatorPublicKey")) o.operatorPublicKey(c.s("operatorPublicKey"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRestraint.periodAccounting(a0, a1, o);
            }
            case "pacing.restraint.newSampleSeed": {
                return () -> PacingRestraint.newSampleSeed();
            }
            case "pacing.restraint.seedDigest": {
                var a0 = c.s("seed");
                return () -> PacingRestraint.sampleSeedDigest(a0);
            }
            case "pacing.restraint.seedCommitment": {
                var a0 = c.s("seed");
                var a1 = c.s("period");
                return () -> PacingRestraint.sampleSeedCommitment(a0, a1);
            }
            case "pacing.restraint.seedReveal": {
                var a0 = c.s("seed");
                var a1 = c.s("period");
                var o = new PacingRestraint.SampleSeedRevealOptions();
                if (c.has("accounting")) o.accounting(c.j("accounting"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRestraint.sampleSeedReveal(a0, a1, o);
            }
            case "pacing.restraint.sampleSeedFor": {
                var a0 = c.s("verifierSeed");
                var a1 = c.s("period");
                var a2 = c.s("periodRoot");
                return () -> PacingRestraint.sampleSeedFor(a0, a1, a2);
            }
            case "pacing.restraint.sampleWorkloads": {
                var a0 = c.s("seedRoot");
                var a1 = c.sl("handles");
                var a2 = c.need(c.i("sampleSize"));
                return () -> PacingRestraint.sampleWorkloads(a0, a1, a2);
            }
            case "pacing.restraint.requiredSampleSize": {
                var a0 = c.need(c.i("workloadCount"));
                var o = new PacingRestraint.RequiredSampleSizeOptions();
                if (c.has("policy")) o.policy(c.j("policy"));
                return () -> PacingRestraint.requiredSampleSize(a0, o);
            }
            case "pacing.restraint.buildOpenings": {
                var a0 = c.j("accounting");
                var a1 = c.j("perRecord");
                return () -> PacingRestraint.buildRestraintOpenings(a0, a1, c.proofs());
            }
            case "pacing.restraint.attestRestraint": {
                AgentIdentity signer = c.signer("operator");
                var a0 = c.j("accounting");
                var a1 = c.need(c.i("ceiling"));
                var a2 = c.need(c.i("quota"));
                var o = new PacingRestraint.AttestRestraintOptions();
                if (c.has("mode")) o.mode(c.s("mode"));
                if (c.has("openings")) o.openings(c.l("openings"));
                if (c.has("seedRoot")) o.seedRoot(c.s("seedRoot"));
                if (c.has("sampleSize")) o.sampleSize(c.need(c.i("sampleSize")));
                if (c.has("externalProof")) o.externalProof(c.j("externalProof"));
                if (c.has("totalOpening")) o.totalOpening(c.j("totalOpening"));
                if (c.has("validFrom")) o.validFrom(c.t("validFrom"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRestraint.attestRestraint(signer, a0, a1, a2, o);
            }
            case "pacing.restraint.verifyRestraint": {
                var a0 = c.j("attestation");
                var a1 = c.s("operatorPublicKey");
                var a2 = c.j("accounting");
                var o = new PacingRestraint.VerifyRestraintOptions();
                if (c.has("policy")) o.policy(c.j("policy"));
                if (c.has("sampleSeed")) o.sampleSeed(c.s("sampleSeed"));
                if (c.has("log")) o.log(c.j("log"));
                if (c.has("logEntries")) o.logEntries(c.l("logEntries"));
                if (c.has("digestEntries")) o.digestEntries(c.il("digestEntries"));
                if (c.has("devicePublicKeys")) o.devicePublicKeys(c.sm("devicePublicKeys"));
                if (c.has("proofResults")) o.proofResults(c.j("proofResults"));
                o.postQuantumJson(c.proofs());
                return () -> PacingRestraint.verifyRestraint(a0, a1, a2, o);
            }
            default:
                throw new AssertionError("no wrapper for " + rule);
        }
    }

    /** The value with minus zero written as zero: the two are one number. */
    private static Object plain(Object value) {
        if (value instanceof Double && (Double) value == 0.0) return 0.0;
        if (value instanceof Map) {
            Map<Object, Object> out = new LinkedHashMap<>();
            ((Map<?, ?>) value).forEach((k, v) -> out.put(k, plain(v)));
            return out;
        }
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object item : (List<?>) value) out.add(plain(item));
            return out;
        }
        return value;
    }

    private static Object read(String json) {
        return json == null ? null : JsonReader.objectStrict("{\"v\":" + json + "}").get("v");
    }

    private static Map<String, Object> unsigned(Object credential) {
        Map<String, Object> out = new LinkedHashMap<>(GuardNative.object(credential));
        out.remove("proof");
        out.remove("id");
        return out;
    }

    /** What a sealed concern opens to, and everything that does not depend on the random sealing. */
    private static Map<String, Object> unsealed(Map<String, Object> answer, Object key, Object opens) {
        Map<String, Object> out = new LinkedHashMap<>(answer);
        Object sealed = out.remove("sealed");
        out.remove("entryDigest");
        assertEquals(opens, read(PacingDissent.unsealConcern(GuardNative.write(sealed), (String) key)));
        return out;
    }

    private static Map<String, Object> withoutRandom(Object answer) {
        Map<String, Object> out = new LinkedHashMap<>(GuardNative.object(answer));
        out.remove("sealed");
        out.remove("entryDigest");
        return out;
    }

    private static void same(String rule, Map<String, Object> one, Object got, Object key) {
        String name = rule + ": " + one.get("name");
        Map<String, Object> wanted = GuardNative.object(one.get("answer"));
        String[] kind = ANSWERS.get(rule).split(":");
        switch (kind[0]) {
            case "one": {
                Object value = wanted.get(kind[1]);
                if (kind[2].startsWith("json") || kind[2].equals("list")) {
                    if (one.containsKey("opens")) {
                        assertEquals(one.get("opens"),
                                read(PacingDissent.unsealConcern((String) got, (String) key)), name);
                    } else {
                        assertEquals(plain(value), plain(read((String) got)), name);
                    }
                } else if (kind[2].startsWith("long")) {
                    assertEquals(value == null ? null : ((Number) value).longValue(), got, name);
                } else {
                    assertEquals(value, got, name);
                }
                break;
            }
            case "cred": {
                Map<String, Object> signed = GuardNative.object(read((String) got));
                assertNotNull(signed.get("proof"), name);
                assertEquals(unsigned(wanted.get("credential")), unsigned(signed), name);
                break;
            }
            case "signin": {
                Map<String, Object> answer = new LinkedHashMap<>(GuardNative.object(read((String) got)));
                Map<String, Object> expected = new LinkedHashMap<>(wanted);
                if (expected.get(kind[1]) != null) {
                    assertNotNull(GuardNative.object(answer.get(kind[1])).get("proof"), name);
                    answer.put(kind[1], unsigned(answer.get(kind[1])));
                    expected.put(kind[1], unsigned(expected.get(kind[1])));
                }
                assertEquals(expected, answer, name);
                break;
            }
            default: {
                if (one.containsKey("opens")) {
                    assertEquals(withoutRandom(wanted), unsealed(GuardNative.object(read((String) got)), key,
                            one.get("opens")), name);
                } else {
                    assertEquals(wanted, read((String) got), name);
                }
            }
        }
    }

    @Test
    void everyCaseHoldsAsARawCall() throws IOException {
        for (String part : PARTS) {
            Map<String, Object> file = vector(part);
            for (Object item : LimitRules.array(file.get("cases"))) {
                Map<String, Object> one = GuardNative.object(item);
                Map<String, Object> request = GuardNative.object(one.get("request"));
                String name = request.get("fn") + ": " + one.get("name");
                String text = GuardNative.write(request);
                if (one.containsKey("error")) {
                    assertThrows(Vouch.VouchException.class, () -> LimitRules.askText(text), name);
                } else if (one.containsKey("opens")) {
                    Object key = file.get("escrowPrivateKey");
                    assertEquals(withoutRandom(one.get("answer")),
                            unsealed(LimitRules.askText(text), key, one.get("opens")), name);
                } else {
                    assertEquals(plain(one.get("answer")), plain(LimitRules.askText(text)), name);
                }
            }
        }
    }

    @Test
    void theWrappersGiveTheSharedAnswers() throws IOException {
        int refusals = 0;
        Set<String> called = new LinkedHashSet<>();
        Set<String> inVectors = new LinkedHashSet<>();
        for (String part : PARTS) {
            Map<String, Object> file = vector(part);
            for (Object item : LimitRules.array(file.get("cases"))) {
                Map<String, Object> one = GuardNative.object(item);
                Map<String, Object> request = GuardNative.object(one.get("request"));
                String rule = (String) request.get("fn");
                Supplier<Object> call;
                try {
                    call = wrapper(rule, new Case(request));
                } catch (OtherType other) {
                    continue;
                } catch (RuntimeException unreadable) {
                    // A refused case may hold a value Java's types cannot take,
                    // such as a time with no zone.
                    if (one.containsKey("error")) continue;
                    throw unreadable;
                }
                if (one.containsKey("error")) {
                    // A refusal comes out of the wrapper as an exception, with Python's words.
                    String name = rule + ": " + one.get("name");
                    Vouch.VouchException refused =
                            assertThrows(Vouch.VouchException.class, call::get, name);
                    // true: refused, with no fixed words.
                    String words = one.get("error") instanceof String ? (String) one.get("error") : "";
                    assertTrue(refused.getMessage().contains(words), name + ": " + refused.getMessage());
                    refusals++;
                    continue;
                }
                inVectors.add(rule);
                Object got;
                try {
                    got = call.get();
                } catch (RuntimeException e) {
                    throw new AssertionError(rule + ": " + one.get("name") + ": " + e, e);
                }
                same(rule, one, got, file.get("escrowPrivateKey"));
                called.add(rule);
            }
        }
        assertEquals(inVectors, called);
        assertTrue(refusals > 0, "no refusal was played through a wrapper");
        // Two rules make fresh randomness, so the vectors hold no answer for them.
        Set<String> rest = new LinkedHashSet<>(ANSWERS.keySet());
        rest.removeAll(called);
        assertEquals(Set.of("pacing.dissent.escrowKeypair", "pacing.restraint.newSampleSeed"), rest);
        Map<String, Object> pair = GuardNative.object(read(PacingDissent.escrowKeypair()));
        String sealed = PacingDissent.sealConcern("{\"statement\":\"s\"}", (String) pair.get("publicKey"));
        assertEquals(Map.of("statement", "s"),
                read(PacingDissent.unsealConcern(sealed, (String) pair.get("privateKey"))));
        assertEquals(43, PacingRestraint.newSampleSeed().length());
    }

    @Test
    void aTextThatIsMoreThanOneValueIsRefused() {
        for (String text : List.of("1,\"proven\":2", "{}} ", "")) {
            assertThrows(IllegalArgumentException.class, () -> PacingOrdering.signedForm(text), text);
        }
        assertEquals(32, Base64.getDecoder().decode(Case.KEY.publicKeyB64()).length);
    }
}
