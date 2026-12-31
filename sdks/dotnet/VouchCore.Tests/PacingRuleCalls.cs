// The call of each pacing rule through its public function, for PacingRulesTests.cs.
// `read` reads the request's members as the function's types. A request those types
// cannot hold (a wrong kind of value, say) is left to the plain rule call.
using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

namespace VouchProtocol.Core.Tests;

public partial class PacingRulesTests
{
    private static readonly Dictionary<string, Func<Read, JsonObject?>> Calls = new()
    {
        ["pacing.ordering.headFailure"] = read =>
        {
            var a0 = read.Json("log");
            if (!read.Fits) return null;
            return OfText("reason", Pacing.LogHeadFailure(a0));
        },
        ["pacing.ordering.currentSize"] = read =>
        {
            var a0 = read.Json("log");
            if (!read.Fits) return null;
            return OfWhole("size", Pacing.LogCurrentSize(a0));
        },
        ["pacing.ordering.verifiedHead"] = read =>
        {
            var a0 = read.Json("log");
            var a1 = read.Json("treeHead");
            if (!read.Fits) return null;
            return OfJson("subject", Pacing.VerifiedLogHead(a0, a1));
        },
        ["pacing.ordering.consistentWithHead"] = read =>
        {
            var a0 = read.Json("log");
            var a1 = read.Json("treeHead");
            var a2 = read.Json("proof");
            if (!read.Fits) return null;
            return OfFlag("consistent", Pacing.ConsistentWithLogHead(a0, a1, a2));
        },
        ["pacing.ordering.logEvidence"] = read =>
        {
            var a0 = read.Texts("logDigests");
            var a1 = read.Whole("index");
            var a2 = read.Json("treeHead");
            var a3 = read.MaybeJson("trustedHead");
            var a4 = read.MaybeJson("entry");
            if (!read.Fits) return null;
            return OfJson("evidence", Pacing.LogEvidence(a0, a1, a2, a3, a4));
        },
        ["pacing.ordering.scanEvidence"] = read =>
        {
            var a0 = read.Texts("logDigests");
            var a1 = read.Records("entries");
            var a2 = read.Json("treeHead");
            var a3 = read.MaybeJson("trustedHead");
            var a4 = read.MaybeFlag("everyIndex");
            if (!read.Fits) return null;
            return OfJson("evidence", Pacing.ScanEvidence(a0, a1, a2, a3, a4));
        },
        ["pacing.ordering.asRecord"] = read =>
        {
            var a0 = read.Json("entry");
            if (!read.Fits) return null;
            return OfJson("record", Pacing.RecordFromEntry(a0));
        },
        ["pacing.ordering.isOpaque"] = read =>
        {
            var a0 = read.Json("entry");
            if (!read.Fits) return null;
            return OfFlag("opaque", Pacing.IsOpaqueEntry(a0));
        },
        ["pacing.ordering.signedForm"] = read =>
        {
            var a0 = read.Json("record");
            if (!read.Fits) return null;
            return OfJson("record", Pacing.SignedForm(a0));
        },
        ["pacing.ordering.positionKey"] = read =>
        {
            var a0 = read.Json("record");
            if (!read.Fits) return null;
            return OfText("key", Pacing.PositionKey(a0));
        },
        ["pacing.ordering.contentKey"] = read =>
        {
            var a0 = read.Json("record");
            if (!read.Fits) return null;
            return OfText("key", Pacing.ContentKey(a0));
        },
        ["pacing.ordering.provenPositions"] = read =>
        {
            var a0 = read.Json("log");
            var a1 = read.Json("entry");
            var a2 = read.Json("evidence");
            if (!read.Fits) return null;
            return OfJson("positions", Pacing.ProvenPositions(a0, a1, a2));
        },
        ["pacing.ordering.provePosition"] = read =>
        {
            var a0 = read.Json("log");
            var a1 = read.Json("record");
            var a2 = read.Json("evidence");
            if (!read.Fits) return null;
            return OfJson("position", Pacing.ProvePosition(a0, a1, a2));
        },
        ["pacing.ordering.readLog"] = read =>
        {
            var a0 = read.Json("log");
            var a1 = read.MaybeRecords("entries");
            var a2 = read.MaybeWholes("digestEntries");
            if (!read.Fits) return null;
            return Parsed(Pacing.ReadLog(a0, a1, a2));
        },
        ["pacing.ordering.assertedIndex"] = read =>
        {
            var a0 = read.Json("subject");
            var a1 = read.MaybeText("field");
            if (!read.Fits) return null;
            return OfWhole("index", Pacing.AssertedIndex(a0, a1));
        },
        ["pacing.ordering.claimedIndexConflicts"] = read =>
        {
            var a0 = read.Json("subject");
            var a1 = read.Whole("proven");
            var a2 = read.MaybeText("field");
            if (!read.Fits) return null;
            return OfFlag("conflicts", Pacing.ClaimedIndexConflicts(a0, a1, a2));
        },
        ["pacing.ordering.evidenceFor"] = read =>
        {
            var a0 = read.Json("evidence");
            var a1 = read.Json("record");
            if (!read.Fits) return null;
            return OfJson("evidence", Pacing.EvidenceFor(a0, a1));
        },
        ["pacing.recursion.authorshipCredential"] = read =>
        {
            AgentIdentity? signer = read.Signer("author");
            var a0 = read.Text("artifactDigest");
            var a1 = read.Text("authorClass");
            var a2 = read.MaybeText("custodyClass");
            var a3 = read.MaybeText("authorizedBy");
            var a4 = read.MaybeTexts("derivedFrom");
            var a5 = read.MaybeText("artifactClass");
            var a6 = read.Stamped("validFrom");
            var a7 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.AuthorshipCredential(signer!, a0, a1, a2, a3, a4, a5, a6, a7));
        },
        ["pacing.recursion.humanReview"] = read =>
        {
            AgentIdentity? signer = read.Signer("reviewer");
            var a0 = read.Text("artifactDigest");
            var a1 = read.MaybeText("custodyClass");
            var a2 = read.MaybeText("statement");
            var a3 = read.Stamped("validFrom");
            var a4 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.HumanReview(signer!, a0, a1, a2, a3, a4));
        },
        ["pacing.recursion.distances"] = read =>
        {
            var a0 = read.Records("graph");
            var a1 = read.Texts("artifacts");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.HumanDistances(a0, a1, proofs));
        },
        ["pacing.recursion.stepCredential"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Text("stepId");
            var a1 = read.Texts("inputs");
            var a2 = read.Records("graph");
            var a3 = read.Whole("bound");
            var a4 = read.MaybeJson("classBounds");
            var a5 = read.MaybeText("policyReference");
            var a6 = read.Stamped("validFrom");
            var a7 = read.MaybeText("id");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfRecord(Pacing.PipelineStepCredential(signer!, a0, a1, a2, a3, a4, a5, a6, a7, proofs));
        },
        ["pacing.recursion.checkStep"] = read =>
        {
            var a0 = read.Json("step");
            var a1 = read.Text("operatorPublicKey");
            var a2 = read.Records("graph");
            var a3 = read.MaybeWhole("bound");
            var a4 = read.MaybeJson("classBounds");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.CheckPipelineStep(a0, a1, a2, a3, a4, proofs));
        },
        ["pacing.fuse.requiredSteps"] = read =>
        {
            var a0 = read.Number("increment");
            var a1 = read.MaybeJson("parameters");
            if (!read.Fits) return null;
            return OfWhole("steps", Pacing.RequiredDelaySteps(a0, a1));
        },
        ["pacing.fuse.deriveSeed"] = read =>
        {
            var a0 = read.Text("logRoot");
            var a1 = read.Text("registrationDigest");
            if (!read.Fits) return null;
            return OfText("seed", Pacing.DeriveDelaySeed(a0, a1));
        },
        ["pacing.fuse.evaluate"] = read =>
        {
            var a0 = read.Text("seed");
            var a1 = read.Whole("steps");
            var a2 = read.MaybeWhole("checkpointInterval");
            if (!read.Fits) return null;
            return OfJson("proof", Pacing.EvaluateDelay(a0, a1, a2));
        },
        ["pacing.fuse.verify"] = read =>
        {
            var a0 = read.Text("seed");
            var a1 = read.Whole("steps");
            var a2 = read.Json("proof");
            if (!read.Fits) return null;
            return OfFlag("valid", Pacing.VerifyDelay(a0, a1, a2));
        },
        ["pacing.fuse.advancementCredential"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Text("stepId");
            var a1 = read.Number("increment");
            var a2 = read.Number("referencePoint");
            var a3 = read.Number("measurement");
            var a4 = read.Text("logRoot");
            var a5 = read.Text("registrationDigest");
            var a6 = read.MaybeJson("parameters");
            var a7 = read.MaybeWhole("checkpointInterval");
            var a8 = read.MaybeText("deploymentClass");
            var a9 = read.Stamped("validFrom");
            var a10 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.AdvancementCredential(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10));
        },
        ["pacing.fuse.checkAdvancement"] = read =>
        {
            var a0 = read.Json("credential");
            var a1 = read.Text("operatorPublicKey");
            var a2 = read.Text("logRoot");
            var a3 = read.Text("registrationDigest");
            var a4 = read.MaybeJson("parameters");
            var a5 = read.MaybeNumber("expectedIncrement");
            var a6 = read.MaybeWhole("maxCheckpointInterval");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.CheckAdvancement(a0, a1, a2, a3, a4, a5, a6, proofs));
        },
        ["pacing.fuse.stageUnlock"] = read =>
        {
            var a0 = read.Whole("cumulativeSteps");
            var a1 = read.Records("stages");
            if (!read.Fits) return null;
            return OfTexts("unlocked", Pacing.StageUnlock(a0, a1));
        },
        ["pacing.dissent.concernObject"] = read =>
        {
            var a0 = read.Text("subjectDescriptor");
            var a1 = read.Text("statement");
            var a2 = read.MaybeJson("evidenceAnchors");
            var a3 = read.MaybeJson("releaseConditions");
            var a4 = read.MaybeTime("timeLock");
            var a5 = read.MaybeWhole("corroborationThreshold");
            var a6 = read.MaybeWhole("maxGapSeconds");
            if (!read.Fits) return null;
            return OfJson("concern", Pacing.ConcernObject(a0, a1, a2, a3, a4, a5, a6));
        },
        ["pacing.dissent.subjectTag"] = read =>
        {
            var a0 = read.Text("subjectDescriptor");
            var a1 = read.Text("registrySalt");
            if (!read.Fits) return null;
            return OfText("subjectTag", Pacing.SubjectTag(a0, a1));
        },
        ["pacing.dissent.sealConcern"] = read =>
        {
            var a0 = read.Json("concern");
            var a1 = read.Text("escrowPublicKey");
            if (!read.Fits) return null;
            return OfJson("sealed", Pacing.SealConcern(a0, a1));
        },
        ["pacing.dissent.unsealConcern"] = read =>
        {
            var a0 = read.Json("sealed");
            var a1 = read.Text("escrowPrivateKey");
            if (!read.Fits) return null;
            return OfJson("concern", Pacing.UnsealConcern(a0, a1));
        },
        ["pacing.dissent.escrowKeypair"] = read =>
        {
            if (!read.Fits) return null;
            return Parsed(Pacing.EscrowKeypair());
        },
        ["pacing.dissent.registerConcern"] = read =>
        {
            var a0 = read.Json("concern");
            var a1 = read.Text("escrowPublicKey");
            var a2 = read.Text("registrySalt");
            var a3 = read.MaybeText("blinding");
            if (!read.Fits) return null;
            return Parsed(Pacing.RegisterConcern(a0, a1, a2, a3));
        },
        ["pacing.dissent.corroborationCount"] = read =>
        {
            var a0 = read.Records("entries");
            var a1 = read.Text("tag");
            var a2 = read.MaybeJson("authors");
            if (!read.Fits) return null;
            return OfWhole("count", Pacing.CorroborationCount(a0, a1, a2));
        },
        ["pacing.dissent.livenessChain"] = read =>
        {
            var a0 = read.MaybeText("commitment");
            var a1 = read.MaybeTime("lastSeen");
            var a2 = read.Stamped("now");
            if (!read.Fits) return null;
            return OfJson("chain", Pacing.LivenessChain(a0, a1, a2));
        },
        ["pacing.dissent.pulse"] = read =>
        {
            var a0 = read.Json("chain");
            var a1 = read.Text("secret");
            var a2 = read.Text("nextSecret");
            var a3 = read.MaybeTime("atTime");
            var a4 = read.Stamped("now");
            if (!read.Fits) return null;
            return Parsed(Pacing.PulseLivenessChain(a0, a1, a2, a3, a4));
        },
        ["pacing.dissent.lapsed"] = read =>
        {
            var a0 = read.Json("chain");
            var a1 = read.Whole("maxGapSeconds");
            var a2 = read.Stamped("atTime");
            if (!read.Fits) return null;
            return OfFlag("lapsed", Pacing.LivenessLapsed(a0, a1, a2));
        },
        ["pacing.dissent.evaluateRelease"] = read =>
        {
            var a0 = read.Json("concern");
            var a1 = read.MaybeFlag("authorReleased");
            var a2 = read.MaybeFlag("escrowQuorumReleased");
            var a3 = read.MaybeRecords("registryEntries");
            var a4 = read.MaybeText("tag");
            var a5 = read.MaybeJson("liveness");
            var a6 = read.MaybeWhole("maxGapSeconds");
            var a7 = read.Stamped("atTime");
            var a8 = read.MaybeJson("registryAuthors");
            if (!read.Fits) return null;
            return Parsed(Pacing.EvaluateConcernRelease(a0, a1, a2, a3, a4, a5, a6, a7, a8));
        },
        ["pacing.dissent.verifyRelease"] = read =>
        {
            var a0 = read.Json("revealedConcern");
            var a1 = read.Text("blinding");
            var a2 = read.Json("registrationEntry");
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.VerifyConcernRelease(a0, a1, a2));
        },
        ["pacing.prereg.configurationDigest"] = read =>
        {
            var a0 = read.Json("configuration");
            if (!read.Fits) return null;
            return OfText("digest", Pacing.ConfigurationDigest(a0));
        },
        ["pacing.prereg.evaluationPlanDigest"] = read =>
        {
            var a0 = read.Json("evaluationPlan");
            if (!read.Fits) return null;
            return OfText("digest", Pacing.EvaluationPlanDigest(a0));
        },
        ["pacing.prereg.registrationDigest"] = read =>
        {
            var a0 = read.Json("registration");
            if (!read.Fits) return null;
            return OfText("digest", Pacing.StepRegistrationDigest(a0));
        },
        ["pacing.prereg.registerStep"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Text("stepId");
            var a1 = read.Json("configuration");
            var a2 = read.Json("evaluationPlan");
            var a3 = read.Whole("minSeconds");
            var a4 = read.Texts("objectionAuthorities");
            var a5 = read.Stamped("opensAt");
            var a6 = read.MaybeText("supersedes");
            var a7 = read.MaybeJson("logReference");
            var a8 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.RegisterStep(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8));
        },
        ["pacing.prereg.objectToStep"] = read =>
        {
            AgentIdentity? signer = read.Signer("objector");
            var a0 = read.Json("registration");
            var a1 = read.Text("reasonCode");
            var a2 = read.MaybeText("statement");
            var a3 = read.Stamped("validFrom");
            var a4 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.ObjectToStep(signer!, a0, a1, a2, a3, a4));
        },
        ["pacing.prereg.issueExecution"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Json("registration");
            var a1 = read.MaybeWhole("logIndex");
            var a2 = read.MaybeWhole("logTreeSize");
            var a3 = read.MaybeTexts("inclusionProof");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.IssueExecution(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.prereg.windowClosesAt"] = read =>
        {
            var a0 = read.Json("registration");
            if (!read.Fits) return null;
            return OfText("closesAt", Pacing.ObjectionWindowClosesAt(a0));
        },
        ["pacing.prereg.decideAdmission"] = read =>
        {
            var a0 = read.Json("execution");
            var a1 = read.Json("registration");
            var a2 = read.Json("submittedConfiguration");
            var a3 = read.Text("operatorPublicKey");
            var a4 = read.Stamped("now");
            var a5 = read.MaybeRecords("objections");
            var a6 = read.MaybeMap("objectionPublicKeys");
            var a7 = read.MaybeText("supersededBy");
            var a8 = read.MaybeJson("log");
            var a9 = read.MaybeJson("registrationEvidence");
            var a10 = read.MaybeTime("firstSeen");
            var a11 = read.MaybeWhole("minWindowSeconds");
            var a12 = read.MaybeFlag("allowAssertedOrdering");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.DecideStepAdmission(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, proofs));
        },
        ["pacing.prereg.publishResults"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Json("registration");
            var a1 = read.Json("results");
            var a2 = read.Stamped("validFrom");
            var a3 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.PublishStepResults(signer!, a0, a1, a2, a3));
        },
        ["pacing.prereg.checkResults"] = read =>
        {
            var a0 = read.Json("results");
            var a1 = read.Json("registration");
            var a2 = read.Text("operatorPublicKey");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfTexts("divergences", Pacing.CheckStepResults(a0, a1, a2, proofs));
        },
        ["pacing.redline.threshold"] = read =>
        {
            var a0 = read.Json("threshold");
            if (!read.Fits) return null;
            return OfJson("threshold", Pacing.RedlineThreshold(a0));
        },
        ["pacing.redline.thresholdFromDict"] = read =>
        {
            var a0 = read.Json("value");
            if (!read.Fits) return null;
            return OfJson("threshold", Pacing.RedlineThresholdFromValue(a0));
        },
        ["pacing.redline.crossed"] = read =>
        {
            var a0 = read.Json("threshold");
            var a1 = read.Number("measured");
            if (!read.Fits) return null;
            return OfFlag("crossed", Pacing.ThresholdCrossed(a0, a1));
        },
        ["pacing.redline.commitPolicy"] = read =>
        {
            var a0 = read.Records("thresholds");
            var a1 = read.MaybeJson("blindings");
            if (!read.Fits) return null;
            return OfJson("policy", Pacing.CommitRedlinePolicy(a0, a1));
        },
        ["pacing.redline.policyRoot"] = read =>
        {
            var a0 = read.Json("policy");
            if (!read.Fits) return null;
            return Parsed(Pacing.RedlinePolicyRoot(a0));
        },
        ["pacing.redline.openThreshold"] = read =>
        {
            var a0 = read.Json("policy");
            var a1 = read.Text("name");
            if (!read.Fits) return null;
            return OfJson("reveal", Pacing.OpenThreshold(a0, a1));
        },
        ["pacing.redline.verifyOpen"] = read =>
        {
            var a0 = read.Json("reveal");
            var a1 = read.Json("policy");
            var a2 = read.Text("operatorPublicKey");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.VerifyOpenedThreshold(a0, a1, a2, proofs));
        },
        ["pacing.redline.publishPolicy"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Json("policy");
            var a1 = read.MaybeWhole("logIndex");
            var a2 = read.MaybeText("supersedes");
            var a3 = read.MaybeWhole("supersedesIndex");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.PublishRedlinePolicy(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.redline.measurementRecord"] = read =>
        {
            AgentIdentity? signer = read.Signer("evaluator");
            var a0 = read.Text("measurement");
            var a1 = read.Number("value");
            var a2 = read.Text("subjectOfMeasurement");
            var a3 = read.MaybeWhole("logIndex");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.MeasurementRecord(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.redline.checkOrdering"] = read =>
        {
            var a0 = read.Json("policy");
            var a1 = read.Json("measurement");
            var a2 = read.MaybeText("operatorPublicKey");
            var a3 = read.Text("evaluatorPublicKey");
            var a4 = read.MaybeTexts("operatorPublicKeys");
            var a5 = read.MaybeText("operatorDid");
            var a6 = read.MaybeJson("log");
            var a7 = read.MaybeRecords("logEntries");
            var a8 = read.MaybeWholes("digestEntries");
            var a9 = read.MaybeRecords("policyHistory");
            var a10 = read.MaybeFlag("allowAssertedOrdering");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.CheckRedlineOrdering(a0, a1, a3, a2, a4, a5, a6, a7, a8, a9, a10, proofs));
        },
        ["pacing.redline.verifyAmendmentChain"] = read =>
        {
            var a0 = read.Records("credentials");
            var a1 = read.Text("operatorPublicKey");
            var a2 = read.MaybeJson("log");
            var a3 = read.MaybeJson("evidence");
            var a4 = read.MaybeFlag("allowAssertedOrdering");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.VerifyPolicyAmendments(a0, a1, a2, a3, a4, proofs));
        },
        ["pacing.disclosure.openRound"] = read =>
        {
            AgentIdentity? signer = read.Signer("convenor");
            var a0 = read.Text("roundId");
            var a1 = read.Texts("participants");
            var a2 = read.Json("schema");
            var a3 = read.Whole("closingIndex");
            var a4 = read.Whole("revealIndex");
            var a5 = read.Text("predicate");
            var a6 = read.MaybeText("mode");
            var a7 = read.MaybeNumber("referenceValue");
            var a8 = read.Stamped("validFrom");
            var a9 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.OpenDisclosureRound(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9));
        },
        ["pacing.disclosure.descriptorDigest"] = read =>
        {
            var a0 = read.Json("descriptor");
            if (!read.Fits) return null;
            return OfText("digest", Pacing.DescriptorDigest(a0));
        },
        ["pacing.disclosure.commitmentPayload"] = read =>
        {
            var a0 = read.Text("round");
            var a1 = read.Text("participant");
            var a2 = read.Text("descriptor");
            var a3 = read.Number("value");
            if (!read.Fits) return null;
            return OfJson("payload", Pacing.MeasurementCommitmentPayload(a0, a1, a2, a3));
        },
        ["pacing.disclosure.commitMeasurement"] = read =>
        {
            AgentIdentity? signer = read.Signer("participant");
            var a0 = read.Json("descriptor");
            var a1 = read.Number("value");
            var a2 = read.Text("blinding");
            var a3 = read.MaybeWhole("logIndex");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.CommitMeasurement(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.disclosure.revealMeasurement"] = read =>
        {
            AgentIdentity? signer = read.Signer("participant");
            var a0 = read.Json("descriptor");
            var a1 = read.Number("value");
            var a2 = read.Text("blinding");
            var a3 = read.MaybeWhole("logIndex");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.RevealMeasurement(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.disclosure.isClosed"] = read =>
        {
            var a0 = read.Json("descriptor");
            var a1 = read.Whole("logSize");
            if (!read.Fits) return null;
            return OfFlag("closed", Pacing.DisclosureRoundClosed(a0, a1));
        },
        ["pacing.disclosure.collectRound"] = read =>
        {
            var a0 = read.Json("descriptor");
            var a1 = read.Records("commitments");
            var a2 = read.Records("reveals");
            var a3 = read.Map("participantPublicKeys");
            var a4 = read.Text("convenorPublicKey");
            var a5 = read.MaybeWhole("logSize");
            var a6 = read.MaybeJson("log");
            var a7 = read.MaybeJson("evidence");
            var a8 = read.MaybeFlag("allowAssertedOrdering");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.CollectDisclosureRound(a0, a1, a2, a3, a4, a5, a6, a7, a8, proofs));
        },
        ["pacing.disclosure.closureRecord"] = read =>
        {
            AgentIdentity? signer = read.Signer("signer");
            var a0 = read.Json("descriptor");
            var a1 = read.Json("state");
            var a2 = read.Whole("logSize");
            var a3 = read.Stamped("validFrom");
            var a4 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.DisclosureClosureRecord(signer!, a0, a1, a2, a3, a4));
        },
        ["pacing.disclosure.evaluatePredicate"] = read =>
        {
            var a0 = read.Json("descriptor");
            var a1 = read.Json("state");
            var a2 = read.MaybeNumber("threshold");
            if (!read.Fits) return null;
            return OfJson("evaluation", Pacing.EvaluateDisclosurePredicate(a0, a1, a2));
        },
        ["pacing.disclosure.absoluteFromOrdinal"] = read =>
        {
            var a0 = read.Json("descriptor");
            var a1 = read.Number("difference");
            if (!read.Fits) return null;
            return OfNumber("value", Pacing.AbsoluteFromOrdinal(a0, a1));
        },
        ["pacing.oversight.receiptKey"] = read =>
        {
            var a0 = read.Text("performer");
            var a1 = read.Text("nonce");
            if (!read.Fits) return null;
            return OfText("key", Pacing.OversightReceiptKey(a0, a1));
        },
        ["pacing.oversight.oversightReceipt"] = read =>
        {
            AgentIdentity? signer = read.Signer("performer");
            var a0 = read.Text("workClass");
            var a1 = read.Number("measure");
            var a2 = read.Text("period");
            var a3 = read.Texts("artifactDigests");
            var a4 = read.Text("nonce");
            var a5 = read.MaybeText("independence");
            var a6 = read.MaybeText("unit");
            var a7 = read.Stamped("validFrom");
            var a8 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.OversightReceipt(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8));
        },
        ["pacing.oversight.register"] = read =>
        {
            var a0 = read.MaybeJson("ledger");
            var a1 = read.Text("key");
            var a2 = read.Number("measure");
            if (!read.Fits) return null;
            return OfJson("ledger", Pacing.RegisterOversightMeasure(a1, a2, a0));
        },
        ["pacing.oversight.available"] = read =>
        {
            var a0 = read.MaybeJson("ledger");
            var a1 = read.Text("key");
            var a2 = read.Number("measure");
            if (!read.Fits) return null;
            return OfNumber("available", Pacing.AvailableOversight(a1, a2, a0));
        },
        ["pacing.oversight.spend"] = read =>
        {
            var a0 = read.MaybeJson("ledger");
            var a1 = read.Text("key");
            var a2 = read.Number("amount");
            if (!read.Fits) return null;
            return OfJson("ledger", Pacing.SpendOversight(a1, a2, a0));
        },
        ["pacing.oversight.accumulate"] = read =>
        {
            var a0 = read.Records("receipts");
            var a1 = read.Texts("stepArtifacts");
            var a2 = read.Text("period");
            var a3 = read.Map("publicKeys");
            var a4 = read.MaybeJson("ledger");
            var a5 = read.MaybeJson("classWeights");
            var a6 = read.MaybeJson("independenceWeights");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.AccumulateOversight(a0, a1, a2, a3, a4, a5, a6, proofs));
        },
        ["pacing.oversight.checkRatio"] = read =>
        {
            var a0 = read.Number("computeMeasure");
            var a1 = read.Json("accumulation");
            var a2 = read.Number("ratio");
            var a3 = read.MaybeJson("classFloors");
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.CheckOversightRatio(a0, a1, a2, a3));
        },
        ["pacing.oversight.authorizeStep"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Text("stepId");
            var a1 = read.Number("computeMeasure");
            var a2 = read.Json("accumulation");
            var a3 = read.Number("ratio");
            var a4 = read.Json("ledger");
            var a5 = read.MaybeText("policyReference");
            var a6 = read.MaybeJson("classFloors");
            var a7 = read.Stamped("validFrom");
            var a8 = read.MaybeText("id");
            if (!read.Fits) return null;
            return UnsignedWithin(Pacing.AuthorizeOversightStep(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8), "credential");
        },
        ["pacing.oversight.verifyAuthorization"] = read =>
        {
            var a0 = read.Json("authorization");
            var a1 = read.Text("publicKey");
            var a2 = read.MaybeNumber("expectedRatio");
            var a3 = read.MaybeText("expectedStep");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfTexts("reasons", Pacing.VerifyOversightAuthorization(a0, a1, a2, a3, proofs));
        },
        ["pacing.oversight.receiptNonces"] = read =>
        {
            var a0 = read.Records("receipts");
            if (!read.Fits) return null;
            return OfTexts("nonces", Pacing.ReceiptNonces(a0));
        },
        ["pacing.custody.computeMandate"] = read =>
        {
            AgentIdentity? signer = read.Signer("issuer");
            var a0 = read.Text("operator");
            var a1 = read.Text("period");
            var a2 = read.Whole("envelope");
            var a3 = read.MaybeWhole("perWorkloadCeiling");
            var a4 = read.MaybeJson("providerEnvelopes");
            var a5 = read.Stamped("validFrom");
            var a6 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.ComputeMandate(signer!, a0, a1, a2, a3, a4, a5, a6));
        },
        ["pacing.custody.mandateId"] = read =>
        {
            var a0 = read.Json("mandate");
            if (!read.Fits) return null;
            return OfText("mandateId", Pacing.MandateId(a0));
        },
        ["pacing.custody.allocationReceipt"] = read =>
        {
            AgentIdentity? signer = read.Signer("signerDid");
            var a0 = read.Json("mandate");
            var a1 = read.Text("workloadId");
            var a2 = read.Text("period");
            var a3 = read.Whole("magnitude");
            var a4 = read.MaybeText("magnitudeCommitment");
            var a5 = read.Stamped("validFrom");
            var a6 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.AllocationReceipt(signer!, a0, a1, a2, a3, a4, a5, a6));
        },
        ["pacing.custody.admissionLimit"] = read =>
        {
            var a0 = read.Json("mandate");
            var a1 = read.Text("mandatePublicKey");
            var a2 = read.Text("providerDid");
            var a3 = read.MaybeWhole("tally");
            var a4 = read.MaybeJson("admitted");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.AdmissionLimit(a0, a1, a2, a3, a4, proofs));
        },
        ["pacing.custody.admit"] = read =>
        {
            AgentIdentity? signer = read.Signer("signerDid");
            var a0 = read.Json("mandate");
            var a1 = read.Text("mandatePublicKey");
            var a2 = read.Text("providerDid");
            var a3 = read.Text("workloadId");
            var a4 = read.Text("period");
            var a5 = read.Whole("magnitude");
            var a6 = read.MaybeWhole("tally");
            var a7 = read.MaybeJson("admitted");
            var a8 = read.Stamped("validFrom");
            var a9 = read.MaybeText("id");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return UnsignedWithin(Pacing.AdmitWorkload(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, proofs), "receipt");
        },
        ["pacing.custody.declaredLedger"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Text("period");
            var a1 = read.Records("entries");
            var a2 = read.MaybeJson("mandate");
            var a3 = read.Stamped("validFrom");
            var a4 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.DeclaredComputeLedger(signer!, a0, a1, a2, a3, a4));
        },
        ["pacing.custody.reconcile"] = read =>
        {
            var a0 = read.Json("ledger");
            var a1 = read.Records("receipts");
            var a2 = read.Text("operatorPublicKey");
            var a3 = read.Map("providerPublicKeys");
            var a4 = read.MaybeJson("mandate");
            var a5 = read.MaybeText("mandatePublicKey");
            var a6 = read.MaybeWhole("tolerance");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfJson("divergences", Pacing.ReconcileCompute(a0, a1, a2, a3, a4, a5, a6, proofs));
        },
        ["pacing.custody.providerAggregate"] = read =>
        {
            AgentIdentity? signer = read.Signer("signerDid");
            var a0 = read.Text("counterparty");
            var a1 = read.Text("period");
            var a2 = read.Whole("totalMagnitude");
            var a3 = read.MaybeWhole("workloadCount");
            var a4 = read.Stamped("validFrom");
            var a5 = read.MaybeText("id");
            if (!read.Fits) return null;
            return OfRecord(Pacing.ProviderAggregate(signer!, a0, a1, a2, a3, a4, a5));
        },
        ["pacing.restraint.workloadCommitment"] = read =>
        {
            var a0 = read.Text("workloadId");
            var a1 = read.Text("salt");
            if (!read.Fits) return null;
            return OfText("workload", Pacing.WorkloadCommitment(a0, a1));
        },
        ["pacing.restraint.workRecord"] = read =>
        {
            AgentIdentity? signer = read.Signer("device");
            var a0 = read.Text("censusCommitment");
            var a1 = read.Text("period");
            var a2 = read.Text("workload");
            var a3 = read.Whole("magnitude");
            var a4 = read.MaybeText("blinding");
            var a5 = read.MaybeText("chainCommitment");
            var a6 = read.MaybeText("chainReveal");
            var a7 = read.Stamped("validFrom");
            var a8 = read.MaybeText("id");
            if (!read.Fits) return null;
            return UnsignedWithin(Pacing.WorkRecord(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8), "credential");
        },
        ["pacing.restraint.periodAccounting"] = read =>
        {
            var a0 = read.Json("census");
            var a1 = read.Text("period");
            var a2 = read.MaybeRecords("records");
            var a3 = read.MaybeRecords("absences");
            var a4 = read.MaybeJson("priorCommitments");
            var a5 = read.MaybeJson("log");
            var a6 = read.MaybeRecords("logEntries");
            var a7 = read.MaybeWholes("digestEntries");
            var a8 = read.MaybeMap("devicePublicKeys");
            var a9 = read.MaybeText("operatorPublicKey");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.PeriodAccounting(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, proofs));
        },
        ["pacing.restraint.newSampleSeed"] = read =>
        {
            if (!read.Fits) return null;
            return OfText("seed", Pacing.NewSampleSeed());
        },
        ["pacing.restraint.seedDigest"] = read =>
        {
            var a0 = read.Text("seed");
            if (!read.Fits) return null;
            return OfText("seedDigest", Pacing.SampleSeedDigest(a0));
        },
        ["pacing.restraint.seedCommitment"] = read =>
        {
            var a0 = read.Text("seed");
            var a1 = read.Text("period");
            if (!read.Fits) return null;
            return OfJson("entry", Pacing.SampleSeedCommitment(a0, a1));
        },
        ["pacing.restraint.seedReveal"] = read =>
        {
            var a0 = read.Text("seed");
            var a1 = read.Text("period");
            var a2 = read.MaybeJson("accounting");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfJson("entry", Pacing.SampleSeedReveal(a0, a1, a2, proofs));
        },
        ["pacing.restraint.sampleSeedFor"] = read =>
        {
            var a0 = read.Text("verifierSeed");
            var a1 = read.Text("period");
            var a2 = read.Text("periodRoot");
            if (!read.Fits) return null;
            return OfText("seedRoot", Pacing.SampleSeedFor(a0, a1, a2));
        },
        ["pacing.restraint.sampleWorkloads"] = read =>
        {
            var a0 = read.Text("seedRoot");
            var a1 = read.Texts("handles");
            var a2 = read.Whole("sampleSize");
            if (!read.Fits) return null;
            return OfTexts("selected", Pacing.SampleWorkloads(a0, a1, a2));
        },
        ["pacing.restraint.requiredSampleSize"] = read =>
        {
            var a0 = read.MaybeJson("policy");
            var a1 = read.Whole("workloadCount");
            if (!read.Fits) return null;
            return OfWhole("sampleSize", Pacing.RequiredSampleSize(a1, a0));
        },
        ["pacing.restraint.buildOpenings"] = read =>
        {
            var a0 = read.Json("accounting");
            var a1 = read.Json("perRecord");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfJson("openings", Pacing.BuildRestraintOpenings(a0, a1, proofs));
        },
        ["pacing.restraint.attestRestraint"] = read =>
        {
            AgentIdentity? signer = read.Signer("operator");
            var a0 = read.Json("accounting");
            var a1 = read.Whole("ceiling");
            var a2 = read.Whole("quota");
            var a3 = read.MaybeText("mode");
            var a4 = read.MaybeRecords("openings");
            var a5 = read.MaybeText("seedRoot");
            var a6 = read.MaybeWhole("sampleSize");
            var a7 = read.MaybeJson("externalProof");
            var a8 = read.MaybeJson("totalOpening");
            var a9 = read.Stamped("validFrom");
            var a10 = read.MaybeText("id");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return OfRecord(Pacing.AttestRestraint(signer!, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, proofs));
        },
        ["pacing.restraint.verifyRestraint"] = read =>
        {
            var a0 = read.Json("attestation");
            var a1 = read.Text("operatorPublicKey");
            var a2 = read.Json("accounting");
            var a3 = read.MaybeJson("policy");
            var a4 = read.MaybeText("sampleSeed");
            var a5 = read.MaybeJson("log");
            var a6 = read.MaybeRecords("logEntries");
            var a7 = read.MaybeWholes("digestEntries");
            var a8 = read.MaybeMap("devicePublicKeys");
            var a9 = read.MaybeJson("proofResults");
            string? proofs = read.PostQuantum();
            if (!read.Fits) return null;
            return Parsed(Pacing.VerifyRestraint(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, proofs));
        },
    };
}
