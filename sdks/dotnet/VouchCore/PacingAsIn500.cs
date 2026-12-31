using System;
using System.Collections.Generic;
using System.ComponentModel;

namespace VouchProtocol.Core;

#pragma warning disable CS1591 // each one is described on the method it calls

// The pacing methods with the parameters they had in 5.0.0, so that a program built with it
// runs with this package as it is. Each calls the method that has the newer parameters too.
public static partial class Pacing
{
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string EndorseEpoch(AgentIdentity holder, string record, DateTimeOffset? validFrom)
        => EndorseEpoch(holder, record, validFrom, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> VerifyEpoch(string record, IEnumerable<string> endorsements,
        QuorumPolicy policy, IReadOnlyDictionary<string, string> holderPublicKeys)
        => VerifyEpoch(record, endorsements, policy, holderPublicKeys, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string EnrollCensusDevice(AgentIdentity operatorIdentity, string deviceDid, string deviceId,
        string hardwareAttestation, string? deviceClass, DateTimeOffset? validFrom)
        => EnrollCensusDevice(operatorIdentity, deviceDid, deviceId, hardwareAttestation, deviceClass, validFrom,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string DecommissionCensusDevice(AgentIdentity operatorIdentity, string deviceDid, string period,
        string reason, string? censusCommitment, DateTimeOffset? validFrom)
        => DecommissionCensusDevice(operatorIdentity, deviceDid, period, reason, censusCommitment, validFrom,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static CensusAnswer BuildCensus(string operatorDid, IEnumerable<string> enrollments,
        IReadOnlyDictionary<string, string> publicKeys)
        => BuildCensus(operatorDid, enrollments, publicKeys, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static CensusAnswer ChainCensus(Census prior, string period, IEnumerable<string> enrollments,
        IEnumerable<string> decommissions, IEnumerable<string> priorEnrollments,
        IReadOnlyDictionary<string, string> publicKeys)
        => ChainCensus(prior, period, enrollments, decommissions, priorEnrollments, publicKeys, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string ComputeMandate(AgentIdentity issuer, string operatorDid, string period, long envelope,
        long? perWorkloadCeiling, string? providerEnvelopes, DateTimeOffset? validFrom, string? credentialId)
        => ComputeMandate(issuer, operatorDid, period, envelope, perWorkloadCeiling, providerEnvelopes, validFrom,
        credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AllocationReceipt(AgentIdentity signerIdentity, string mandate, string workloadId,
        string period, long magnitude, string? magnitudeCommitment, DateTimeOffset? validFrom, string? credentialId)
        => AllocationReceipt(signerIdentity, mandate, workloadId, period, magnitude, magnitudeCommitment, validFrom,
        credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AdmissionLimit(string mandate, string mandatePublicKey, string providerDid, long? tally,
        string? admitted)
        => AdmissionLimit(mandate, mandatePublicKey, providerDid, tally, admitted, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AdmitWorkload(AgentIdentity signerIdentity, string mandate, string mandatePublicKey,
        string providerDid, string workloadId, string period, long magnitude, long? tally, string? admitted,
        DateTimeOffset? validFrom, string? credentialId)
        => AdmitWorkload(signerIdentity, mandate, mandatePublicKey, providerDid, workloadId, period, magnitude, tally,
        admitted, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string DeclaredComputeLedger(AgentIdentity operatorIdentity, string period,
        IEnumerable<string> entries, string? mandate, DateTimeOffset? validFrom, string? credentialId)
        => DeclaredComputeLedger(operatorIdentity, period, entries, mandate, validFrom, credentialId,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string ReconcileCompute(string ledger, IEnumerable<string> receipts, string operatorPublicKey,
        IReadOnlyDictionary<string, string> providerPublicKeys, string? mandate, string? mandatePublicKey,
        long? tolerance)
        => ReconcileCompute(ledger, receipts, operatorPublicKey, providerPublicKeys, mandate, mandatePublicKey,
        tolerance, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string ProviderAggregate(AgentIdentity signerIdentity, string counterparty, string period,
        long totalMagnitude, long? workloadCount, DateTimeOffset? validFrom, string? credentialId)
        => ProviderAggregate(signerIdentity, counterparty, period, totalMagnitude, workloadCount, validFrom,
        credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string OpenDisclosureRound(AgentIdentity convenor, string roundId, IEnumerable<string> participants,
        string schema, long closingIndex, long revealIndex, string predicate, string? mode, double? referenceValue,
        DateTimeOffset? validFrom, string? credentialId)
        => OpenDisclosureRound(convenor, roundId, participants, schema, closingIndex, revealIndex, predicate, mode,
        referenceValue, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string CommitMeasurement(AgentIdentity participant, string descriptor, double value, string blinding,
        long? logIndex, DateTimeOffset? validFrom, string? credentialId)
        => CommitMeasurement(participant, descriptor, value, blinding, logIndex, validFrom, credentialId,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string RevealMeasurement(AgentIdentity participant, string descriptor, double value, string blinding,
        long? logIndex, DateTimeOffset? validFrom, string? credentialId)
        => RevealMeasurement(participant, descriptor, value, blinding, logIndex, validFrom, credentialId,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string CollectDisclosureRound(string descriptor, IEnumerable<string> commitments,
        IEnumerable<string> reveals, IReadOnlyDictionary<string, string> participantPublicKeys,
        string convenorPublicKey, long? logSize, string? log, string? evidence, bool? allowAssertedOrdering)
        => CollectDisclosureRound(descriptor, commitments, reveals, participantPublicKeys, convenorPublicKey, logSize,
        log, evidence, allowAssertedOrdering, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string DisclosureClosureRecord(AgentIdentity signer, string descriptor, string state, long logSize,
        DateTimeOffset? validFrom, string? credentialId)
        => DisclosureClosureRecord(signer, descriptor, state, logSize, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AdvancementCredential(AgentIdentity operatorIdentity, string stepId, double increment,
        double referencePoint, double measurement, string logRoot, string registrationDigest, string? parameters,
        long? checkpointInterval, string? deploymentClass, DateTimeOffset? validFrom, string? credentialId)
        => AdvancementCredential(operatorIdentity, stepId, increment, referencePoint, measurement, logRoot,
        registrationDigest, parameters, checkpointInterval, deploymentClass, validFrom, credentialId,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> CheckAdvancement(string credential, string operatorPublicKey, string logRoot,
        string registrationDigest, string? parameters, double? expectedIncrement, long? maxCheckpointInterval)
        => CheckAdvancement(credential, operatorPublicKey, logRoot, registrationDigest, parameters, expectedIncrement,
        maxCheckpointInterval, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string OversightReceipt(AgentIdentity performer, string workClass, double measure, string period,
        IEnumerable<string> artifactDigests, string nonce, string? independence, string? unit,
        DateTimeOffset? validFrom, string? credentialId)
        => OversightReceipt(performer, workClass, measure, period, artifactDigests, nonce, independence, unit,
        validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AccumulateOversight(IEnumerable<string> receipts, IEnumerable<string> stepArtifacts,
        string period, IReadOnlyDictionary<string, string> publicKeys, string? ledger, string? classWeights,
        string? independenceWeights)
        => AccumulateOversight(receipts, stepArtifacts, period, publicKeys, ledger, classWeights, independenceWeights,
        postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AuthorizeOversightStep(AgentIdentity operatorIdentity, string stepId, double computeMeasure,
        string accumulation, double ratio, string ledger, string? policyReference, string? classFloors,
        DateTimeOffset? validFrom, string? credentialId)
        => AuthorizeOversightStep(operatorIdentity, stepId, computeMeasure, accumulation, ratio, ledger,
        policyReference, classFloors, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> VerifyOversightAuthorization(string authorization, string publicKey,
        double? expectedRatio)
        => VerifyOversightAuthorization(authorization, publicKey, expectedRatio, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string RegisterStep(AgentIdentity operatorIdentity, string stepId, string configuration,
        string evaluationPlan, long minSeconds, IEnumerable<string> objectionAuthorities, DateTimeOffset? opensAt,
        string? supersedes, string? logReference, string? credentialId)
        => RegisterStep(operatorIdentity, stepId, configuration, evaluationPlan, minSeconds, objectionAuthorities,
        opensAt, supersedes, logReference, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string ObjectToStep(AgentIdentity objector, string registration, string reasonCode, string? statement,
        DateTimeOffset? validFrom, string? credentialId)
        => ObjectToStep(objector, registration, reasonCode, statement, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string IssueExecution(AgentIdentity operatorIdentity, string registration, long? logIndex,
        long? logTreeSize, IEnumerable<string>? inclusionProof, DateTimeOffset? validFrom, string? credentialId)
        => IssueExecution(operatorIdentity, registration, logIndex, logTreeSize, inclusionProof, validFrom,
        credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string DecideStepAdmission(string execution, string registration, string submittedConfiguration,
        string operatorPublicKey, DateTimeOffset? now, IEnumerable<string>? objections,
        IReadOnlyDictionary<string, string>? objectionPublicKeys, string? supersededBy, string? log,
        string? registrationEvidence, DateTimeOffset? firstSeen, long? minWindowSeconds, bool? allowAssertedOrdering)
        => DecideStepAdmission(execution, registration, submittedConfiguration, operatorPublicKey, now, objections,
        objectionPublicKeys, supersededBy, log, registrationEvidence, firstSeen, minWindowSeconds,
        allowAssertedOrdering, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string PublishStepResults(AgentIdentity operatorIdentity, string registration, string results,
        DateTimeOffset? validFrom, string? credentialId)
        => PublishStepResults(operatorIdentity, registration, results, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> CheckStepResults(string results, string registration, string operatorPublicKey)
        => CheckStepResults(results, registration, operatorPublicKey, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AuthorshipCredential(AgentIdentity author, string artifactDigest, string authorClass,
        string? custodyClass, string? authorizedBy, IEnumerable<string>? derivedFrom, string? artifactClass,
        DateTimeOffset? validFrom, string? credentialId)
        => AuthorshipCredential(author, artifactDigest, authorClass, custodyClass, authorizedBy, derivedFrom,
        artifactClass, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string HumanReview(AgentIdentity reviewer, string artifactDigest, string? custodyClass,
        string? statement, DateTimeOffset? validFrom, string? credentialId)
        => HumanReview(reviewer, artifactDigest, custodyClass, statement, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string HumanDistances(IEnumerable<string> graph, IEnumerable<string> artifacts)
        => HumanDistances(graph, artifacts, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string PipelineStepCredential(AgentIdentity operatorIdentity, string stepId,
        IEnumerable<string> inputs, IEnumerable<string> graph, long bound, string? classBounds, string? policyReference,
        DateTimeOffset? validFrom, string? credentialId)
        => PipelineStepCredential(operatorIdentity, stepId, inputs, graph, bound, classBounds, policyReference,
        validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> CheckPipelineStep(string step, string operatorPublicKey,
        IEnumerable<string> graph, long? bound, string? classBounds)
        => CheckPipelineStep(step, operatorPublicKey, graph, bound, classBounds, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static IReadOnlyList<string> VerifyOpenedThreshold(string reveal, string policy, string operatorPublicKey)
        => VerifyOpenedThreshold(reveal, policy, operatorPublicKey, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string PublishRedlinePolicy(AgentIdentity operatorIdentity, string policy, long? logIndex,
        string? supersedes, long? supersedesIndex, DateTimeOffset? validFrom, string? credentialId)
        => PublishRedlinePolicy(operatorIdentity, policy, logIndex, supersedes, supersedesIndex, validFrom,
        credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string MeasurementRecord(AgentIdentity evaluator, string measurement, double value,
        string subjectOfMeasurement, long? logIndex, DateTimeOffset? validFrom, string? credentialId)
        => MeasurementRecord(evaluator, measurement, value, subjectOfMeasurement, logIndex, validFrom, credentialId,
        postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string CheckRedlineOrdering(string policy, string measurement, string evaluatorPublicKey,
        string? operatorPublicKey, IEnumerable<string>? operatorPublicKeys, string? operatorDid, string? log,
        IEnumerable<string>? logEntries, IEnumerable<long>? digestEntries, IEnumerable<string>? policyHistory,
        bool? allowAssertedOrdering)
        => CheckRedlineOrdering(policy, measurement, evaluatorPublicKey, operatorPublicKey, operatorPublicKeys,
        operatorDid, log, logEntries, digestEntries, policyHistory, allowAssertedOrdering, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string VerifyPolicyAmendments(IEnumerable<string> credentials, string operatorPublicKey, string? log,
        string? evidence, bool? allowAssertedOrdering)
        => VerifyPolicyAmendments(credentials, operatorPublicKey, log, evidence, allowAssertedOrdering,
        postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string WorkRecord(AgentIdentity device, string censusCommitment, string period, string workload,
        long magnitude, string? blinding, string? chainCommitment, string? chainReveal, DateTimeOffset? validFrom,
        string? credentialId)
        => WorkRecord(device, censusCommitment, period, workload, magnitude, blinding, chainCommitment, chainReveal,
        validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string PeriodAccounting(string census, string period, IEnumerable<string>? records,
        IEnumerable<string>? absences, string? priorCommitments, string? log, IEnumerable<string>? logEntries,
        IEnumerable<long>? digestEntries, IReadOnlyDictionary<string, string>? devicePublicKeys,
        string? operatorPublicKey)
        => PeriodAccounting(census, period, records, absences, priorCommitments, log, logEntries, digestEntries,
        devicePublicKeys, operatorPublicKey, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string SampleSeedReveal(string seed, string period, string? accounting)
        => SampleSeedReveal(seed, period, accounting, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string BuildRestraintOpenings(string accounting, string perRecord)
        => BuildRestraintOpenings(accounting, perRecord, postQuantumJson: null);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string AttestRestraint(AgentIdentity operatorIdentity, string accounting, long ceiling, long quota,
        string? mode, IEnumerable<string>? openings, string? seedRoot, long? sampleSize, string? externalProof,
        string? totalOpening, DateTimeOffset? validFrom, string? credentialId)
        => AttestRestraint(operatorIdentity, accounting, ceiling, quota, mode, openings, seedRoot, sampleSize,
        externalProof, totalOpening, validFrom, credentialId, postQuantum: false);

    [EditorBrowsable(EditorBrowsableState.Never)]
    public static string VerifyRestraint(string attestation, string operatorPublicKey, string accounting,
        string? policy, string? sampleSeed, string? log, IEnumerable<string>? logEntries,
        IEnumerable<long>? digestEntries, IReadOnlyDictionary<string, string>? devicePublicKeys, string? proofResults)
        => VerifyRestraint(attestation, operatorPublicKey, accounting, policy, sampleSeed, log, logEntries,
        digestEntries, devicePublicKeys, proofResults, postQuantumJson: null);
}
