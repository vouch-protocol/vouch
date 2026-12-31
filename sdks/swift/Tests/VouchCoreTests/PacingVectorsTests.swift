import Foundation
import XCTest

@testable import VouchCore

// Every case of test-vectors/pacing for the parts whose rules are in the core.

private let pacingParts = ["ordering", "recursion", "fuse", "dissent", "prereg", "redline", "disclosure", "oversight", "custody", "restraint", "post_quantum", "released_5_0_0"]

private let pacingAnswers: [String: String] = [
    "pacing.census.buildCensus": "obj:census,reasons",
    "pacing.census.chainCensus": "obj:census,reasons",
    "pacing.pace.verifyEpoch": "one:reasons:texts",
    "pacing.loadAuth.checkLoad": "obj:admitted,envelope,reasons,standing",
    "pacing.ordering.headFailure": "one:reason:str?",
    "pacing.ordering.currentSize": "one:size:long?",
    "pacing.ordering.verifiedHead": "one:subject:json?",
    "pacing.ordering.consistentWithHead": "one:consistent:bool",
    "pacing.ordering.logEvidence": "one:evidence:json",
    "pacing.ordering.scanEvidence": "one:evidence:json",
    "pacing.ordering.asRecord": "one:record:json?",
    "pacing.ordering.isOpaque": "one:opaque:bool",
    "pacing.ordering.signedForm": "one:record:json?",
    "pacing.ordering.positionKey": "one:key:str?",
    "pacing.ordering.contentKey": "one:key:str?",
    "pacing.ordering.provenPositions": "one:positions:list",
    "pacing.ordering.provePosition": "one:position:json?",
    "pacing.ordering.readLog": "obj:reason,index,size,loggedBy,opaque,firstIndexes",
    "pacing.ordering.assertedIndex": "one:index:long?",
    "pacing.ordering.claimedIndexConflicts": "one:conflicts:bool",
    "pacing.ordering.evidenceFor": "one:evidence:json?",
    "pacing.recursion.authorshipCredential": "cred",
    "pacing.recursion.humanReview": "cred",
    "pacing.recursion.distances": "obj:admitted,reasons,distances,reviewed,maxHumanDistance",
    "pacing.recursion.stepCredential": "cred",
    "pacing.recursion.checkStep": "one:reasons:texts",
    "pacing.fuse.requiredSteps": "one:steps:long",
    "pacing.fuse.deriveSeed": "one:seed:str",
    "pacing.fuse.evaluate": "one:proof:json",
    "pacing.fuse.verify": "one:valid:bool",
    "pacing.fuse.advancementCredential": "cred",
    "pacing.fuse.checkAdvancement": "one:reasons:texts",
    "pacing.fuse.stageUnlock": "one:unlocked:texts",
    "pacing.dissent.concernObject": "one:concern:json",
    "pacing.dissent.subjectTag": "one:subjectTag:str",
    "pacing.dissent.sealConcern": "one:sealed:json",
    "pacing.dissent.unsealConcern": "one:concern:json",
    "pacing.dissent.escrowKeypair": "obj:privateKey,publicKey",
    "pacing.dissent.registerConcern": "obj:commitment,sealed,subjectTag,blinding,entryDigest",
    "pacing.dissent.corroborationCount": "one:count:long",
    "pacing.dissent.livenessChain": "one:chain:json",
    "pacing.dissent.pulse": "obj:ok,chain",
    "pacing.dissent.lapsed": "one:lapsed:bool",
    "pacing.dissent.evaluateRelease": "obj:released,conditionsMet",
    "pacing.dissent.verifyRelease": "one:reasons:texts",
    "pacing.prereg.configurationDigest": "one:digest:str",
    "pacing.prereg.evaluationPlanDigest": "one:digest:str",
    "pacing.prereg.registrationDigest": "one:digest:str",
    "pacing.prereg.registerStep": "cred",
    "pacing.prereg.objectToStep": "cred",
    "pacing.prereg.issueExecution": "cred",
    "pacing.prereg.windowClosesAt": "one:closesAt:str",
    "pacing.prereg.decideAdmission": "obj:admitted,reason,ordering,windowOpensAt,windowClosesAt",
    "pacing.prereg.publishResults": "cred",
    "pacing.prereg.checkResults": "one:divergences:texts",
    "pacing.redline.threshold": "one:threshold:json",
    "pacing.redline.thresholdFromDict": "one:threshold:json",
    "pacing.redline.crossed": "one:crossed:bool",
    "pacing.redline.commitPolicy": "one:policy:json",
    "pacing.redline.policyRoot": "obj:names,leaves,root,cardinality",
    "pacing.redline.openThreshold": "one:reveal:json",
    "pacing.redline.verifyOpen": "one:reasons:texts",
    "pacing.redline.publishPolicy": "cred",
    "pacing.redline.measurementRecord": "cred",
    "pacing.redline.checkOrdering": "obj:reasons,ordering",
    "pacing.redline.verifyAmendmentChain": "obj:reasons,ordering",
    "pacing.disclosure.openRound": "cred",
    "pacing.disclosure.descriptorDigest": "one:digest:str",
    "pacing.disclosure.commitmentPayload": "one:payload:json",
    "pacing.disclosure.commitMeasurement": "cred",
    "pacing.disclosure.revealMeasurement": "cred",
    "pacing.disclosure.isClosed": "one:closed:bool",
    "pacing.disclosure.collectRound": "obj:roundId,committed,revealed,states,reasons,ordering,nonCommitters,unrevealed,disqualified",
    "pacing.disclosure.closureRecord": "cred",
    "pacing.disclosure.evaluatePredicate": "one:evaluation:json",
    "pacing.disclosure.absoluteFromOrdinal": "one:value:num",
    "pacing.oversight.receiptKey": "one:key:str",
    "pacing.oversight.oversightReceipt": "cred",
    "pacing.oversight.register": "one:ledger:json",
    "pacing.oversight.available": "one:available:num",
    "pacing.oversight.spend": "one:ledger:json",
    "pacing.oversight.accumulate": "obj:accumulation,ledger",
    "pacing.oversight.checkRatio": "one:reasons:texts",
    "pacing.oversight.authorizeStep": "signin:credential:credential,ledger",
    "pacing.oversight.verifyAuthorization": "one:reasons:texts",
    "pacing.oversight.receiptNonces": "one:nonces:texts",
    "pacing.custody.computeMandate": "cred",
    "pacing.custody.mandateId": "one:mandateId:str",
    "pacing.custody.allocationReceipt": "cred",
    "pacing.custody.admissionLimit": "obj:limit,reason,envelope,ceiling",
    "pacing.custody.admit": "signin:receipt:receipt,reason,tally,admitted",
    "pacing.custody.declaredLedger": "cred",
    "pacing.custody.reconcile": "one:divergences:list",
    "pacing.custody.providerAggregate": "cred",
    "pacing.restraint.workloadCommitment": "one:workload:str",
    "pacing.restraint.workRecord": "signin:credential:credential,blinding",
    "pacing.restraint.periodAccounting": "obj:admitted,records,absences,reasons,completenessReasons,brokenContinuity,periodRoot,workloadAggregates,workloadRecordCounts,totalCommitment,totalRecordCount,firstRecordIndex,lastRecordIndex",
    "pacing.restraint.newSampleSeed": "one:seed:str",
    "pacing.restraint.seedDigest": "one:seedDigest:str",
    "pacing.restraint.seedCommitment": "one:entry:json",
    "pacing.restraint.seedReveal": "one:entry:json",
    "pacing.restraint.sampleSeedFor": "one:seedRoot:str",
    "pacing.restraint.sampleWorkloads": "one:selected:texts",
    "pacing.restraint.requiredSampleSize": "one:sampleSize:long",
    "pacing.restraint.buildOpenings": "one:openings:list",
    "pacing.restraint.attestRestraint": "cred",
    "pacing.restraint.verifyRestraint": "obj:reasons,seedBasis",
]

/// A request member of another type than the wrapper takes, so the case only
/// runs as a raw call.
private struct OtherType: Error {}

/// A signer with any DID, over one fresh key.
private struct NamedSigner: RecordSigner {
    let did: String
    let key: AgentIdentity
    var publicKey: Data { key.publicKey }
    func signBytes(_ input: Data) throws -> Data { try key.signBytes(input) }
}

private struct PacingCase {
    let request: Json
    let key: AgentIdentity

    func need<T>(_ value: T?) throws -> T {
        guard let value = value else { throw OtherType() }
        return value
    }

    /// How the case reads its proofs, as a check takes it. Nil when it says nothing.
    var proofs: String? {
        let given = (request.members ?? []).filter { ["mldsaKeys", "requirePostQuantum"].contains($0.name) }
        return given.isEmpty ? nil : Json.object(given).text
    }

    func policy() throws -> QuorumPolicy {
        let policy = try need(request["policy"])
        return try QuorumPolicy(holders: try need(policy["holders"]?.strings), minimum: try need(policy["minimum"].map(whole)))
    }

    private func given(_ name: String) -> Json? {
        guard let value = request[name], !value.isNull else { return nil }
        return value
    }

    func s(_ name: String) throws -> String? {
        guard let value = given(name) else { return nil }
        return try need(value.string)
    }

    func j(_ name: String) throws -> String? { request[name]?.text }

    private func list(_ name: String) throws -> [Json]? {
        guard let value = given(name) else { return nil }
        guard case .array(let items) = value else { throw OtherType() }
        return items
    }

    func l(_ name: String) throws -> [String]? { try list(name)?.map(\.text) }

    func sl(_ name: String) throws -> [String]? {
        try list(name)?.map { try need($0.string) }
    }

    func sln(_ name: String) throws -> [String?]? {
        try list(name)?.map { $0.isNull ? nil : try need($0.string) }
    }

    private func whole(_ value: Json) throws -> Int {
        guard case .number(let digits) = value, let number = Int(digits) else { throw OtherType() }
        return number
    }

    private func double(_ value: Json) throws -> Double {
        guard case .number(let digits) = value, let number = Double(digits) else { throw OtherType() }
        return number
    }

    func i(_ name: String) throws -> Int? { try given(name).map(whole) }

    func il(_ name: String) throws -> [Int]? { try list(name)?.map(whole) }

    func n(_ name: String) throws -> Double? { try given(name).map(double) }

    func b(_ name: String) throws -> Bool? {
        guard let value = given(name) else { return nil }
        guard case .bool(let yes) = value else { throw OtherType() }
        return yes
    }

    /// The vectors give times to the microsecond, which the date formatter
    /// cuts short, so the fraction is added by hand.
    func t(_ name: String) throws -> Date? {
        try s(name).map { text in
            var whole = text
            var fraction = 0.0
            if let dot = text.firstIndex(of: ".") {
                let digits = text[text.index(after: dot)...].prefix(while: \.isNumber)
                fraction = try need(Double("0.\(digits)"))
                whole.removeSubrange(dot..<digits.endIndex)
            }
            let date = try need(Limits.date(whole))
            // Half a microsecond more, as the SDK rounds down.
            return fraction == 0 ? date : date.addingTimeInterval(fraction + 0.000_000_5)
        }
    }

    private func map<T>(_ name: String, _ read: (Json) throws -> T) throws -> [String: T]? {
        guard let value = given(name) else { return nil }
        var out: [String: T] = [:]
        for member in try need(value.members) { out[member.name] = try read(member.value) }
        return out
    }

    func sm(_ name: String) throws -> [String: String]? { try map(name) { try need($0.string) } }

    func nm(_ name: String) throws -> [String: Double]? { try map(name, double) }

    func lm(_ name: String) throws -> [String: Int]? { try map(name, whole) }

    func signer(_ name: String) throws -> RecordSigner {
        NamedSigner(did: try need(s(name)), key: key)
    }
}

/// One text for one value: members in order of their names, and each number in
/// one spelling. A whole number stays apart from one with a fraction.
private func plain(_ value: Json) -> String {
    switch value {
    case .null: return "null"
    case .bool(let yes): return String(yes)
    case .number(let digits):
        guard digits.contains(where: { ".eE".contains($0) }), let number = Double(digits) else { return digits }
        return "f" + String(number + 0.0)
    case .string: return value.text
    case .array(let items): return "[" + items.map(plain).joined(separator: ",") + "]"
    case .object(let members):
        let sorted = members.sorted { $0.name.utf8.lexicographicallyPrecedes($1.name.utf8) }
        return "{" + sorted.map { Json.string($0.name).text + ":" + plain($0.value) }.joined(separator: ",") + "}"
    }
}

private func without(_ value: Json, _ names: [String]) -> Json {
    .object((value.members ?? []).filter { !names.contains($0.name) })
}

final class PacingVectorsTests: XCTestCase {
    private func vector(_ part: String) throws -> Json {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "pacing-\(part)", withExtension: "json"))
        // One case nests deeper than the SDK reads, so the file is read deeper.
        return try JsonReader.read(String(contentsOf: url, encoding: .utf8), deepest: 512)
    }

    private func text(_ got: CensusAnswer) throws -> Json {
        var census = Json.null
        if let made = got.census {
            census = made.json.with("commitment", try JsonReader.read(made.commitment))
        }
        return .object([Json.Member("census", census), Json.Member("reasons", .array(got.reasons.map(Json.string)))])
    }

    /// The census, the pace and permission to load.
    private func quorumWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.census.buildCensus":
            return { try self.text(try Pacing.buildCensus(try c.need(c.s("operator")), enrollments: try c.need(c.l("enrollments")), publicKeys: try c.need(c.sm("publicKeys")), postQuantumJson: c.proofs)) }
        case "pacing.census.chainCensus":
            let prior = try Census(try c.need(c.request["prior"]))
            return { try self.text(try Pacing.chainCensus(prior, period: try c.need(c.s("period")), enrollments: try c.need(c.l("enrollments")), decommissions: try c.need(c.l("decommissions")), priorEnrollments: try c.need(c.l("priorEnrollments")), publicKeys: try c.need(c.sm("publicKeys")), postQuantumJson: c.proofs)) }
        case "pacing.pace.verifyEpoch":
            return { .array((try Pacing.verifyEpoch(try c.need(c.j("record")), endorsements: try c.need(c.l("endorsements")), policy: try c.policy(), holderPublicKeys: try c.need(c.sm("holderPublicKeys")), postQuantumJson: c.proofs)).map(Json.string)) }
        case "pacing.loadAuth.checkLoad":
            let tensors = try limitList(c.request["tensors"]).map { one in
                (name: try c.need(one["name"]?.string), bytes: try c.need(Data(base64Encoded: try c.need(one["bytes"]?.string))))
            }
            return {
                let got = try Pacing.checkLoad(
                    record: try c.need(c.j("record")), endorsements: try c.need(c.l("endorsements")),
                    policy: try c.policy(), holderPublicKeys: try c.need(c.sm("holderPublicKeys")), tensors: tensors,
                    deploymentClass: try c.need(c.s("deploymentClass")), at: try c.t("at"), postQuantumJson: c.proofs)
                return .object([
                    Json.Member("admitted", .bool(got.admitted)),
                    Json.Member("envelope", try JsonReader.read(got.envelope)),
                    Json.Member("reasons", .array(got.reasons.map(Json.string))),
                    Json.Member("standing", .number(String(got.standing))),
                ])
            }
        default: return nil
        }
    }

    private func orderingWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.ordering.headFailure":
            let a0 = try c.need(c.j("log"))
            return { Json.text(try PacingOrdering.logHeadFailure(log: a0)) }
        case "pacing.ordering.currentSize":
            let a0 = try c.need(c.j("log"))
            return { (try PacingOrdering.logCurrentSize(log: a0)).map { .number(String($0)) } ?? .null }
        case "pacing.ordering.verifiedHead":
            let a0 = try c.need(c.j("log"))
            let a1 = try c.need(c.j("treeHead"))
            return { try (try PacingOrdering.verifiedLogHead(log: a0, treeHead: a1)).map(JsonReader.read) ?? .null }
        case "pacing.ordering.consistentWithHead":
            let a0 = try c.need(c.j("log"))
            let a1 = try c.need(c.j("treeHead"))
            let a2 = try c.need(c.j("proof"))
            return { .bool(try PacingOrdering.consistentWithLogHead(log: a0, treeHead: a1, proof: a2)) }
        case "pacing.ordering.logEvidence":
            let a0 = try c.need(c.sl("logDigests"))
            let a1 = try c.need(c.i("index"))
            let a2 = try c.need(c.j("treeHead"))
            let a3 = try c.j("trustedHead")
            let a4 = try c.j("entry")
            return { try JsonReader.read(try PacingOrdering.logEvidence(logDigests: a0, index: a1, treeHead: a2, trustedHead: a3, entry: a4)) }
        case "pacing.ordering.scanEvidence":
            let a0 = try c.need(c.sl("logDigests"))
            let a1 = try c.need(c.l("entries"))
            let a2 = try c.need(c.j("treeHead"))
            let a3 = try c.j("trustedHead")
            let a4 = try c.b("everyIndex")
            return { try JsonReader.read(try PacingOrdering.scanEvidence(logDigests: a0, entries: a1, treeHead: a2, trustedHead: a3, everyIndex: a4)) }
        case "pacing.ordering.asRecord":
            let a0 = try c.need(c.j("entry"))
            return { try (try PacingOrdering.recordFromEntry(entry: a0)).map(JsonReader.read) ?? .null }
        case "pacing.ordering.isOpaque":
            let a0 = try c.need(c.j("entry"))
            return { .bool(try PacingOrdering.isOpaqueEntry(entry: a0)) }
        case "pacing.ordering.signedForm":
            let a0 = try c.need(c.j("record"))
            return { try (try PacingOrdering.signedForm(record: a0)).map(JsonReader.read) ?? .null }
        case "pacing.ordering.positionKey":
            let a0 = try c.need(c.j("record"))
            return { Json.text(try PacingOrdering.positionKey(record: a0)) }
        case "pacing.ordering.contentKey":
            let a0 = try c.need(c.j("record"))
            return { Json.text(try PacingOrdering.contentKey(record: a0)) }
        case "pacing.ordering.provenPositions":
            let a0 = try c.need(c.j("log"))
            let a1 = try c.need(c.j("entry"))
            let a2 = try c.need(c.j("evidence"))
            return { try JsonReader.read(try PacingOrdering.provenPositions(log: a0, entry: a1, evidence: a2)) }
        case "pacing.ordering.provePosition":
            let a0 = try c.need(c.j("log"))
            let a1 = try c.need(c.j("record"))
            let a2 = try c.need(c.j("evidence"))
            return { try (try PacingOrdering.provePosition(log: a0, record: a1, evidence: a2)).map(JsonReader.read) ?? .null }
        case "pacing.ordering.readLog":
            let a0 = try c.need(c.j("log"))
            let a1 = try c.j("entries")
            let a2 = try c.il("digestEntries")
            return { try JsonReader.read(try PacingOrdering.readLog(log: a0, entries: a1, digestEntries: a2)) }
        case "pacing.ordering.assertedIndex":
            let a0 = try c.need(c.j("subject"))
            let a1 = try c.s("field")
            return { (try PacingOrdering.assertedIndex(subject: a0, field: a1)).map { .number(String($0)) } ?? .null }
        case "pacing.ordering.claimedIndexConflicts":
            let a0 = try c.need(c.j("subject"))
            let a1 = try c.need(c.i("proven"))
            let a2 = try c.s("field")
            return { .bool(try PacingOrdering.claimedIndexConflicts(subject: a0, proven: a1, field: a2)) }
        case "pacing.ordering.evidenceFor":
            let a0 = try c.need(c.j("evidence"))
            let a1 = try c.need(c.j("record"))
            return { try (try PacingOrdering.evidenceFor(evidence: a0, record: a1)).map(JsonReader.read) ?? .null }
        default: return nil
        }
    }

    private func recursionWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.recursion.authorshipCredential":
            let signer = try c.signer("author")
            let a0 = try c.need(c.s("artifactDigest"))
            let a1 = try c.need(c.s("authorClass"))
            let a2 = try c.s("custodyClass")
            let a3 = try c.s("authorizedBy")
            let a4 = try c.sl("derivedFrom")
            let a5 = try c.s("artifactClass")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRecursion.authorshipCredential(signer, artifactDigest: a0, authorClass: a1, custodyClass: a2, authorizedBy: a3, derivedFrom: a4, artifactClass: a5, now: at)) }
        case "pacing.recursion.humanReview":
            let signer = try c.signer("reviewer")
            let a0 = try c.need(c.s("artifactDigest"))
            let a1 = try c.s("custodyClass")
            let a2 = try c.s("statement")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRecursion.humanReview(signer, artifactDigest: a0, custodyClass: a1, statement: a2, now: at)) }
        case "pacing.recursion.distances":
            let a0 = try c.need(c.l("graph"))
            let a1 = try c.need(c.sl("artifacts"))
            return { try JsonReader.read(try PacingRecursion.humanDistances(graph: a0, artifacts: a1, postQuantumJson: c.proofs)) }
        case "pacing.recursion.stepCredential":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.s("stepId"))
            let a1 = try c.need(c.sl("inputs"))
            let a2 = try c.need(c.l("graph"))
            let a3 = try c.need(c.i("bound"))
            let a4 = try c.nm("classBounds")
            let a5 = try c.s("policyReference")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRecursion.pipelineStepCredential(signer, stepId: a0, inputs: a1, graph: a2, bound: a3, classBounds: a4, policyReference: a5, now: at, postQuantumJson: c.proofs)) }
        case "pacing.recursion.checkStep":
            let a0 = try c.need(c.j("step"))
            let a1 = try c.need(c.s("operatorPublicKey"))
            let a2 = try c.need(c.l("graph"))
            let a3 = try c.i("bound")
            let a4 = try c.nm("classBounds")
            return { .array((try PacingRecursion.checkPipelineStep(step: a0, operatorPublicKey: a1, graph: a2, bound: a3, classBounds: a4, postQuantumJson: c.proofs)).map(Json.string)) }
        default: return nil
        }
    }

    private func fuseWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.fuse.requiredSteps":
            let a0 = try c.need(c.n("increment"))
            let a1 = try c.j("parameters")
            return { .number(String(try PacingFuse.requiredDelaySteps(increment: a0, parameters: a1))) }
        case "pacing.fuse.deriveSeed":
            let a0 = try c.need(c.s("logRoot"))
            let a1 = try c.need(c.s("registrationDigest"))
            return { .string(try PacingFuse.deriveDelaySeed(logRoot: a0, registrationDigest: a1)) }
        case "pacing.fuse.evaluate":
            let a0 = try c.need(c.s("seed"))
            let a1 = try c.need(c.i("steps"))
            let a2 = try c.i("checkpointInterval")
            return { try JsonReader.read(try PacingFuse.evaluateDelay(seed: a0, steps: a1, checkpointInterval: a2)) }
        case "pacing.fuse.verify":
            let a0 = try c.need(c.s("seed"))
            let a1 = try c.need(c.i("steps"))
            let a2 = try c.need(c.j("proof"))
            return { .bool(try PacingFuse.verifyDelay(seed: a0, steps: a1, proof: a2)) }
        case "pacing.fuse.advancementCredential":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.s("stepId"))
            let a1 = try c.need(c.n("increment"))
            let a2 = try c.need(c.n("referencePoint"))
            let a3 = try c.need(c.n("measurement"))
            let a4 = try c.need(c.s("logRoot"))
            let a5 = try c.need(c.s("registrationDigest"))
            let a6 = try c.j("parameters")
            let a7 = try c.i("checkpointInterval")
            let a8 = try c.s("deploymentClass")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingFuse.advancementCredential(signer, stepId: a0, increment: a1, referencePoint: a2, measurement: a3, logRoot: a4, registrationDigest: a5, parameters: a6, checkpointInterval: a7, deploymentClass: a8, now: at)) }
        case "pacing.fuse.checkAdvancement":
            let a0 = try c.need(c.j("credential"))
            let a1 = try c.need(c.s("operatorPublicKey"))
            let a2 = try c.need(c.s("logRoot"))
            let a3 = try c.need(c.s("registrationDigest"))
            let a4 = try c.j("parameters")
            let a5 = try c.n("expectedIncrement")
            let a6 = try c.n("maxCheckpointInterval")
            return { .array((try PacingFuse.checkAdvancement(credential: a0, operatorPublicKey: a1, logRoot: a2, registrationDigest: a3, parameters: a4, expectedIncrement: a5, maxCheckpointInterval: a6, postQuantumJson: c.proofs)).map(Json.string)) }
        case "pacing.fuse.stageUnlock":
            let a0 = try c.need(c.n("cumulativeSteps"))
            let a1 = try c.need(c.l("stages"))
            return { .array((try PacingFuse.stageUnlock(cumulativeSteps: a0, stages: a1)).map(Json.string)) }
        default: return nil
        }
    }

    private func dissentWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.dissent.concernObject":
            let a0 = try c.need(c.s("subjectDescriptor"))
            let a1 = try c.need(c.s("statement"))
            let a2 = try c.j("evidenceAnchors")
            let a3 = try c.sl("releaseConditions")
            let a4 = try c.t("timeLock")
            let a5 = try c.i("corroborationThreshold")
            let a6 = try c.i("maxGapSeconds")
            return { try JsonReader.read(try PacingDissent.concernObject(subjectDescriptor: a0, statement: a1, evidenceAnchors: a2, releaseConditions: a3, timeLock: a4, corroborationThreshold: a5, maxGapSeconds: a6)) }
        case "pacing.dissent.subjectTag":
            let a0 = try c.need(c.s("subjectDescriptor"))
            let a1 = try c.need(c.s("registrySalt"))
            return { .string(try PacingDissent.subjectTag(subjectDescriptor: a0, registrySalt: a1)) }
        case "pacing.dissent.sealConcern":
            let a0 = try c.need(c.j("concern"))
            let a1 = try c.need(c.s("escrowPublicKey"))
            return { try JsonReader.read(try PacingDissent.sealConcern(concern: a0, escrowPublicKey: a1)) }
        case "pacing.dissent.unsealConcern":
            let a0 = try c.need(c.j("sealed"))
            let a1 = try c.need(c.s("escrowPrivateKey"))
            return { try JsonReader.read(try PacingDissent.unsealConcern(sealed: a0, escrowPrivateKey: a1)) }
        case "pacing.dissent.escrowKeypair":
            return { try JsonReader.read(try PacingDissent.escrowKeypair()) }
        case "pacing.dissent.registerConcern":
            let a0 = try c.need(c.j("concern"))
            let a1 = try c.need(c.s("escrowPublicKey"))
            let a2 = try c.need(c.s("registrySalt"))
            let a3 = try c.s("blinding")
            return { try JsonReader.read(try PacingDissent.registerConcern(concern: a0, escrowPublicKey: a1, registrySalt: a2, blinding: a3)) }
        case "pacing.dissent.corroborationCount":
            let a0 = try c.need(c.l("entries"))
            let a1 = try c.need(c.s("tag"))
            let a2 = try c.sm("authors")
            return { .number(String(try PacingDissent.corroborationCount(entries: a0, tag: a1, authors: a2))) }
        case "pacing.dissent.livenessChain":
            let a0 = try c.s("commitment")
            let a1 = try c.t("lastSeen")
            let a2 = try c.t("now")
            return { try JsonReader.read(try PacingDissent.livenessChain(commitment: a0, lastSeen: a1, now: a2)) }
        case "pacing.dissent.pulse":
            let a0 = try c.need(c.j("chain"))
            let a1 = try c.need(c.s("secret"))
            let a2 = try c.need(c.s("nextSecret"))
            let a3 = try c.t("atTime")
            let a4 = try c.t("now")
            return { try JsonReader.read(try PacingDissent.pulseLivenessChain(chain: a0, secret: a1, nextSecret: a2, atTime: a3, now: a4)) }
        case "pacing.dissent.lapsed":
            let a0 = try c.need(c.j("chain"))
            let a1 = try c.need(c.i("maxGapSeconds"))
            let a2 = try c.t("atTime")
            return { .bool(try PacingDissent.livenessLapsed(chain: a0, maxGapSeconds: a1, atTime: a2)) }
        case "pacing.dissent.evaluateRelease":
            let a0 = try c.need(c.j("concern"))
            let a1 = try c.b("authorReleased")
            let a2 = try c.b("escrowQuorumReleased")
            let a3 = try c.l("registryEntries")
            let a4 = try c.s("tag")
            let a5 = try c.j("liveness")
            let a6 = try c.i("maxGapSeconds")
            let a7 = try c.t("atTime")
            let a8 = try c.sm("registryAuthors")
            return { try JsonReader.read(try PacingDissent.evaluateConcernRelease(concern: a0, authorReleased: a1, escrowQuorumReleased: a2, registryEntries: a3, tag: a4, liveness: a5, maxGapSeconds: a6, atTime: a7, registryAuthors: a8)) }
        case "pacing.dissent.verifyRelease":
            let a0 = try c.need(c.j("revealedConcern"))
            let a1 = try c.need(c.s("blinding"))
            let a2 = try c.need(c.j("registrationEntry"))
            return { .array((try PacingDissent.verifyConcernRelease(revealedConcern: a0, blinding: a1, registrationEntry: a2)).map(Json.string)) }
        default: return nil
        }
    }

    private func preregWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.prereg.configurationDigest":
            let a0 = try c.need(c.j("configuration"))
            return { .string(try PacingPrereg.configurationDigest(configuration: a0)) }
        case "pacing.prereg.evaluationPlanDigest":
            let a0 = try c.need(c.j("evaluationPlan"))
            return { .string(try PacingPrereg.evaluationPlanDigest(evaluationPlan: a0)) }
        case "pacing.prereg.registrationDigest":
            let a0 = try c.need(c.j("registration"))
            return { .string(try PacingPrereg.stepRegistrationDigest(registration: a0)) }
        case "pacing.prereg.registerStep":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.s("stepId"))
            let a1 = try c.need(c.j("configuration"))
            let a2 = try c.need(c.j("evaluationPlan"))
            let a3 = try c.need(c.i("minSeconds"))
            let a4 = try c.need(c.sl("objectionAuthorities"))
            let a5 = try c.t("opensAt")
            let a6 = try c.s("supersedes")
            let a7 = try c.j("logReference")
            return { try JsonReader.read(try PacingPrereg.registerStep(signer, stepId: a0, configuration: a1, evaluationPlan: a2, minSeconds: a3, objectionAuthorities: a4, opensAt: a5, supersedes: a6, logReference: a7)) }
        case "pacing.prereg.objectToStep":
            let signer = try c.signer("objector")
            let a0 = try c.need(c.j("registration"))
            let a1 = try c.need(c.s("reasonCode"))
            let a2 = try c.s("statement")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingPrereg.objectToStep(signer, registration: a0, reasonCode: a1, statement: a2, now: at)) }
        case "pacing.prereg.issueExecution":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.j("registration"))
            let a1 = try c.i("logIndex")
            let a2 = try c.n("logTreeSize")
            let a3 = try c.sl("inclusionProof")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingPrereg.issueExecution(signer, registration: a0, logIndex: a1, logTreeSize: a2, inclusionProof: a3, now: at)) }
        case "pacing.prereg.windowClosesAt":
            let a0 = try c.need(c.j("registration"))
            return { .string(try PacingPrereg.objectionWindowClosesAt(registration: a0)) }
        case "pacing.prereg.decideAdmission":
            let a0 = try c.need(c.j("execution"))
            let a1 = try c.need(c.j("registration"))
            let a2 = try c.need(c.j("submittedConfiguration"))
            let a3 = try c.s("operatorPublicKey")
            let a4 = try c.l("objections")
            let a5 = try c.sm("objectionPublicKeys")
            let a6 = try c.t("now")
            let a7 = try c.s("supersededBy")
            let a8 = try c.j("log")
            let a9 = try c.j("registrationEvidence")
            let a10 = try c.t("firstSeen")
            let a11 = try c.i("minWindowSeconds")
            let a12 = try c.b("allowAssertedOrdering")
            return { try JsonReader.read(try PacingPrereg.decideStepAdmission(execution: a0, registration: a1, submittedConfiguration: a2, operatorPublicKey: a3, objections: a4, objectionPublicKeys: a5, now: a6, supersededBy: a7, log: a8, registrationEvidence: a9, firstSeen: a10, minWindowSeconds: a11, allowAssertedOrdering: a12, postQuantumJson: c.proofs)) }
        case "pacing.prereg.publishResults":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.j("registration"))
            let a1 = try c.need(c.j("results"))
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingPrereg.publishStepResults(signer, registration: a0, results: a1, now: at)) }
        case "pacing.prereg.checkResults":
            let a0 = try c.need(c.j("results"))
            let a1 = try c.need(c.j("registration"))
            let a2 = try c.need(c.s("operatorPublicKey"))
            return { .array((try PacingPrereg.checkStepResults(results: a0, registration: a1, operatorPublicKey: a2, postQuantumJson: c.proofs)).map(Json.string)) }
        default: return nil
        }
    }

    private func redlineWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.redline.threshold":
            let a0 = try c.need(c.j("threshold"))
            return { try JsonReader.read(try PacingRedline.redlineThreshold(threshold: a0)) }
        case "pacing.redline.thresholdFromDict":
            let a0 = try c.need(c.j("value"))
            return { try JsonReader.read(try PacingRedline.redlineThresholdFromValue(value: a0)) }
        case "pacing.redline.crossed":
            let a0 = try c.need(c.j("threshold"))
            let a1 = try c.need(c.n("measured"))
            return { .bool(try PacingRedline.thresholdCrossed(threshold: a0, measured: a1)) }
        case "pacing.redline.commitPolicy":
            let a0 = try c.need(c.l("thresholds"))
            let a1 = try c.sm("blindings")
            return { try JsonReader.read(try PacingRedline.commitRedlinePolicy(thresholds: a0, blindings: a1)) }
        case "pacing.redline.policyRoot":
            let a0 = try c.need(c.j("policy"))
            return { try JsonReader.read(try PacingRedline.redlinePolicyRoot(policy: a0)) }
        case "pacing.redline.openThreshold":
            let a0 = try c.need(c.j("policy"))
            let a1 = try c.need(c.s("name"))
            return { try JsonReader.read(try PacingRedline.openThreshold(policy: a0, name: a1)) }
        case "pacing.redline.verifyOpen":
            let a0 = try c.need(c.j("reveal"))
            let a1 = try c.need(c.j("policy"))
            let a2 = try c.need(c.s("operatorPublicKey"))
            return { .array((try PacingRedline.verifyOpenedThreshold(reveal: a0, policy: a1, operatorPublicKey: a2, postQuantumJson: c.proofs)).map(Json.string)) }
        case "pacing.redline.publishPolicy":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.j("policy"))
            let a1 = try c.i("logIndex")
            let a2 = try c.s("supersedes")
            let a3 = try c.i("supersedesIndex")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRedline.publishRedlinePolicy(signer, policy: a0, logIndex: a1, supersedes: a2, supersedesIndex: a3, now: at)) }
        case "pacing.redline.measurementRecord":
            let signer = try c.signer("evaluator")
            let a0 = try c.need(c.s("measurement"))
            let a1 = try c.need(c.n("value"))
            let a2 = try c.need(c.s("subjectOfMeasurement"))
            let a3 = try c.i("logIndex")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRedline.measurementRecord(signer, measurement: a0, value: a1, subjectOfMeasurement: a2, logIndex: a3, now: at)) }
        case "pacing.redline.checkOrdering":
            let a0 = try c.need(c.j("policy"))
            let a1 = try c.need(c.j("measurement"))
            let a2 = try c.s("operatorPublicKey")
            let a3 = try c.need(c.s("evaluatorPublicKey"))
            let a4 = try c.sln("operatorPublicKeys")
            let a5 = try c.s("operatorDid")
            let a6 = try c.j("log")
            let a7 = try c.l("logEntries")
            let a8 = try c.il("digestEntries")
            let a9 = try c.l("policyHistory")
            let a10 = try c.b("allowAssertedOrdering")
            return { try JsonReader.read(try PacingRedline.checkRedlineOrdering(policy: a0, measurement: a1, operatorPublicKey: a2, evaluatorPublicKey: a3, operatorPublicKeys: a4, operatorDid: a5, log: a6, logEntries: a7, digestEntries: a8, policyHistory: a9, allowAssertedOrdering: a10, postQuantumJson: c.proofs)) }
        case "pacing.redline.verifyAmendmentChain":
            let a0 = try c.need(c.l("credentials"))
            let a1 = try c.need(c.s("operatorPublicKey"))
            let a2 = try c.j("log")
            let a3 = try c.j("evidence")
            let a4 = try c.b("allowAssertedOrdering")
            return { try JsonReader.read(try PacingRedline.verifyPolicyAmendments(credentials: a0, operatorPublicKey: a1, log: a2, evidence: a3, allowAssertedOrdering: a4, postQuantumJson: c.proofs)) }
        default: return nil
        }
    }

    private func disclosureWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.disclosure.openRound":
            let signer = try c.signer("convenor")
            let a0 = try c.need(c.s("roundId"))
            let a1 = try c.need(c.sl("participants"))
            let a2 = try c.need(c.j("schema"))
            let a3 = try c.need(c.i("closingIndex"))
            let a4 = try c.need(c.i("revealIndex"))
            let a5 = try c.need(c.s("predicate"))
            let a6 = try c.s("mode")
            let a7 = try c.n("referenceValue")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingDisclosure.openDisclosureRound(signer, roundId: a0, participants: a1, schema: a2, closingIndex: a3, revealIndex: a4, predicate: a5, mode: a6, referenceValue: a7, now: at)) }
        case "pacing.disclosure.descriptorDigest":
            let a0 = try c.need(c.j("descriptor"))
            return { .string(try PacingDisclosure.descriptorDigest(descriptor: a0)) }
        case "pacing.disclosure.commitmentPayload":
            let a0 = try c.need(c.s("round"))
            let a1 = try c.need(c.s("participant"))
            let a2 = try c.need(c.s("descriptor"))
            let a3 = try c.need(c.n("value"))
            return { try JsonReader.read(try PacingDisclosure.measurementCommitmentPayload(round: a0, participant: a1, descriptor: a2, value: a3)) }
        case "pacing.disclosure.commitMeasurement":
            let signer = try c.signer("participant")
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.n("value"))
            let a2 = try c.need(c.s("blinding"))
            let a3 = try c.i("logIndex")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingDisclosure.commitMeasurement(signer, descriptor: a0, value: a1, blinding: a2, logIndex: a3, now: at)) }
        case "pacing.disclosure.revealMeasurement":
            let signer = try c.signer("participant")
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.n("value"))
            let a2 = try c.need(c.s("blinding"))
            let a3 = try c.i("logIndex")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingDisclosure.revealMeasurement(signer, descriptor: a0, value: a1, blinding: a2, logIndex: a3, now: at)) }
        case "pacing.disclosure.isClosed":
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.i("logSize"))
            return { .bool(try PacingDisclosure.disclosureRoundClosed(descriptor: a0, logSize: a1)) }
        case "pacing.disclosure.collectRound":
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.l("commitments"))
            let a2 = try c.need(c.l("reveals"))
            let a3 = try c.need(c.sm("participantPublicKeys"))
            let a4 = try c.need(c.s("convenorPublicKey"))
            let a5 = try c.i("logSize")
            let a6 = try c.j("log")
            let a7 = try c.j("evidence")
            let a8 = try c.b("allowAssertedOrdering")
            return { try JsonReader.read(try PacingDisclosure.collectDisclosureRound(descriptor: a0, commitments: a1, reveals: a2, participantPublicKeys: a3, convenorPublicKey: a4, logSize: a5, log: a6, evidence: a7, allowAssertedOrdering: a8, postQuantumJson: c.proofs)) }
        case "pacing.disclosure.closureRecord":
            let signer = try c.signer("signer")
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.j("state"))
            let a2 = try c.need(c.i("logSize"))
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingDisclosure.disclosureClosureRecord(signer, descriptor: a0, state: a1, logSize: a2, now: at)) }
        case "pacing.disclosure.evaluatePredicate":
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.j("state"))
            let a2 = try c.n("threshold")
            return { try JsonReader.read(try PacingDisclosure.evaluateDisclosurePredicate(descriptor: a0, state: a1, threshold: a2)) }
        case "pacing.disclosure.absoluteFromOrdinal":
            let a0 = try c.need(c.j("descriptor"))
            let a1 = try c.need(c.n("difference"))
            return { .number(String(try PacingDisclosure.absoluteFromOrdinal(descriptor: a0, difference: a1))) }
        default: return nil
        }
    }

    private func oversightWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.oversight.receiptKey":
            let a0 = try c.need(c.s("performer"))
            let a1 = try c.need(c.s("nonce"))
            return { .string(try PacingOversight.oversightReceiptKey(performer: a0, nonce: a1)) }
        case "pacing.oversight.oversightReceipt":
            let signer = try c.signer("performer")
            let a0 = try c.need(c.s("workClass"))
            let a1 = try c.need(c.n("measure"))
            let a2 = try c.need(c.s("period"))
            let a3 = try c.need(c.sl("artifactDigests"))
            let a4 = try c.need(c.s("nonce"))
            let a5 = try c.s("independence")
            let a6 = try c.s("unit")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingOversight.oversightReceipt(signer, workClass: a0, measure: a1, period: a2, artifactDigests: a3, nonce: a4, independence: a5, unit: a6, now: at)) }
        case "pacing.oversight.register":
            let a0 = try c.j("ledger")
            let a1 = try c.need(c.s("key"))
            let a2 = try c.need(c.n("measure"))
            return { try JsonReader.read(try PacingOversight.registerOversightMeasure(ledger: a0, key: a1, measure: a2)) }
        case "pacing.oversight.available":
            let a0 = try c.j("ledger")
            let a1 = try c.need(c.s("key"))
            let a2 = try c.need(c.n("measure"))
            return { .number(String(try PacingOversight.availableOversight(ledger: a0, key: a1, measure: a2))) }
        case "pacing.oversight.spend":
            let a0 = try c.j("ledger")
            let a1 = try c.need(c.s("key"))
            let a2 = try c.need(c.n("amount"))
            return { try JsonReader.read(try PacingOversight.spendOversight(ledger: a0, key: a1, amount: a2)) }
        case "pacing.oversight.accumulate":
            let a0 = try c.need(c.l("receipts"))
            let a1 = try c.need(c.sl("stepArtifacts"))
            let a2 = try c.need(c.s("period"))
            let a3 = try c.need(c.sm("publicKeys"))
            let a4 = try c.j("ledger")
            let a5 = try c.nm("classWeights")
            let a6 = try c.nm("independenceWeights")
            return { try JsonReader.read(try PacingOversight.accumulateOversight(receipts: a0, stepArtifacts: a1, period: a2, publicKeys: a3, ledger: a4, classWeights: a5, independenceWeights: a6, postQuantumJson: c.proofs)) }
        case "pacing.oversight.checkRatio":
            let a0 = try c.need(c.n("computeMeasure"))
            let a1 = try c.need(c.j("accumulation"))
            let a2 = try c.need(c.n("ratio"))
            let a3 = try c.nm("classFloors")
            return { .array((try PacingOversight.checkOversightRatio(computeMeasure: a0, accumulation: a1, ratio: a2, classFloors: a3)).map(Json.string)) }
        case "pacing.oversight.authorizeStep":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.s("stepId"))
            let a1 = try c.need(c.n("computeMeasure"))
            let a2 = try c.need(c.j("accumulation"))
            let a3 = try c.need(c.n("ratio"))
            let a4 = try c.need(c.j("ledger"))
            let a5 = try c.s("policyReference")
            let a6 = try c.nm("classFloors")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingOversight.authorizeOversightStep(signer, stepId: a0, computeMeasure: a1, accumulation: a2, ratio: a3, ledger: a4, policyReference: a5, classFloors: a6, now: at)) }
        case "pacing.oversight.verifyAuthorization":
            let a0 = try c.need(c.j("authorization"))
            let a1 = try c.need(c.s("publicKey"))
            let a2 = try c.n("expectedRatio")
            return { .array((try PacingOversight.verifyOversightAuthorization(authorization: a0, publicKey: a1, expectedRatio: a2, expectedStep: try c.s("expectedStep"), postQuantumJson: c.proofs)).map(Json.string)) }
        case "pacing.oversight.receiptNonces":
            let a0 = try c.need(c.l("receipts"))
            return { .array((try PacingOversight.receiptNonces(receipts: a0)).map(Json.string)) }
        default: return nil
        }
    }

    private func custodyWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.custody.computeMandate":
            let signer = try c.signer("issuer")
            let a0 = try c.need(c.s("operator"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.need(c.i("envelope"))
            let a3 = try c.i("perWorkloadCeiling")
            let a4 = try c.lm("providerEnvelopes")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingCustody.computeMandate(signer, operatorDid: a0, period: a1, envelope: a2, perWorkloadCeiling: a3, providerEnvelopes: a4, now: at)) }
        case "pacing.custody.mandateId":
            let a0 = try c.need(c.j("mandate"))
            return { .string(try PacingCustody.mandateId(mandate: a0)) }
        case "pacing.custody.allocationReceipt":
            let signer = try c.signer("signerDid")
            let a0 = try c.need(c.j("mandate"))
            let a1 = try c.need(c.s("workloadId"))
            let a2 = try c.need(c.s("period"))
            let a3 = try c.need(c.i("magnitude"))
            let a4 = try c.s("magnitudeCommitment")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingCustody.allocationReceipt(signer, mandate: a0, workloadId: a1, period: a2, magnitude: a3, magnitudeCommitment: a4, now: at)) }
        case "pacing.custody.admissionLimit":
            let a0 = try c.need(c.j("mandate"))
            let a1 = try c.need(c.s("mandatePublicKey"))
            let a2 = try c.need(c.s("providerDid"))
            let a3 = try c.i("tally")
            let a4 = try c.lm("admitted")
            return { try JsonReader.read(try PacingCustody.admissionLimit(mandate: a0, mandatePublicKey: a1, providerDid: a2, tally: a3, admitted: a4, postQuantumJson: c.proofs)) }
        case "pacing.custody.admit":
            let signer = try c.signer("signerDid")
            let a0 = try c.need(c.j("mandate"))
            let a1 = try c.need(c.s("mandatePublicKey"))
            let a2 = try c.need(c.s("providerDid"))
            let a3 = try c.need(c.s("workloadId"))
            let a4 = try c.need(c.s("period"))
            let a5 = try c.need(c.i("magnitude"))
            let a6 = try c.i("tally")
            let a7 = try c.lm("admitted")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingCustody.admitWorkload(signer, mandate: a0, mandatePublicKey: a1, providerDid: a2, workloadId: a3, period: a4, magnitude: a5, tally: a6, admitted: a7, now: at, postQuantumJson: c.proofs)) }
        case "pacing.custody.declaredLedger":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.s("period"))
            let a1 = try c.need(c.l("entries"))
            let a2 = try c.j("mandate")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingCustody.declaredComputeLedger(signer, period: a0, entries: a1, mandate: a2, now: at)) }
        case "pacing.custody.reconcile":
            let a0 = try c.need(c.j("ledger"))
            let a1 = try c.need(c.l("receipts"))
            let a2 = try c.need(c.s("operatorPublicKey"))
            let a3 = try c.need(c.sm("providerPublicKeys"))
            let a4 = try c.j("mandate")
            let a5 = try c.s("mandatePublicKey")
            let a6 = try c.i("tolerance")
            return { try JsonReader.read(try PacingCustody.reconcileCompute(ledger: a0, receipts: a1, operatorPublicKey: a2, providerPublicKeys: a3, mandate: a4, mandatePublicKey: a5, tolerance: a6, postQuantumJson: c.proofs)) }
        case "pacing.custody.providerAggregate":
            let signer = try c.signer("signerDid")
            let a0 = try c.need(c.s("counterparty"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.need(c.i("totalMagnitude"))
            let a3 = try c.i("workloadCount")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingCustody.providerAggregate(signer, counterparty: a0, period: a1, totalMagnitude: a2, workloadCount: a3, now: at)) }
        default: return nil
        }
    }

    private func restraintWrapper(_ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        switch rule {
        case "pacing.restraint.workloadCommitment":
            let a0 = try c.need(c.s("workloadId"))
            let a1 = try c.need(c.s("salt"))
            return { .string(try PacingRestraint.workloadCommitment(workloadId: a0, salt: a1)) }
        case "pacing.restraint.workRecord":
            let signer = try c.signer("device")
            let a0 = try c.need(c.s("censusCommitment"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.need(c.s("workload"))
            let a3 = try c.need(c.i("magnitude"))
            let a4 = try c.s("blinding")
            let a5 = try c.s("chainCommitment")
            let a6 = try c.s("chainReveal")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRestraint.workRecord(signer, censusCommitment: a0, period: a1, workload: a2, magnitude: a3, blinding: a4, chainCommitment: a5, chainReveal: a6, now: at)) }
        case "pacing.restraint.periodAccounting":
            let a0 = try c.need(c.j("census"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.l("records")
            let a3 = try c.l("absences")
            let a4 = try c.sm("priorCommitments")
            let a5 = try c.j("log")
            let a6 = try c.l("logEntries")
            let a7 = try c.il("digestEntries")
            let a8 = try c.sm("devicePublicKeys")
            let a9 = try c.s("operatorPublicKey")
            return { try JsonReader.read(try PacingRestraint.periodAccounting(census: a0, period: a1, records: a2, absences: a3, priorCommitments: a4, log: a5, logEntries: a6, digestEntries: a7, devicePublicKeys: a8, operatorPublicKey: a9, postQuantumJson: c.proofs)) }
        case "pacing.restraint.newSampleSeed":
            return { .string(try PacingRestraint.newSampleSeed()) }
        case "pacing.restraint.seedDigest":
            let a0 = try c.need(c.s("seed"))
            return { .string(try PacingRestraint.sampleSeedDigest(seed: a0)) }
        case "pacing.restraint.seedCommitment":
            let a0 = try c.need(c.s("seed"))
            let a1 = try c.need(c.s("period"))
            return { try JsonReader.read(try PacingRestraint.sampleSeedCommitment(seed: a0, period: a1)) }
        case "pacing.restraint.seedReveal":
            let a0 = try c.need(c.s("seed"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.j("accounting")
            return { try JsonReader.read(try PacingRestraint.sampleSeedReveal(seed: a0, period: a1, accounting: a2, postQuantumJson: c.proofs)) }
        case "pacing.restraint.sampleSeedFor":
            let a0 = try c.need(c.s("verifierSeed"))
            let a1 = try c.need(c.s("period"))
            let a2 = try c.need(c.s("periodRoot"))
            return { .string(try PacingRestraint.sampleSeedFor(verifierSeed: a0, period: a1, periodRoot: a2)) }
        case "pacing.restraint.sampleWorkloads":
            let a0 = try c.need(c.s("seedRoot"))
            let a1 = try c.need(c.sl("handles"))
            let a2 = try c.need(c.i("sampleSize"))
            return { .array((try PacingRestraint.sampleWorkloads(seedRoot: a0, handles: a1, sampleSize: a2)).map(Json.string)) }
        case "pacing.restraint.requiredSampleSize":
            let a0 = try c.need(c.i("workloadCount"))
            let a1 = try c.j("policy")
            return { .number(String(try PacingRestraint.requiredSampleSize(workloadCount: a0, policy: a1))) }
        case "pacing.restraint.buildOpenings":
            let a0 = try c.need(c.j("accounting"))
            let a1 = try c.need(c.j("perRecord"))
            return { try JsonReader.read(try PacingRestraint.buildRestraintOpenings(accounting: a0, perRecord: a1, postQuantumJson: c.proofs)) }
        case "pacing.restraint.attestRestraint":
            let signer = try c.signer("operator")
            let a0 = try c.need(c.j("accounting"))
            let a1 = try c.need(c.i("ceiling"))
            let a2 = try c.need(c.i("quota"))
            let a3 = try c.s("mode")
            let a4 = try c.l("openings")
            let a5 = try c.s("seedRoot")
            let a6 = try c.i("sampleSize")
            let a7 = try c.j("externalProof")
            let a8 = try c.j("totalOpening")
            let at = try c.t("validFrom")
            return { try JsonReader.read(try PacingRestraint.attestRestraint(signer, accounting: a0, ceiling: a1, quota: a2, mode: a3, openings: a4, seedRoot: a5, sampleSize: a6, externalProof: a7, totalOpening: a8, now: at, postQuantumJson: c.proofs)) }
        case "pacing.restraint.verifyRestraint":
            let a0 = try c.need(c.j("attestation"))
            let a1 = try c.need(c.s("operatorPublicKey"))
            let a2 = try c.need(c.j("accounting"))
            let a3 = try c.j("policy")
            let a4 = try c.s("sampleSeed")
            let a5 = try c.j("log")
            let a6 = try c.l("logEntries")
            let a7 = try c.il("digestEntries")
            let a8 = try c.sm("devicePublicKeys")
            let a9 = try c.j("proofResults")
            return { try JsonReader.read(try PacingRestraint.verifyRestraint(attestation: a0, operatorPublicKey: a1, accounting: a2, policy: a3, sampleSeed: a4, log: a5, logEntries: a6, digestEntries: a7, devicePublicKeys: a8, proofResults: a9, postQuantumJson: c.proofs)) }
        default: return nil
        }
    }

    private func wrapper(_ part: String, _ rule: String, _ c: PacingCase) throws -> (() throws -> Json)? {
        // These two take in the rules of every part.
        switch ["post_quantum", "released_5_0_0"].contains(part) ? String(rule.split(separator: ".")[1]) : part {
        case "census", "pace", "loadAuth": return try quorumWrapper(rule, c)
        case "ordering": return try orderingWrapper(rule, c)
        case "recursion": return try recursionWrapper(rule, c)
        case "fuse": return try fuseWrapper(rule, c)
        case "dissent": return try dissentWrapper(rule, c)
        case "prereg": return try preregWrapper(rule, c)
        case "redline": return try redlineWrapper(rule, c)
        case "disclosure": return try disclosureWrapper(rule, c)
        case "oversight": return try oversightWrapper(rule, c)
        case "custody": return try custodyWrapper(rule, c)
        case "restraint": return try restraintWrapper(rule, c)
        default: return nil
        }
    }

    /// What a sealed concern opens to is what the case says it must.
    private func opens(_ sealed: Json, _ file: Json, _ one: Json, _ name: String) throws {
        let key = try XCTUnwrap(file["escrowPrivateKey"]?.string)
        let concern = try PacingDissent.unsealConcern(sealed: sealed.text, escrowPrivateKey: key)
        XCTAssertEqual(plain(try JsonReader.read(concern)), plain(try XCTUnwrap(one["opens"])), name)
    }

    /// The credential without what a fresh signature and id change.
    private func unsigned(_ credential: Json) -> Json { without(credential, ["proof", "id"]) }

    private func same(_ rule: String, _ file: Json, _ one: Json, _ got: Json) throws {
        let name = "\(rule): \(one["name"]?.string ?? "")"
        let wanted = try XCTUnwrap(one["answer"])
        let kind = try XCTUnwrap(pacingAnswers[rule]).components(separatedBy: ":")
        let random = ["sealed", "entryDigest"]
        switch kind[0] {
        case "one":
            let value = try XCTUnwrap(wanted[kind[1]])
            if one["opens"] != nil {
                try opens(got, file, one, name)
            } else if kind[2] == "num" {
                guard case .number(let want) = value, case .number(let have) = got else {
                    return XCTFail(name)
                }
                XCTAssertEqual(Double(have), Double(want), name)
            } else {
                XCTAssertEqual(plain(got), plain(value), name)
            }
        case "cred":
            XCTAssertNotNil(got["proof"], name)
            XCTAssertEqual(plain(unsigned(got)), plain(unsigned(try XCTUnwrap(wanted["credential"]))), name)
        case "signin":
            var answer = got
            var expected = wanted
            if let credential = expected[kind[1]], !credential.isNull {
                let signed = try XCTUnwrap(answer[kind[1]])
                XCTAssertNotNil(signed["proof"], name)
                answer = answer.with(kind[1], unsigned(signed))
                expected = expected.with(kind[1], unsigned(credential))
            }
            XCTAssertEqual(plain(answer), plain(expected), name)
        default:
            // A Swift dictionary keeps no order, so devices named from one are
            // compared as a set.
            var got = got
            var wanted = wanted
            if let have = got["brokenContinuity"]?.strings, let want = wanted["brokenContinuity"]?.strings {
                got = got.with("brokenContinuity", .array(have.sorted().map(Json.string)))
                wanted = wanted.with("brokenContinuity", .array(want.sorted().map(Json.string)))
            }
            if one["opens"] != nil {
                try opens(try XCTUnwrap(got["sealed"]), file, one, name)
                XCTAssertEqual(plain(without(got, random)), plain(without(wanted, random)), name)
            } else {
                XCTAssertEqual(plain(got), plain(wanted), name)
            }
        }
    }

    func testEveryCaseHoldsAsARawCall() throws {
        for part in pacingParts {
            let file = try vector(part)
            let cases = limitList(file["cases"])
            XCTAssertFalse(cases.isEmpty, part)
            for one in cases {
                let request = try XCTUnwrap(one["request"])
                let name = "\(request["fn"]?.string ?? ""): \(one["name"]?.string ?? "")"
                if one["error"] != nil {
                    XCTAssertThrowsError(try limitsRules(requestJson: request.text), name)
                    continue
                }
                let got = try JsonReader.read(limitsRules(requestJson: request.text), deepest: 512)
                let wanted = try XCTUnwrap(one["answer"])
                if one["opens"] != nil {
                    let random = ["sealed", "entryDigest"]
                    try opens(try XCTUnwrap(got["sealed"]), file, one, name)
                    XCTAssertEqual(plain(without(got, random)), plain(without(wanted, random)), name)
                } else {
                    XCTAssertEqual(plain(got), plain(wanted), name)
                }
            }
        }
    }

    func testTheWrappersGiveTheSharedAnswers() throws {
        let key = try AgentIdentity.create()
        var called: Set<String> = []
        var inVectors: Set<String> = []
        var refusals = 0
        for part in pacingParts {
            let file = try vector(part)
            for one in limitList(file["cases"]) {
                let request = try XCTUnwrap(one["request"])
                let rule = try XCTUnwrap(request["fn"]?.string)
                let call: () throws -> Json
                do {
                    let found = try wrapper(part, rule, PacingCase(request: request, key: key))
                    call = try XCTUnwrap(found, "no wrapper for \(rule)")
                } catch is OtherType {
                    continue
                } catch where one["error"] != nil {
                    // A refused case may hold a value Swift's types cannot take.
                    continue
                }
                if one["error"] != nil {
                    // true: refused, with no fixed words.
                    let words = one["error"]?.string ?? ""
                    // A refusal comes out of the wrapper as an error, with Python's words.
                    let name = "\(rule): \(one["name"]?.string ?? "")"
                    XCTAssertThrowsError(try call(), name) { error in
                        var text = (error as? LocalizedError)?.errorDescription ?? "\(error)"
                        if case VouchError.Core(let message) = error { text = message }
                        // Foundation says no text contains the empty string.
                        XCTAssertTrue(words.isEmpty || text.contains(words), "\(name): \(text)")
                    }
                    refusals += 1
                    continue
                }
                inVectors.insert(rule)
                do {
                    try same(rule, file, one, try call())
                } catch {
                    XCTFail("\(rule): \(one["name"]?.string ?? ""): \(error)")
                }
                called.insert(rule)
            }
        }
        XCTAssertEqual(called, inVectors)
        XCTAssertGreaterThan(refusals, 0, "no refusal was played through a wrapper")
        // Two rules make fresh randomness, so the vectors hold no answer for them.
        XCTAssertEqual(
            Set(pacingAnswers.keys).subtracting(called),
            ["pacing.dissent.escrowKeypair", "pacing.restraint.newSampleSeed"])
        let pair = try JsonReader.read(PacingDissent.escrowKeypair())
        let sealed = try PacingDissent.sealConcern(
            concern: #"{"statement":"s"}"#, escrowPublicKey: try XCTUnwrap(pair["publicKey"]?.string))
        XCTAssertEqual(
            try PacingDissent.unsealConcern(sealed: sealed, escrowPrivateKey: try XCTUnwrap(pair["privateKey"]?.string)),
            #"{"statement":"s"}"#)
        XCTAssertEqual(try PacingRestraint.newSampleSeed().count, 43)
    }

    func testATextThatIsMoreThanOneValueIsRefused() {
        for text in [#"1,"proven":2"#, "{}} ", ""] {
            XCTAssertThrowsError(try PacingOrdering.signedForm(record: text), text)
        }
    }
}
