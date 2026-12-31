package signer

// Every case of every test-vectors/pacing/<part>.json, played through the
// public functions and compared exactly. The answers are Python's.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

type pacingRule struct {
	fn any
	// member is the answer's only member, when the function gives that alone.
	member string
	// positional is the request member the function takes as its argument.
	positional string
	// signer is the request member a builder fills with its signer's DID.
	signer string
}

var pacingRules = map[string]pacingRule{
	"ordering.headFailure":           {fn: LogHeadFailure, member: "reason", positional: "log"},
	"ordering.currentSize":           {fn: LogCurrentSize, member: "size", positional: "log"},
	"ordering.verifiedHead":          {fn: VerifiedLogHead, member: "subject"},
	"ordering.consistentWithHead":    {fn: ConsistentWithLogHead, member: "consistent"},
	"ordering.logEvidence":           {fn: LogEvidence, member: "evidence"},
	"ordering.scanEvidence":          {fn: ScanEvidence, member: "evidence"},
	"ordering.asRecord":              {fn: RecordFromEntry, member: "record", positional: "entry"},
	"ordering.isOpaque":              {fn: IsOpaqueEntry, member: "opaque", positional: "entry"},
	"ordering.signedForm":            {fn: SignedForm, member: "record", positional: "record"},
	"ordering.positionKey":           {fn: PositionKey, member: "key", positional: "record"},
	"ordering.contentKey":            {fn: ContentKey, member: "key", positional: "record"},
	"ordering.provenPositions":       {fn: ProvenPositions, member: "positions"},
	"ordering.provePosition":         {fn: ProvePosition, member: "position"},
	"ordering.readLog":               {fn: ReadLog},
	"ordering.assertedIndex":         {fn: AssertedIndex, member: "index"},
	"ordering.claimedIndexConflicts": {fn: ClaimedIndexConflicts, member: "conflicts"},
	"ordering.evidenceFor":           {fn: EvidenceFor, member: "evidence"},
	"recursion.authorshipCredential": {fn: AuthorshipCredential, member: "credential", signer: "author"},
	"recursion.humanReview":          {fn: HumanReview, member: "credential", signer: "reviewer"},
	"recursion.distances":            {fn: HumanDistances},
	"recursion.stepCredential":       {fn: PipelineStepCredential, member: "credential", signer: "operator"},
	"recursion.checkStep":            {fn: CheckPipelineStep, member: "reasons"},
	"fuse.requiredSteps":             {fn: RequiredDelaySteps, member: "steps"},
	"fuse.deriveSeed":                {fn: DeriveDelaySeed, member: "seed"},
	"fuse.evaluate":                  {fn: EvaluateDelay, member: "proof"},
	"fuse.verify":                    {fn: VerifyDelay, member: "valid"},
	"fuse.advancementCredential":     {fn: AdvancementCredential, member: "credential", signer: "operator"},
	"fuse.checkAdvancement":          {fn: CheckAdvancement, member: "reasons"},
	"fuse.stageUnlock":               {fn: StageUnlock, member: "unlocked"},
	"dissent.concernObject":          {fn: ConcernObject, member: "concern"},
	"dissent.subjectTag":             {fn: SubjectTag, member: "subjectTag"},
	"dissent.sealConcern":            {fn: SealConcern, member: "sealed"},
	"dissent.unsealConcern":          {fn: UnsealConcern, member: "concern"},
	"dissent.escrowKeypair":          {fn: EscrowKeypair},
	"dissent.registerConcern":        {fn: RegisterConcern},
	"dissent.corroborationCount":     {fn: CorroborationCount, member: "count"},
	"dissent.livenessChain":          {fn: LivenessChain, member: "chain"},
	"dissent.pulse":                  {fn: PulseLivenessChain},
	"dissent.lapsed":                 {fn: LivenessLapsed, member: "lapsed"},
	"dissent.evaluateRelease":        {fn: EvaluateConcernRelease},
	"dissent.verifyRelease":          {fn: VerifyConcernRelease, member: "reasons"},
	"prereg.configurationDigest":     {fn: ConfigurationDigest, member: "digest", positional: "configuration"},
	"prereg.evaluationPlanDigest":    {fn: EvaluationPlanDigest, member: "digest", positional: "evaluationPlan"},
	"prereg.registrationDigest":      {fn: StepRegistrationDigest, member: "digest", positional: "registration"},
	"prereg.registerStep":            {fn: RegisterStep, member: "credential", signer: "operator"},
	"prereg.objectToStep":            {fn: ObjectToStep, member: "credential", signer: "objector"},
	"prereg.issueExecution":          {fn: IssueExecution, member: "credential", signer: "operator"},
	"prereg.windowClosesAt":          {fn: ObjectionWindowClosesAt, member: "closesAt", positional: "registration"},
	"prereg.decideAdmission":         {fn: DecideStepAdmission},
	"prereg.publishResults":          {fn: PublishStepResults, member: "credential", signer: "operator"},
	"prereg.checkResults":            {fn: CheckStepResults, member: "divergences"},
	"redline.threshold":              {fn: RedlineThreshold, member: "threshold", positional: "threshold"},
	"redline.thresholdFromDict":      {fn: RedlineThresholdFromValue, member: "threshold", positional: "value"},
	"redline.crossed":                {fn: ThresholdCrossed, member: "crossed"},
	"redline.commitPolicy":           {fn: CommitRedlinePolicy, member: "policy"},
	"redline.policyRoot":             {fn: RedlinePolicyRoot, positional: "policy"},
	"redline.openThreshold":          {fn: OpenThreshold, member: "reveal"},
	"redline.verifyOpen":             {fn: VerifyOpenedThreshold, member: "reasons"},
	"redline.publishPolicy":          {fn: PublishRedlinePolicy, member: "credential", signer: "operator"},
	"redline.measurementRecord":      {fn: MeasurementRecord, member: "credential", signer: "evaluator"},
	"redline.checkOrdering":          {fn: CheckRedlineOrdering},
	"redline.verifyAmendmentChain":   {fn: VerifyPolicyAmendments},
	"disclosure.openRound":           {fn: OpenDisclosureRound, member: "credential", signer: "convenor"},
	"disclosure.descriptorDigest":    {fn: DescriptorDigest, member: "digest", positional: "descriptor"},
	"disclosure.commitmentPayload":   {fn: MeasurementCommitmentPayload, member: "payload"},
	"disclosure.commitMeasurement":   {fn: CommitMeasurement, member: "credential", signer: "participant"},
	"disclosure.revealMeasurement":   {fn: RevealMeasurement, member: "credential", signer: "participant"},
	"disclosure.isClosed":            {fn: DisclosureRoundClosed, member: "closed"},
	"disclosure.collectRound":        {fn: CollectDisclosureRound},
	"disclosure.closureRecord":       {fn: DisclosureClosureRecord, member: "credential", signer: "signer"},
	"disclosure.evaluatePredicate":   {fn: EvaluateDisclosurePredicate, member: "evaluation"},
	"disclosure.absoluteFromOrdinal": {fn: AbsoluteFromOrdinal, member: "value"},
	"oversight.receiptKey":           {fn: OversightReceiptKey, member: "key"},
	"oversight.oversightReceipt":     {fn: OversightReceipt, member: "credential", signer: "performer"},
	"oversight.register":             {fn: RegisterOversightMeasure, member: "ledger"},
	"oversight.available":            {fn: AvailableOversight, member: "available"},
	"oversight.spend":                {fn: SpendOversight, member: "ledger"},
	"oversight.accumulate":           {fn: AccumulateOversight},
	"oversight.checkRatio":           {fn: CheckOversightRatio, member: "reasons"},
	"oversight.authorizeStep":        {fn: AuthorizeOversightStep, signer: "operator"},
	"oversight.verifyAuthorization":  {fn: VerifyOversightAuthorization, member: "reasons"},
	"oversight.receiptNonces":        {fn: ReceiptNonces, member: "nonces", positional: "receipts"},
	"custody.computeMandate":         {fn: ComputeMandate, member: "credential", signer: "issuer"},
	"custody.mandateId":              {fn: MandateID, member: "mandateId", positional: "mandate"},
	"custody.allocationReceipt":      {fn: AllocationReceipt, member: "credential", signer: "signerDid"},
	"custody.admissionLimit":         {fn: AdmissionLimit},
	"custody.admit":                  {fn: AdmitWorkload, signer: "signerDid"},
	"custody.declaredLedger":         {fn: DeclaredComputeLedger, member: "credential", signer: "operator"},
	"custody.reconcile":              {fn: ReconcileCompute, member: "divergences"},
	"custody.providerAggregate":      {fn: ProviderAggregate, member: "credential", signer: "signerDid"},
	"restraint.workloadCommitment":   {fn: WorkloadCommitment, member: "workload"},
	"restraint.workRecord":           {fn: WorkRecord, signer: "device"},
	"restraint.periodAccounting":     {fn: PeriodAccounting},
	"restraint.newSampleSeed":        {fn: NewSampleSeed, member: "seed"},
	"restraint.seedDigest":           {fn: SampleSeedDigest, member: "seedDigest", positional: "seed"},
	"restraint.seedCommitment":       {fn: SampleSeedCommitment, member: "entry"},
	"restraint.seedReveal":           {fn: SampleSeedReveal, member: "entry"},
	"restraint.sampleSeedFor":        {fn: SampleSeedFor, member: "seedRoot"},
	"restraint.sampleWorkloads":      {fn: SampleWorkloads, member: "selected"},
	"restraint.requiredSampleSize":   {fn: RequiredSampleSize, member: "sampleSize"},
	"restraint.buildOpenings":        {fn: BuildRestraintOpenings, member: "openings"},
	"restraint.attestRestraint":      {fn: AttestRestraint, member: "credential", signer: "operator"},
	"restraint.verifyRestraint":      {fn: VerifyRestraint},
}

// A new seed or key pair is random, so no vector can hold its answer.
var randomOnly = []string{"dissent.escrowKeypair", "restraint.newSampleSeed"}

type pacingCase struct {
	Name    string                     `json:"name"`
	Request map[string]json.RawMessage `json:"request"`
	Answer  json.RawMessage            `json:"answer"`
	Error   any                        `json:"error"`
	Opens   json.RawMessage            `json:"opens"`
}

type pacingFile struct {
	Cases            []pacingCase `json:"cases"`
	EscrowPrivateKey string       `json:"escrowPrivateKey"`
}

// pacingPlain reads text with whole numbers kept as written, and a float that
// is a whole number (5.0, -0.0) read as that number, as Go writes it.
func pacingPlain(t *testing.T, text []byte) any {
	t.Helper()
	var value any
	if err := decodeExact(text, &value); err != nil {
		t.Fatal(err)
	}
	var walk func(any) any
	walk = func(v any) any {
		switch held := v.(type) {
		case map[string]any:
			for k := range held {
				held[k] = walk(held[k])
			}
		case []any:
			for i := range held {
				held[i] = walk(held[i])
			}
		case json.Number:
			if strings.ContainsAny(string(held), ".eE") {
				f, err := held.Float64()
				if err != nil {
					t.Fatal(err)
				}
				if f == math.Trunc(f) && math.Abs(f) <= 1<<53 {
					return json.Number(strconv.FormatInt(int64(f), 10))
				}
				return f
			}
		}
		return v
	}
	return walk(value)
}

func compact(t *testing.T, value any) []byte {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// arguments reads a case's members into the function's arguments. False when
// Go's types cannot say them.
func arguments(t *testing.T, rule pacingRule, base *Signer, members map[string]json.RawMessage) ([]reflect.Value, map[string]any, bool) {
	t.Helper()
	kind := reflect.TypeOf(rule.fn)
	var args []reflect.Value
	sent := map[string]any{}
	left := map[string]json.RawMessage{}
	for name, raw := range members {
		left[name] = raw
	}
	if rule.signer != "" {
		var did string
		if json.Unmarshal(left[rule.signer], &did) != nil || did == "" {
			return nil, nil, false
		}
		delete(left, rule.signer)
		signer := *base
		signer.did = did
		args = append(args, reflect.ValueOf(&signer))
		sent[rule.signer] = did
	}
	if len(args) == kind.NumIn() {
		return args, sent, len(left) == 0
	}
	target := reflect.New(kind.In(len(args))).Elem()
	decode := func(raw json.RawMessage, into reflect.Value) bool {
		if _, ok := into.Interface().(time.Time); ok {
			var text string
			at, err := time.Time{}, json.Unmarshal(raw, &text)
			if err == nil {
				at, err = time.Parse(time.RFC3339Nano, text)
			}
			into.Set(reflect.ValueOf(at))
			return err == nil
		}
		if _, ok := into.Interface().(map[string]sign.PublicKey); ok {
			var texts map[string]string
			if json.Unmarshal(raw, &texts) != nil {
				return false
			}
			keys := map[string]sign.PublicKey{}
			for did, text := range texts {
				_, raw, err := MultikeyDecode(text)
				if err != nil {
					return false
				}
				key, err := ParseMLDSAPublicKey(raw)
				if err != nil {
					return false
				}
				keys[did] = key
			}
			into.Set(reflect.ValueOf(keys))
			return true
		}
		reader := json.NewDecoder(bytes.NewReader(raw))
		reader.UseNumber()
		return reader.Decode(into.Addr().Interface()) == nil
	}
	if rule.positional != "" {
		raw, ok := left[rule.positional]
		if !ok || len(left) != 1 || !decode(raw, target) {
			return nil, nil, false
		}
		sent[rule.positional] = target.Interface()
		return append(args, target), sent, true
	}
	for i := range target.NumField() {
		name, _, _ := strings.Cut(target.Type().Field(i).Tag.Get("json"), ",")
		if raw, ok := left[name]; ok {
			if !decode(raw, target.Field(i)) {
				return nil, nil, false
			}
			delete(left, name)
		}
	}
	for name, value := range pacedRequest(target.Interface()) {
		sent[name] = value
	}
	return append(args, target), sent, len(left) == 0
}

// call runs the function and writes its answer as the rule's.
func call(t *testing.T, rule pacingRule, args []reflect.Value) ([]byte, error) {
	t.Helper()
	out := reflect.ValueOf(rule.fn).Call(args)
	if err, _ := out[1].Interface().(error); err != nil {
		return nil, err
	}
	answer := out[0].Interface()
	if rule.member != "" {
		answer = map[string]any{rule.member: answer}
	}
	return compact(t, answer), nil
}

// differs says how an answer, or a refusal, is not what Python gave.
func differs(t *testing.T, file pacingFile, one pacingCase, answer []byte, err error) string {
	t.Helper()
	if err != nil {
		words, _ := one.Error.(string)
		if one.Error == nil || (words != "" && err.Error() != words) {
			return fmt.Sprintf("refused with %q, want error %v", err, one.Error)
		}
		return ""
	}
	if one.Error != nil {
		return fmt.Sprintf("was not refused: %s", answer)
	}
	got := pacingPlain(t, answer).(map[string]any)
	// A builder's proof is added here.
	for _, member := range []string{"credential", "receipt"} {
		if record, ok := got[member].(map[string]any); ok {
			delete(record, "proof")
		}
	}
	want := pacingPlain(t, one.Answer).(map[string]any)
	if one.Opens != nil {
		// Fresh random bytes go into these.
		opened, err := UnsealConcern(UnsealConcernOptions{Sealed: got["sealed"], EscrowPrivateKey: file.EscrowPrivateKey})
		if err != nil || !reflect.DeepEqual(pacingPlain(t, compact(t, opened)), pacingPlain(t, one.Opens)) {
			return fmt.Sprintf("sealed object opens to %v %v", opened, err)
		}
		for _, member := range []string{"sealed", "entryDigest"} {
			delete(got, member)
			delete(want, member)
		}
	}
	// This list follows the order of priorCommitments, which a Go map does not
	// keep.
	for _, side := range []map[string]any{got, want} {
		if list, ok := side["brokenContinuity"].([]any); ok {
			slices.SortFunc(list, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		}
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Sprintf("answered %s, want %s", compact(t, got), compact(t, want))
	}
	return ""
}

func TestPacingRuleVectors(t *testing.T) {
	base := limitSigner(t)
	parts := map[string]bool{}
	for name := range pacingRules {
		part, _, _ := strings.Cut(name, ".")
		parts[part] = true
	}
	for part := range parts {
		t.Run(part, func(t *testing.T) {
			text, err := os.ReadFile("../../test-vectors/pacing/" + part + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var file pacingFile
			if err := json.Unmarshal(text, &file); err != nil {
				t.Fatal(err)
			}
			throughTheFunction := map[string]bool{}
			asWritten := 0
			for _, one := range file.Cases {
				var fn string
				if err := json.Unmarshal(one.Request["fn"], &fn); err != nil {
					t.Fatal(err)
				}
				name := strings.TrimPrefix(fn, "pacing.")
				rule, ok := pacingRules[name]
				if !ok {
					t.Fatalf("%s: no function for %s", one.Name, name)
				}
				members := map[string]json.RawMessage{}
				for member, raw := range one.Request {
					if member != "fn" {
						members[member] = raw
					}
				}
				args, sent, said := arguments(t, rule, base, members)
				why := "Go cannot say this case"
				if said {
					answer, err := call(t, rule, args)
					why = differs(t, file, one, answer, err)
				}
				if why == "" {
					throughTheFunction[name] = true
					continue
				}
				// Only a case Go writes otherwise than Python may go to the
				// core as it was written.
				if said && reflect.DeepEqual(pacingPlain(t, compact(t, sent)), pacingPlain(t, compact(t, members))) {
					t.Errorf("%s: %s", one.Name, why)
					continue
				}
				asWritten++
				request := map[string]any{}
				for member, raw := range one.Request {
					request[member] = raw
				}
				var answer map[string]json.RawMessage
				err := limitsCall(request, &answer)
				var given []byte
				if err == nil {
					given = compact(t, answer)
				}
				if why := differs(t, file, one, given, err); why != "" {
					t.Errorf("%s (as written): %s", one.Name, why)
				}
			}
			t.Logf("%d cases, %d of them as Python wrote them", len(file.Cases), asWritten)
			for name := range pacingRules {
				if strings.HasPrefix(name, part+".") && !throughTheFunction[name] && !slices.Contains(randomOnly, name) {
					t.Errorf("no case was played through the function for %s", name)
				}
			}
		})
	}
}

func TestPacingRandomRules(t *testing.T) {
	seed, err := NewSampleSeed()
	other, _ := NewSampleSeed()
	if err != nil || seed == other {
		t.Fatal(seed, other, err)
	}
	pair, err := EscrowKeypair()
	next, _ := EscrowKeypair()
	if err != nil || pair["privateKey"] == next["privateKey"] {
		t.Fatal(err)
	}
}

// The rules that take their arguments one by one, called by options.
func twoProofRules() map[string]pacingRule {
	type epoch struct {
		Record             map[string]any            `json:"record"`
		Endorsements       []map[string]any          `json:"endorsements"`
		Policy             QuorumPolicy              `json:"policy"`
		HolderPublicKeys   map[string]any            `json:"holderPublicKeys"`
		MLDSAKeys          map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
		RequirePostQuantum *bool                     `json:"requirePostQuantum"`
	}
	type build struct {
		Operator           string                    `json:"operator"`
		Enrollments        []map[string]any          `json:"enrollments"`
		PublicKeys         map[string]any            `json:"publicKeys"`
		MLDSAKeys          map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
		RequirePostQuantum *bool                     `json:"requirePostQuantum"`
	}
	type chain struct {
		Prior              Census                    `json:"prior"`
		Period             string                    `json:"period"`
		Enrollments        []map[string]any          `json:"enrollments"`
		Decommissions      []map[string]any          `json:"decommissions"`
		PriorEnrollments   []map[string]any          `json:"priorEnrollments"`
		PublicKeys         map[string]any            `json:"publicKeys"`
		MLDSAKeys          map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
		RequirePostQuantum *bool                     `json:"requirePostQuantum"`
	}
	type load struct {
		Record             map[string]any            `json:"record"`
		Endorsements       []map[string]any          `json:"endorsements"`
		Policy             QuorumPolicy              `json:"policy"`
		HolderPublicKeys   map[string]any            `json:"holderPublicKeys"`
		Tensors            []Tensor                  `json:"tensors"`
		DeploymentClass    string                    `json:"deploymentClass"`
		At                 time.Time                 `json:"at"`
		MLDSAKeys          map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
		RequirePostQuantum *bool                     `json:"requirePostQuantum"`
	}
	answer := func(census *Census, reasons []string, err error) (map[string]any, error) {
		if err != nil {
			return nil, err
		}
		out := map[string]any{"census": nil, "reasons": listOf(reasons)}
		if census != nil {
			out["census"] = map[string]any{
				"operator": census.Operator, "root": census.Root, "cardinality": census.Cardinality,
				"deviceDids": listOf(census.DeviceDIDs), "commitment": census.Commitment(),
				"commitmentDigest": census.CommitmentDigest,
			}
		}
		return out, nil
	}
	return map[string]pacingRule{
		"pace.verifyEpoch": {member: "reasons", fn: func(o epoch) ([]string, error) {
			return VerifyEpochWith(o.Record, o.Endorsements, o.Policy, o.HolderPublicKeys,
				PacingProofs{MLDSAKeys: o.MLDSAKeys, RequirePostQuantum: o.RequirePostQuantum})
		}},
		"loadAuth.checkLoad": {fn: func(o load) (LoadDecision, error) {
			return CheckLoad(CheckLoadOptions{
				Record: o.Record, Endorsements: o.Endorsements, Policy: o.Policy,
				HolderPublicKeys: o.HolderPublicKeys, Tensors: o.Tensors, DeploymentClass: o.DeploymentClass,
				At: o.At, MLDSAKeys: o.MLDSAKeys, RequirePostQuantum: o.RequirePostQuantum,
			})
		}},
		"census.buildCensus": {fn: func(o build) (map[string]any, error) {
			return answer(BuildCensusWith(o.Operator, o.Enrollments, o.PublicKeys,
				PacingProofs{MLDSAKeys: o.MLDSAKeys, RequirePostQuantum: o.RequirePostQuantum}))
		}},
		"census.chainCensus": {fn: func(o chain) (map[string]any, error) {
			return answer(ChainCensus(o.Prior, ChainCensusOptions{
				Period: o.Period, Enrollments: o.Enrollments, Decommissions: o.Decommissions,
				PriorEnrollments: o.PriorEnrollments, PublicKeys: o.PublicKeys,
				MLDSAKeys: o.MLDSAKeys, RequirePostQuantum: o.RequirePostQuantum,
			}))
		}},
	}
}

// Records with both proofs, and the same with either one missing or wrong.
func TestPacingVectorsWithTwoProofs(t *testing.T) {
	playProofVectors(t, "post_quantum", 26)
}

// Records made by the published 5.0.0.
func TestPacingRecordsOf500(t *testing.T) {
	playProofVectors(t, "released_5_0_0", 25)
}

func playProofVectors(t *testing.T, name string, rules int) {
	t.Helper()
	base := limitSigner(t)
	text, err := os.ReadFile("../../test-vectors/pacing/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var file pacingFile
	if err := json.Unmarshal(text, &file); err != nil {
		t.Fatal(err)
	}
	extra := twoProofRules()
	played := map[string]bool{}
	for _, one := range file.Cases {
		var fn string
		if err := json.Unmarshal(one.Request["fn"], &fn); err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(fn, "pacing.")
		rule, ok := pacingRules[name]
		if !ok {
			rule, ok = extra[name]
		}
		if !ok {
			t.Fatalf("%s: no function for %s", one.Name, name)
		}
		members := map[string]json.RawMessage{}
		for member, raw := range one.Request {
			if member != "fn" {
				members[member] = raw
			}
		}
		args, _, said := arguments(t, rule, base, members)
		if !said {
			// Go's types leave out keys and options of the wrong kind. The core
			// refuses the same request as it was written.
			var answer map[string]json.RawMessage
			request := map[string]any{}
			for member, raw := range one.Request {
				request[member] = raw
			}
			if one.Error == nil {
				t.Errorf("%s: Go cannot say this case", one.Name)
			} else if limitsCall(request, &answer) == nil {
				t.Errorf("%s: answered as it was written", one.Name)
			}
			continue
		}
		answer, err := call(t, rule, args)
		if why := differs(t, file, one, answer, err); why != "" {
			t.Errorf("%s: %s", one.Name, why)
		}
		played[name] = true
	}
	if len(played) != rules {
		t.Fatalf("%d rules played", len(played))
	}
}
