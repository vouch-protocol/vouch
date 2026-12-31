package signer

// Which record came first, shown by a public log (new in sidecar 1.0.0),
// as vouch.profiles.pacing.ordering does it in Python. The rules, and every
// reason, are the Rust core's. Records are JSON objects. An error is a
// refusal.
//
// A log is {"publicKey", "logId", "head"}. Give it "mldsaPublicKey", the log's
// ML-DSA key, and its heads need both signatures. "requirePostQuantum" is read
// as PacingProofs.RequirePostQuantum is. Both are new in 1.1.0.

// LogHeadFailure: why the verifier holds no usable head of its own for this
// log, or null when it does.
func LogHeadFailure(log map[string]any) (*string, error) {
	return pacedAskOrNil[*string]("ordering.headFailure", map[string]any{"log": log}, "reason")
}

// LogCurrentSize: the log size the verifier's own trusted head proves, or
// null.
func LogCurrentSize(log map[string]any) (*int64, error) {
	return pacedAskOrNil[*int64]("ordering.currentSize", map[string]any{"log": log}, "size")
}

// VerifiedLogHeadOptions are the members of VerifiedLogHead.
type VerifiedLogHeadOptions struct {
	Log      map[string]any `json:"log"`
	TreeHead any            `json:"treeHead"`
}

// VerifiedLogHead: a tree head's subject when this log signed it, or null.
func VerifiedLogHead(opts VerifiedLogHeadOptions) (map[string]any, error) {
	return pacedAskOrNil[map[string]any]("ordering.verifiedHead", pacedRequest(opts), "subject")
}

// ConsistentWithLogHeadOptions are the members of ConsistentWithLogHead.
type ConsistentWithLogHeadOptions struct {
	Log      map[string]any `json:"log"`
	TreeHead any            `json:"treeHead"`
	Proof    any            `json:"proof"`
}

// ConsistentWithLogHead: true when the tree head describes a prefix of the
// verifier's own head.
func ConsistentWithLogHead(opts ConsistentWithLogHeadOptions) (bool, error) {
	return pacedAsk[bool]("ordering.consistentWithHead", pacedRequest(opts), "consistent")
}

// LogEvidenceOptions are the members of LogEvidence.
type LogEvidenceOptions struct {
	LogDigests  []string       `json:"logDigests"`
	Index       int64          `json:"index"`
	TreeHead    map[string]any `json:"treeHead"`
	TrustedHead map[string]any `json:"trustedHead,omitempty"`
	Entry       any            `json:"entry,omitempty"`
}

// LogEvidence: the inclusion evidence for the entry at `index`.
func LogEvidence(opts LogEvidenceOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("ordering.logEvidence", pacedRequest(opts), "evidence")
}

// ScanEvidenceOptions are the members of ScanEvidence.
type ScanEvidenceOptions struct {
	LogDigests  []string       `json:"logDigests"`
	Entries     []any          `json:"entries"`
	TreeHead    map[string]any `json:"treeHead"`
	TrustedHead map[string]any `json:"trustedHead,omitempty"`
	EveryIndex  *bool          `json:"everyIndex,omitempty"`
}

// ScanEvidence: evidence for every record in a scan of the log, the first
// index of each winning.
func ScanEvidence(opts ScanEvidenceOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("ordering.scanEvidence", pacedRequest(opts), "evidence")
}

// RecordFromEntry: the JSON object a log entry stands for, or null when it
// is not one.
func RecordFromEntry(entry any) (map[string]any, error) {
	return pacedAskOrNil[map[string]any]("ordering.asRecord", map[string]any{"entry": entry}, "record")
}

// IsOpaqueEntry: true when the verifier holds a log entry in a form it
// cannot read as what it is.
func IsOpaqueEntry(entry any) (bool, error) {
	return pacedAsk[bool]("ordering.isOpaque", map[string]any{"entry": entry}, "opaque")
}

// SignedForm: a record with every proof `@context` equal to the document's
// own removed.
func SignedForm(record any) (any, error) {
	return pacedAskOrNil[any]("ordering.signedForm", map[string]any{"record": record}, "record")
}

// PositionKey: the key that gives a record its place in the log.
func PositionKey(record any) (*string, error) {
	return pacedAskOrNil[*string]("ordering.positionKey", map[string]any{"record": record}, "key")
}

// ContentKey: a record's identity: the digest of its canonical JSON without
// its proof.
func ContentKey(record any) (*string, error) {
	return pacedAskOrNil[*string]("ordering.contentKey", map[string]any{"record": record}, "key")
}

// ProvenPositionsOptions are the members of ProvenPositions.
type ProvenPositionsOptions struct {
	Log      map[string]any `json:"log"`
	Entry    any            `json:"entry"`
	Evidence any            `json:"evidence"`
}

// ProvenPositions: every index at which the entry, in any of its forms, is
// proven to sit in the log.
func ProvenPositions(opts ProvenPositionsOptions) ([]any, error) {
	return pacedAsk[[]any]("ordering.provenPositions", pacedRequest(opts), "positions")
}

// ProvePositionOptions are the members of ProvePosition.
type ProvePositionOptions struct {
	Log      map[string]any `json:"log"`
	Record   any            `json:"record"`
	Evidence any            `json:"evidence"`
}

// ProvePosition: the first position of a record proven to be in the trusted
// log, or null.
func ProvePosition(opts ProvePositionOptions) (map[string]any, error) {
	return pacedAskOrNil[map[string]any]("ordering.provePosition", pacedRequest(opts), "position")
}

// ReadLogOptions are the members of ReadLog.
type ReadLogOptions struct {
	Log           map[string]any `json:"log"`
	Entries       any            `json:"entries"`
	DigestEntries []int64        `json:"digestEntries,omitempty"`
}

// ReadLog: the verifier's own read of the whole log, or the reason it cannot
// be built.
func ReadLog(opts ReadLogOptions) (map[string]any, error) {
	return pacedObject("ordering.readLog", pacedRequest(opts), "reason?", "index?", "size?", "loggedBy?", "opaque?", "firstIndexes?")
}

// AssertedIndexOptions are the members of AssertedIndex.
type AssertedIndexOptions struct {
	Subject any    `json:"subject"`
	Field   string `json:"field,omitempty"`
}

// AssertedIndex: a log index the signer wrote, when it is a whole number of
// zero or more.
func AssertedIndex(opts AssertedIndexOptions) (*int64, error) {
	return pacedAskOrNil[*int64]("ordering.assertedIndex", pacedRequest(opts), "index")
}

// ClaimedIndexConflictsOptions are the members of ClaimedIndexConflicts.
type ClaimedIndexConflictsOptions struct {
	Subject any    `json:"subject"`
	Proven  int64  `json:"proven"`
	Field   string `json:"field,omitempty"`
}

// ClaimedIndexConflicts: true when a record names a log index and it is not
// the proven one.
func ClaimedIndexConflicts(opts ClaimedIndexConflictsOptions) (bool, error) {
	return pacedAsk[bool]("ordering.claimedIndexConflicts", pacedRequest(opts), "conflicts")
}

// EvidenceForOptions are the members of EvidenceFor.
type EvidenceForOptions struct {
	Evidence any `json:"evidence"`
	Record   any `json:"record"`
}

// EvidenceFor: the evidence filed for a record, found by its position key.
func EvidenceFor(opts EvidenceForOptions) (any, error) {
	return pacedAskOrNil[any]("ordering.evidenceFor", pacedRequest(opts), "evidence")
}
