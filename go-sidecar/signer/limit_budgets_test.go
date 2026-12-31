package signer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

const budgetAgent = "did:example:agent"

func testBudget(t *testing.T, daily string) (map[string]any, any) {
	t.Helper()
	boss := limitSigner(t)
	credential, err := BuildBudgetCredential(boss, BudgetCredentialOptions{SubjectDID: budgetAgent, Currency: "USD", Daily: daily})
	if err != nil {
		t.Fatal(err)
	}
	return credential, boss.PublicKeyEd25519()
}

// limitSigner is a did:key signer of its own, held in memory.
func limitSigner(t *testing.T) *Signer {
	t.Helper()
	identity, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	return identity.Signer()
}

func spend(t *testing.T, v *BudgetVerifier, amount string) BudgetVerdict {
	t.Helper()
	verdict, err := v.CheckAndRecord(amount, PaymentOptions{Currency: "USD"})
	if err != nil {
		t.Fatal(err)
	}
	return verdict
}

type brokenStore struct {
	read, swapError error
	swap            bool
}

func (s brokenStore) Read(string) (*string, error) { return nil, s.read }
func (s brokenStore) Swap(string, *string, string, time.Time) (bool, error) {
	return s.swap, s.swapError
}

func TestSharedBudgetVectors(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/limits/budget.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		AgentDID  string `json:"agentDid"`
		Scenarios []struct {
			Name        string            `json:"name"`
			PublicKey   string            `json:"publicKey"`
			Credentials []json.RawMessage `json:"credentials"`
			Steps       []struct {
				Op, Amount, Currency, Counterparty, Scope, Now string
				Credential, Verifier                           int
				Allowed                                        bool
				Reasons                                        []string
			} `json:"steps"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range vector.Scenarios {
		store := NewMemoryLimitStore(0)
		verifiers := map[[2]int]*BudgetVerifier{}
		for at, step := range scenario.Steps {
			which := [2]int{step.Credential, step.Verifier}
			verifier := verifiers[which]
			if verifier == nil {
				verifier = NewBudgetVerifier(scenario.Credentials[step.Credential], BudgetVerifierOptions{
					PublicKey: scenario.PublicKey, AgentDID: vector.AgentDID, Store: store,
				})
				verifiers[which] = verifier
			}
			opts := PaymentOptions{Counterparty: step.Counterparty, Currency: step.Currency, Scope: step.Scope}
			if step.Now != "" {
				if opts.Now, err = time.Parse(time.RFC3339Nano, step.Now); err != nil {
					t.Fatal(err)
				}
			}
			var got BudgetVerdict
			switch step.Op {
			case "spend":
				got, err = verifier.CheckAndRecord(step.Amount, opts)
			case "check":
				got, err = verifier.CheckPayment(step.Amount, opts)
			case "record", "reset":
				if step.Op == "record" {
					err = verifier.RecordPayment(step.Amount, opts)
				} else {
					err = verifier.ResetTotals(opts.Now)
				}
				var refused *LimitRefusedError
				got = BudgetVerdict{Allowed: err == nil}
				if errors.As(err, &refused) {
					got.Reasons, err = refused.Reasons, nil
				}
			default:
				t.Fatalf("unknown op %q", step.Op)
			}
			if err != nil {
				t.Fatalf("%s, step %d: %v", scenario.Name, at, err)
			}
			if got.Allowed != step.Allowed {
				t.Errorf("%s, step %d: allowed %v, reasons %v", scenario.Name, at, got.Allowed, got.Reasons)
			}
			if len(step.Reasons) > 0 && !reflect.DeepEqual(got.Reasons, step.Reasons) {
				t.Errorf("%s, step %d: reasons %v, want %v", scenario.Name, at, got.Reasons, step.Reasons)
			}
		}
	}
}

func TestBudgetSurvivesARestartAndRefusesABrokenFile(t *testing.T) {
	credential, key := testBudget(t, "100")
	path := filepath.Join(t.TempDir(), "limits.json")
	open := func() *BudgetVerifier {
		store, err := NewFileLimitStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return NewBudgetVerifier(credential, BudgetVerifierOptions{PublicKey: key, AgentDID: budgetAgent, Store: store})
	}
	if v := spend(t, open(), "101"); v.Allowed {
		t.Fatal("overspend passed")
	}
	if v := spend(t, open(), "60"); !v.Allowed {
		t.Fatal(v.Reasons)
	}
	if v := spend(t, open(), "60"); !reflect.DeepEqual(v.Reasons, []string{"over_daily"}) {
		t.Fatal(v)
	}
	if err := os.WriteFile(path, []byte("not a limit file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := spend(t, open(), "1"); !reflect.DeepEqual(v.Reasons, []string{"limit_store_unavailable"}) {
		t.Fatal(v)
	}
	if _, err := NewFileLimitStore("limits.json"); err == nil {
		t.Fatal("a short path was taken")
	}
}

// Another program holds the folder: a change waits as long as it was told,
// then fails and writes nothing.
func TestAFileStoreWaitsAsLongAsItIsTold(t *testing.T) {
	folder := t.TempDir()
	store, err := NewFileLimitStore(filepath.Join(folder, "limits.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []float64{-1, 86401} {
		if _, err := store.WithWaitSeconds(bad); err == nil {
			t.Fatalf("a wait of %v was taken", bad)
		}
	}
	quick, err := store.WithWaitSeconds(0.2)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := quick.Swap("k", nil, "one", time.Time{}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	lock := filepath.Join(folder, ".vouch-revoked.lock")
	if err := os.WriteFile(lock, []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	one := "one"
	started := time.Now()
	if _, err := quick.Swap("k", &one, "two", time.Time{}); err == nil {
		t.Fatal("a held file was changed")
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("the change waited longer than it was told")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if ok, err := quick.Swap("k", &one, "two", time.Time{}); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestBudgetRefusesALimitFileThatWentAway(t *testing.T) {
	credential, key := testBudget(t, "100")
	path := filepath.Join(t.TempDir(), "limits.json")
	store, err := NewFileLimitStore(path)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewBudgetVerifier(credential, BudgetVerifierOptions{PublicKey: key, AgentDID: budgetAgent, Store: store})
	if !spend(t, verifier, "70").Allowed {
		t.Fatal("the first payment fits")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if spend(t, verifier, "70").Allowed {
		t.Fatal("a file that went away started again at zero")
	}
}

func TestBudgetRefusesWhenTheStoreCannotSay(t *testing.T) {
	credential, key := testBudget(t, "100")
	down := errors.New("down")
	for _, c := range []struct {
		store  LimitStore
		reason string
	}{
		{brokenStore{read: down}, "limit_store_unavailable"},
		{brokenStore{swap: true, swapError: down}, "limit_store_unavailable"},
		{brokenStore{}, "limit_store_busy"},
	} {
		v := spend(t, NewBudgetVerifier(credential, BudgetVerifierOptions{PublicKey: key, AgentDID: budgetAgent, Store: c.store}), "1")
		if v.Allowed || !reflect.DeepEqual(v.Reasons, []string{c.reason}) {
			t.Fatal(v)
		}
	}
}

func TestTwoSpendsAtOnceNeverPassTogether(t *testing.T) {
	credential, key := testBudget(t, "100")
	file, err := NewFileLimitStore(filepath.Join(t.TempDir(), "limits.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []LimitStore{NewMemoryLimitStore(0), file} {
		verifier := NewBudgetVerifier(credential, BudgetVerifierOptions{PublicKey: key, AgentDID: budgetAgent, Store: store})
		var wait sync.WaitGroup
		results := make(chan bool, 8)
		for range 8 {
			wait.Add(1)
			go func() {
				defer wait.Done()
				v, err := verifier.CheckAndRecord("60", PaymentOptions{Currency: "USD"})
				results <- err == nil && v.Allowed
			}()
		}
		wait.Wait()
		close(results)
		passed := 0
		for allowed := range results {
			if allowed {
				passed++
			}
		}
		if passed != 1 {
			t.Fatalf("%d payments of 60 passed a limit of 100", passed)
		}
	}
}

func TestFullMemoryStoreKeepsLiveRecords(t *testing.T) {
	store := NewMemoryLimitStore(1)
	if ok, err := store.Swap("a", nil, "one", time.Now().Add(time.Minute)); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := store.Swap("b", nil, "two", time.Time{}); err == nil {
		t.Fatal("a full store took another record")
	}
	if text, _ := store.Read("a"); text == nil || *text != "one" {
		t.Fatal("the live record went")
	}
}

func TestMandateAgainstTheLimits(t *testing.T) {
	credential, key := testBudget(t, "100")
	for amount, want := range map[string]bool{"40": true, "140": false} {
		v, err := VerifyMandateWithinBudget(credential, map[string]any{"amount": amount, "currency": "USD"},
			MandateOptions{BudgetPublicKey: key, AgentDID: budgetAgent})
		if err != nil || v.Allowed != want {
			t.Fatal(amount, v, err)
		}
	}
}
