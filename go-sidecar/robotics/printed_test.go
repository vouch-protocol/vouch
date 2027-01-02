package robotics

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Printing the guard shows its DID and no secret key, whatever the verb.
func TestPrintingTheGuardShowsNoSecretKey(t *testing.T) {
	v := robotToolsVector(t)
	for _, sv := range v["setups"].([]any) {
		setup := sv.(map[string]any)
		if refused, _ := setup["expect"].(map[string]any)["refused"].(bool); refused {
			continue
		}
		var specs []any
		for _, n := range setup["tools"].([]any) {
			specs = append(specs, vectorTool(t, v, n.(string)))
		}
		grantName, _ := setup["grant"].(string)
		if grantName == "" {
			grantName = "main"
		}
		guard, err := setupGuard(t, v, v["grants"].(map[string]any)[grantName].(map[string]any), specs)
		if err != nil {
			t.Fatal(err)
		}
		robot := vectorParty(t, v, "robot")
		mldsa, err := robot.mldsa.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		secrets := [][]byte{robot.key.Seed(), mldsa}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
			var logged bytes.Buffer
			slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "guard", guard)
			text := fmt.Sprintf(verb, guard) + fmt.Sprintf(verb, []*RobotTools{guard}) + logged.String()
			for _, secret := range secrets {
				for _, form := range []string{base64.StdEncoding.EncodeToString(secret), fmt.Sprintf("%x", secret),
					strings.Trim(fmt.Sprint(secret[:8]), "[]")} {
					if strings.Contains(text, form) {
						t.Fatalf("%s prints a secret: %s", verb, text)
					}
				}
			}
		}
		if !strings.Contains(fmt.Sprint(guard), robot.did) {
			t.Fatalf("the printed guard does not name its DID: %v", guard)
		}
		return
	}
	t.Fatal("no setup builds a guard")
}
