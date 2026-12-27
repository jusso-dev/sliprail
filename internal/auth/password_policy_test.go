package auth

import (
	"context"
	"strings"
	"testing"
)

func TestValidateNewPassword(t *testing.T) {
	const email = "casey.nguyen@acme.au"
	for _, ok := range []string{
		"correct horse battery staple",
		"platypus-ferry-lantern",
		"Tr4verse!Quokka$9",
		"ghjk tyui vbnm rtyf",
		"漢字かな交じり文のとても長い合言葉です",
		"839204716605318",
		strings.Repeat("verylongphrase ", 20),
	} {
		if err := ValidateNewPassword(ok, email); err != nil {
			t.Errorf("%q should be accepted: %v", ok, err)
		}
	}
	for bad, want := range map[string]string{
		"Sh0rt!Pass":             "at least 15",
		"fourteen-chars":         "at least 15",
		"aaaaaaaaaaaaaaaaaaaa":   "too few",
		"abababababababababab":   "too few",
		"Welcome2026!!!!!!":      "common word",
		"Password123456789":      "common word",
		"P@ssw0rd!2026!2026":     "common word",
		"adminadminadmin1234":    "common word",
		"qwertyuiopasdfghjkl":    "common word",
		"123456789012345":        "common word",
		"1qaz2wsx3edc4rfv":       "common word",
		"qwertyuiopasdfgh":       "common word",
		"poiuytrewqlkjhgfdsa":    "common word",
		"Password12345abcd":      "common word",
		"my-casey.nguyen-secret": "email name",
	} {
		if err := ValidateNewPassword(bad, email); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error containing %q", bad, err, want)
		}
	}
	if err := ValidateNewPassword(strings.Repeat("quokka lantern ", 100), email); err == nil {
		t.Errorf("expected an oversized password to be rejected")
	}
}

func TestEveryWayToSetAPasswordAppliesThePolicy(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	const weak = "Welcome2026!!!!!!"
	admin := e.user("admin@acme.au", RoleAdmin)
	op := e.user("op@acme.au", RoleOperator)

	if _, err := e.svc.CreateLocalUser(ctx, "new@acme.au", "New", RoleOperator, weak); err == nil {
		t.Errorf("creating an account accepted a weak password")
	}
	if _, err := e.svc.ResetLocalPassword(ctx, admin, "10.0.0.1", op.ID, weak); err == nil {
		t.Errorf("an administrator reset accepted a weak password")
	}
	if _, err := e.svc.ChangeOwnPassword(ctx, op, "10.0.0.5", "", lifecyclePassword, weak, false); err == nil {
		t.Errorf("changing your own password accepted a weak password")
	}
	if err := e.signIn(op); err != nil {
		t.Errorf("the existing password must still work: %v", err)
	}
}
