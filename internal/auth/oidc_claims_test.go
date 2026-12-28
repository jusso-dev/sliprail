package auth

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

// Some providers send a single group without a list. That must not stop the sign-in.
func TestListClaimsInOtherForms(t *testing.T) {
	for raw, want := range map[string][]string{
		`["Staff","Database Owners"]`:    {"Staff", "Database Owners"},
		`"Database Owners"`:              {"Database Owners"},
		`"Owners, Databases"`:            {"Owners, Databases"}, // a name can have a comma
		`[]`:                             nil,
		`null`:                           nil,
		`""`:                             nil,
		`["Staff",7,null,{"id":"x"},""]`: {"Staff"},
		`{"id":"x"}`:                     nil,
	} {
		var claims struct {
			Groups claimList `json:"groups"`
		}
		if err := json.Unmarshal([]byte(`{"groups":`+raw+`}`), &claims); err != nil || !slices.Equal(claims.Groups, want) {
			t.Errorf("%s: got %q %v, want %q", raw, claims.Groups, err, want)
		}
	}
}

func TestWhatCountsAsMFA(t *testing.T) {
	for _, c := range []struct {
		amr  []string
		want bool
	}{
		// As Microsoft Entra ID sends them.
		{[]string{"pwd"}, false},
		{[]string{"rsa", "ngcmfa", "mfa"}, true},
		{[]string{"totp", "mfa"}, true},
		{[]string{"emailotp", "mfa"}, true},
		{[]string{"fido", "mfa"}, true},
		{[]string{"hwk", "mfa", "ngcmfa"}, true},
		{[]string{"x509"}, false}, // a certificate alone, or one of the device
		{[]string{"wia"}, false},
		// As others do.
		{[]string{"pwd", "otp"}, true},
		{[]string{"PWD", " swk "}, true},
		{[]string{"fpt", "hwk"}, true},
		{[]string{"otp"}, false}, // for example a code by email and nothing else
		{[]string{"swk"}, false},
		{[]string{"sms", "otp"}, false}, // two codes are still one kind
		{[]string{"pwd", "pin"}, false},
		{[]string{"pwd", "geo"}, false},
		{nil, false},
	} {
		if got := hasMFAClaim(c.amr); got != c.want {
			t.Errorf("%q: got %v", c.amr, got)
		}
	}
}

// A wrong or expired client secret stops everyone from signing in, so the server's log has to name the setting.
func TestWrongClientSecretIsExplained(t *testing.T) {
	for code, names := range map[string]bool{"unauthorized_client": true, "invalid_client": true, "invalid_grant": false} {
		err := &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusUnauthorized}, ErrorCode: code}
		if got := sanitiseOIDCUpstreamError(err); strings.Contains(got, "SLIPRAIL_OIDC_CLIENT_SECRET") != names {
			t.Errorf("%s: %q", code, got)
		}
	}
}
