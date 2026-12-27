package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// The console offers "Request access" only where it can work.
func TestTargetsSayWhoCanAsk(t *testing.T) {
	srv, _ := setupTestServer(t)
	admin := loginDemo(t, srv, "carol.admin@acme.demo")
	rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", admin, map[string]any{
		"name": "syd-db-09", "protocol": "ssh", "hostname": "10.0.0.9", "eam_tier": 2, "allowed_principals": "alice.operator@acme.demo"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for email, want := range map[string]bool{"alice.operator@acme.demo": true, "carol.admin@acme.demo": false} {
		var out struct {
			Targets []struct {
				Name       string
				Hostname   string
				CanRequest *bool `json:"can_request"`
			}
		}
		if err := json.Unmarshal(doJSON(t, srv, http.MethodGet, "/api/v1/targets", loginDemo(t, srv, email), nil).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, target := range out.Targets {
			if target.CanRequest == nil || target.Hostname == "" {
				t.Fatalf("%s: %+v", email, target)
			}
			if target.Name == "syd-db-09" {
				if found = true; *target.CanRequest != want {
					t.Errorf("%s can ask: %v, want %v", email, *target.CanRequest, want)
				}
			}
		}
		if !found {
			t.Errorf("%s does not see the target", email)
		}
	}
}

// An administrator must see that nobody can start a session, and why.
func TestSummarySaysThatTheSIEMFails(t *testing.T) {
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer siem.Close()
	srv, _ := setupTestServer(t)
	admin := loginDemo(t, srv, "carol.admin@acme.demo")
	sink := audit.NewHTTPSink(audit.SinkConfig{Endpoint: siem.URL, Required: true, FlushInterval: 10 * time.Millisecond, ShutdownTimeout: time.Millisecond})
	srv.Audit.SetSink(sink)
	defer sink.Close()
	var out struct {
		SIEM struct {
			Failing, Required bool
			Waiting           int
		}
	}
	for deadline := time.Now().Add(10 * time.Second); !out.SIEM.Failing; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the summary never says that it fails")
		}
		if err := json.Unmarshal(doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/summary", admin, nil).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	if !out.SIEM.Required || out.SIEM.Waiting < 1 {
		t.Errorf("got %+v", out.SIEM)
	}
}
