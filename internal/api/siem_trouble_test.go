package api_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// Somebody without an account sends one failed sign-in after another, each with a very long email. A SIEM refuses events of
// that size. The log must not fill up, the SIEM must still get what comes after that, and people must still be able to work.
func TestStrangerCannotStopTheSIEM(t *testing.T) {
	var sawAdmin atomic.Bool
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if bytes.Contains(body, []byte("carol.admin@acme.demo")) && bytes.Contains(body, []byte(`"auth.login`)) {
			sawAdmin.Store(true)
		}
	}))
	defer siem.Close()
	srv, _ := setupTestServer(t)
	sink := audit.NewHTTPSink(audit.SinkConfig{Endpoint: siem.URL, Required: true, FlushInterval: time.Hour, HTTPClient: siem.Client()})
	srv.Audit.SetSink(sink)
	defer sink.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := sink.Flush(ctx); err != nil || srv.Audit.IsSinkDegraded() {
		t.Fatalf("the SIEM works at first: %v %+v", err, srv.Audit.SinkHealth())
	}

	codes := map[int]int{}
	start := time.Now()
	for range 60 {
		rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{"email": strings.Repeat("x", 70<<10) + "@example.test", "password": "x"})
		codes[rec.Code]++
	}
	t.Logf("60 sign-ins without an account took %v and got %v", time.Since(start).Round(time.Millisecond), codes)

	if events, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: "auth.rate_limited"}, true); err != nil || len(events) != 1 || len(events[0].ActorEmail) > 330 {
		t.Errorf("%d entries about the limit: %v", len(events), err)
	}

	loginDemo(t, srv, "carol.admin@acme.demo") // a normal event afterwards
	for range 5 {
		if err := sink.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if h := srv.Audit.SinkHealth(); !sawAdmin.Load() || srv.Audit.IsSinkDegraded() {
		t.Errorf("after 5 tries the SIEM has the administrator's sign-in: %v; sessions are blocked: %v; waiting=%d dropped=%d last_error=%q",
			sawAdmin.Load(), srv.Audit.IsSinkDegraded(), h.WaitingCount, h.DroppedCount, h.LastError)
	}
}

// /healthz/audit needs no sign-in, and shows last_error. An error of the HTTP client can quote what the server sent, and an
// answer can repeat the address of the SIEM, with its secret path and token.
func TestHealthDoesNotShowTheAddressOfTheSIEM(t *testing.T) {
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://login.example.test:port/?next="+r.URL.String())
		w.WriteHeader(http.StatusFound)
	}))
	defer siem.Close()
	srv, _ := setupTestServer(t)
	loginDemo(t, srv, "carol.admin@acme.demo")
	sink := audit.NewHTTPSink(audit.SinkConfig{Endpoint: siem.URL + "/hook/SECRET_PATH?sig=SECRET_TOKEN", FlushInterval: time.Hour, HTTPClient: siem.Client()})
	srv.Audit.SetSink(sink)
	defer sink.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := sink.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/healthz/audit", nil, nil); strings.Contains(rec.Body.String(), "SECRET") {
		t.Errorf("without a sign-in: %d %s", rec.Code, rec.Body)
	}
}
