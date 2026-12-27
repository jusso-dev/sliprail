package api_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// Every archive takes space on the disk of the database until it has been sent. Someone who does not read them must not fill it.
func TestOnlyAFewArchivesAtOnce(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	for range 40 { // more than fits into the buffers of a connection
		text := make([]byte, 300_000)
		_, _ = rand.Read(text)
		if _, err := srv.Audit.Record(context.Background(), audit.Entry{Action: "session.command", Reason: hex.EncodeToString(text)}); err != nil {
			t.Fatal(err)
		}
	}
	auditor := loginDemo(t, srv, "dave.auditor@acme.demo")
	web := httptest.NewServer(srv)
	defer web.Close()
	get := func() *http.Response {
		req, _ := http.NewRequest(http.MethodGet, web.URL+"/api/v1/audit/archive", nil)
		req.AddCookie(auditor)
		res, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	refused := 0
	for range 5 {
		res := get()
		defer res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused != 3 {
		t.Errorf("%d of 5 archives were refused, want 3", refused)
	}
}
