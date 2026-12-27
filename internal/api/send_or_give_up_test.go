package api

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSendOrGiveUp(t *testing.T) {
	text := bytes.Repeat([]byte("sliprail"), 8<<20)
	done := make(chan struct{}, 3)
	allowed := 30 * time.Second
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sendOrGiveUp(w, bytes.NewReader(text), allowed)
		done <- struct{}{}
	}))
	defer web.Close()
	for range 2 { // the second one on the same connection
		res, err := http.Get(web.URL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || !bytes.Equal(got, text) {
			t.Fatalf("got %d of %d bytes, %v", len(got), len(text), err)
		}
		<-done
	}

	allowed = 300 * time.Millisecond
	res, err := http.Get(web.URL) // and nothing reads it
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("the server still waits for someone who does not read")
	}
}
