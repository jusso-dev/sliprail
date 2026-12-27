package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzClientIPAndProxyHeaders(f *testing.F) {
	f.Add("10.0.0.5:43210", "203.0.113.10, 10.0.0.2", "198.51.100.7", "203.0.113.99")
	f.Add("[2001:db8::1]:443", "2001:db8::99, 10.0.0.2", "", "")
	f.Add("192.0.2.50:1234", "spoofed, 127.0.0.1", "1.2.3.4", "evil\r\nheader")
	f.Add("not-a-hostport", ",,,", "fe80::1%eth0", "")
	f.Add("\x00", "0", "", "")
	f.Add("10.0.0.5:43210", "fe80::1%eth0\r\n", "", "")

	f.Fuzz(func(t *testing.T, remoteAddr, xff1, xff2, xRealIP string) {
		if len(remoteAddr)+len(xff1)+len(xff2)+len(xRealIP) > 2048 {
			return
		}
		for _, trust := range []bool{false, true} {
			var cidrs []string
			if trust {
				cidrs = []string{"10.0.0.0/8", "127.0.0.0/8"}
			}
			mw := TrustProxyMiddlewareWithCIDRs(trust, cidrs)
			var gotIP string
			h := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				gotIP = ClientIP(r)
			}))
			req := httptest.NewRequest(http.MethodGet, "/api/v1/healthz", nil)
			req.RemoteAddr = remoteAddr
			if xff1 != "" {
				req.Header.Add("X-Forwarded-For", xff1)
			}
			if xff2 != "" {
				req.Header.Add("X-Forwarded-For", xff2)
			}
			if xRealIP != "" {
				req.Header.Add("X-Real-IP", xRealIP)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if strings.ContainsAny(gotIP, "\r\n\x00") {
				t.Fatalf("ClientIP leaked control character in %q", gotIP)
			}
		}
	})
}
