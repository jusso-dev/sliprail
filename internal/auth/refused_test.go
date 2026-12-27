package auth

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// One address is over its limit and goes on through a list of accounts. The log must still say which accounts it tried.
func TestLogNamesTheAccountsThatOneAddressTried(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	for range addressLimit {
		e.svc.recordFailure("nobody@example.test", "203.0.113.66")
	}
	for i := range 40 {
		if ok, _ := e.svc.CheckLoginRateLimit(ctx, fmt.Sprintf("target%02d@acme.au", i), "203.0.113.66"); ok {
			t.Fatal("it must be refused")
		}
	}
	e.log.RecordCounted()
	events, err := e.log.Query(ctx, audit.QueryFilter{Limit: 1000}, true)
	if err != nil {
		t.Fatal(err)
	}
	named, log := 0, ""
	for _, ev := range events {
		log += ev.ActorEmail + " " + ev.DetailsJSON + "\n"
	}
	for i := range 40 {
		if strings.Contains(log, fmt.Sprintf("target%02d@acme.au", i)) {
			named++
		}
	}
	if named != 40 {
		t.Errorf("one address tried 40 accounts, and the log names %d; the last entry: %s %s %s", named, events[len(events)-1].Action, events[len(events)-1].ActorEmail, events[len(events)-1].DetailsJSON)
	}
}

// Many addresses try one account that is over its limit. The log must say which addresses.
func TestLogNamesTheAddressesThatTriedOneAccount(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	for range 5 {
		e.svc.recordFailure(e.admin.Email, "")
	}
	for i := range 40 {
		if ok, _ := e.svc.CheckLoginRateLimit(ctx, e.admin.Email, fmt.Sprintf("203.0.113.%d", i+1)); ok {
			t.Fatal("it must be refused")
		}
	}
	e.log.RecordCounted()
	events, err := e.log.Query(ctx, audit.QueryFilter{Action: "auth.rate_limited", Limit: 1000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if last := events[len(events)-1]; len(events) != 2 || last.Details["count"] != 39. || len(last.Details["addresses"].([]any)) != 39 {
		t.Errorf("40 addresses tried %s, and the log has %d events, the last one with %s", e.admin.Email, len(events), last.DetailsJSON)
	}
}

// One home connection has 2^64 IPv6 addresses. Each is a source of its own for the limits and for the log.
func TestOneNetworkWithManyAddressesIsOneSource(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	const tries = 200
	for i := range tries {
		_, _, _, _ = e.svc.AuthenticateLocal(ctx, "stranger@example.test"+fmt.Sprint(i), "wrong password 123", fmt.Sprintf("2001:db8:1:2::%x", i+1), "test")
	}
	events, err := e.log.Query(ctx, audit.QueryFilter{Action: "auth.login_failed", Limit: 1000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) > 2*addressLimit {
		t.Errorf("one /64 network made %d of %d sign-ins that each have an event, and the limit for an address is %d", len(events), tries, addressLimit)
	}
}

// Anyone can send a sign-in with a name of 1 MB. The limits keep each name for 15 minutes.
func TestLongNamesDoNotFillTheMemory(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc >> 20
	}
	before := heap()
	const tries = 50 // below the limit for one address
	for i := range tries {
		_, _, _, _ = e.svc.AuthenticateLocal(ctx, fmt.Sprint(i)+strings.Repeat("a", 1<<20), "wrong password 123", "203.0.113.7", "test")
	}
	if after := heap(); after > before+10 {
		t.Errorf("%d refused sign-ins from one address hold %d MB for 15 minutes", tries, after-before)
	}
	runtime.KeepAlive(e)
}

func TestAddressKey(t *testing.T) {
	for address, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "2001:db8:1:2::1": "2001:db8:1:2::/64", "2001:db8:1:2:ffff::9": "2001:db8:1:2::/64", "2001:db8:1:3::1": "2001:db8:1:3::/64",
		"::ffff:203.0.113.7": "::ffff:203.0.113.7", "fe80::1%en0": "fe80::/64", "sam@example.com.au": "sam@example.com.au", "": "",
	} {
		if got := AddressKey(address); got != want {
			t.Errorf("%s: %s", address, got)
		}
	}
}
