package pam

import (
	"testing"
	"time"
)

func FuzzTargetPolicyNormalisers(f *testing.F) {
	f.Add("10.0.0.0/8, 203.0.113.5", "alice@acme.au, *@ops.acme.au", "Mon,Tue,Wed", "08:00", "18:00", "Australia/Sydney", "10.20.30.40", "alice@acme.au")
	f.Add(" , ; \n ", " , ; ", " , ", "22:00", "04:00", "Australia/Melbourne", "2001:db8::1", "ALICE@ACME.AU")
	f.Add("fe80::1%eth0/64", "*@*", "Monty", "+8:00", "25:99", "Mars/Olympus", "not-an-ip", "evil@bad.au")
	f.Add("", "", "", "", "", "", "", "")

	f.Fuzz(func(t *testing.T, cidrs, principals, days, winStart, winEnd, winTZ, testIP, testEmail string) {
		if len(cidrs)+len(principals)+len(days)+len(winStart)+len(winEnd)+len(winTZ)+len(testIP)+len(testEmail) > 2048 {
			return
		}

		if normCIDR, err := NormaliseAllowedCIDRs(cidrs); err == nil {
			if normCIDR2, err2 := NormaliseAllowedCIDRs(normCIDR); err2 != nil || normCIDR2 != normCIDR {
				t.Fatalf("NormaliseAllowedCIDRs not idempotent: %q -> %q -> (%q, %v)", cidrs, normCIDR, normCIDR2, err2)
			}
			_, _ = CheckSourceIPAllowed(Target{Name: "fuzz-cidr", AllowedCIDRs: normCIDR}, testIP)
		}
		_, _ = CheckSourceIPAllowed(Target{Name: "fuzz-cidr-raw", AllowedCIDRs: cidrs}, testIP)

		if normPrin, err := NormaliseAllowedPrincipals(principals); err == nil {
			if normPrin2, err2 := NormaliseAllowedPrincipals(normPrin); err2 != nil || normPrin2 != normPrin {
				t.Fatalf("NormaliseAllowedPrincipals not idempotent: %q -> %q -> (%q, %v)", principals, normPrin, normPrin2, err2)
			}
			_ = IsPrincipalAllowed(normPrin, testEmail)
		}
		_ = IsPrincipalAllowed(principals, testEmail)

		if nDays, nStart, nEnd, nTZ, err := NormaliseAccessWindow(days, winStart, winEnd, winTZ); err == nil {
			nDays2, nStart2, nEnd2, nTZ2, err2 := NormaliseAccessWindow(nDays, nStart, nEnd, nTZ)
			if err2 != nil || nDays2 != nDays || nStart2 != nStart || nEnd2 != nEnd || nTZ2 != nTZ {
				t.Fatalf("NormaliseAccessWindow not idempotent: (%q,%q,%q,%q) -> (%q,%q,%q,%q, %v)",
					nDays, nStart, nEnd, nTZ, nDays2, nStart2, nEnd2, nTZ2, err2)
			}
			_, _ = EvaluateAccessWindow(Target{
				Name:           "fuzz-target",
				AllowedDays:    nDays,
				WindowStart:    nStart,
				WindowEnd:      nEnd,
				WindowTimezone: nTZ,
			}, time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
		}
		_, _ = EvaluateAccessWindow(Target{
			Name:           "fuzz-raw",
			AllowedDays:    days,
			WindowStart:    winStart,
			WindowEnd:      winEnd,
			WindowTimezone: winTZ,
		}, time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC))
	})
}
