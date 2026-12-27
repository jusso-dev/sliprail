package store

import (
	"testing"
	"time"
)

// An auditor who asks for 26 December means that day where they work, not in UTC.
func TestParseDayUsesTheReportZone(t *testing.T) {
	defer func(zone *time.Location) { ReportZone = zone }(ReportZone)
	for _, tc := range []struct{ zone, day, first, last string }{
		{"Australia/Sydney", "2026-12-26", "2026-12-25T13:00:00Z", "2026-12-26T12:59:59.999Z"},
		{"Australia/Perth", "2026-12-26", "2026-12-25T16:00:00Z", "2026-12-26T15:59:59.999Z"},
		{"Australia/Sydney", "2026-10-04", "2026-10-03T14:00:00Z", "2026-10-04T12:59:59.999Z"}, // 23 hours long
		{"UTC", "2026-12-26", "2026-12-26T00:00:00Z", "2026-12-26T23:59:59.999Z"},
	} {
		ReportZone, _ = time.LoadLocation(tc.zone)
		first, ok1 := ParseDay(tc.day, false)
		last, ok2 := ParseDay(tc.day, true)
		if !ok1 || !ok2 || first.Format(time.RFC3339Nano) != tc.first || last.Format(time.RFC3339Nano) != tc.last {
			t.Errorf("%s in %s: got %v to %v", tc.day, tc.zone, first, last)
		}
	}
	if _, ok := ParseDay("2026-12-26T00:00:00Z", false); ok {
		t.Error("a full timestamp is not a day")
	}
}
