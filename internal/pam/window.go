package pam

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// ErrOutsideAccessWindow is returned when a standard (non-break-glass) JIT request or session
// is attempted outside a target's configured maintenance window.
var ErrOutsideAccessWindow = errors.New("this target cannot be used at this time of the week")

var canonicalDayNames = map[string]time.Weekday{
	"sun":       time.Sunday,
	"sunday":    time.Sunday,
	"mon":       time.Monday,
	"monday":    time.Monday,
	"tue":       time.Tuesday,
	"tues":      time.Tuesday,
	"tuesday":   time.Tuesday,
	"wed":       time.Wednesday,
	"wednesday": time.Wednesday,
	"thu":       time.Thursday,
	"thur":      time.Thursday,
	"thurs":     time.Thursday,
	"thursday":  time.Thursday,
	"fri":       time.Friday,
	"friday":    time.Friday,
	"sat":       time.Saturday,
	"saturday":  time.Saturday,
}

var weekdayLabels = [7]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// NormaliseAccessWindow validates and canonicalises a target's optional maintenance window settings.
func NormaliseAccessWindow(daysRaw, startRaw, endRaw, tzRaw string) (days, start, end, tz string, err error) {
	daysRaw = strings.TrimSpace(daysRaw)
	startRaw = strings.TrimSpace(startRaw)
	endRaw = strings.TrimSpace(endRaw)
	tzRaw = strings.TrimSpace(tzRaw)

	if (startRaw == "") != (endRaw == "") {
		return "", "", "", "", errors.New("both window_start and window_end are required when configuring a maintenance window")
	}
	if startRaw != "" {
		sMin, sErr := parseHHMM(startRaw)
		if sErr != nil {
			return "", "", "", "", fmt.Errorf("invalid window_start %q (expected HH:MM): %w", startRaw, sErr)
		}
		eMin, eErr := parseHHMM(endRaw)
		if eErr != nil {
			return "", "", "", "", fmt.Errorf("invalid window_end %q (expected HH:MM): %w", endRaw, eErr)
		}
		if sMin == eMin {
			return "", "", "", "", errors.New("window_start and window_end must differ")
		}
		start = fmt.Sprintf("%02d:%02d", sMin/60, sMin%60)
		end = fmt.Sprintf("%02d:%02d", eMin/60, eMin%60)
	}

	if daysRaw != "" {
		seen := make(map[time.Weekday]bool)
		var ordered []string
		for _, tok := range strings.Split(daysRaw, ",") {
			key := strings.ToLower(strings.TrimSpace(tok))
			if key == "" {
				continue
			}
			wd, ok := canonicalDayNames[key]
			if !ok {
				return "", "", "", "", fmt.Errorf("invalid weekday %q in allowed_days (expected Mon..Sun)", tok)
			}
			if !seen[wd] {
				seen[wd] = true
				ordered = append(ordered, weekdayLabels[wd])
			}
		}
		if len(ordered) == 0 {
			return "", "", "", "", errors.New("allowed_days must contain at least one weekday (Mon..Sun)")
		}
		days = strings.Join(ordered, ",")
	}

	if tzRaw == "" {
		tzRaw = "Australia/Sydney"
	}
	if _, locErr := time.LoadLocation(tzRaw); locErr != nil {
		return "", "", "", "", fmt.Errorf("invalid window_timezone %q: %w", tzRaw, locErr)
	}
	return days, start, end, tzRaw, nil
}

// EvaluateAccessWindow checks whether now falls inside target's configured maintenance window.
// Supports both same-day windows (e.g. 08:00-18:00) and overnight windows (e.g. 22:00-04:00).
func EvaluateAccessWindow(t Target, now time.Time) (bool, string) {
	if strings.TrimSpace(t.AllowedDays) == "" && strings.TrimSpace(t.WindowStart) == "" && strings.TrimSpace(t.WindowEnd) == "" {
		return true, ""
	}
	tzName := strings.TrimSpace(t.WindowTimezone)
	if tzName == "" {
		tzName = "Australia/Sydney"
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		// Fail closed if persisted timezone metadata is corrupt or unknown.
		return false, fmt.Sprintf("target %s has invalid maintenance window timezone %q; refusing standard access (fail closed)", t.Name, tzName)
	}
	localNow := now.In(loc)
	curMins := localNow.Hour()*60 + localNow.Minute()

	allowedDays, daysOK := parseDaySetStrict(t.AllowedDays)
	if !daysOK {
		// Fail closed if persisted allowed_days metadata is corrupt.
		return false, fmt.Sprintf("target %s has invalid allowed_days %q; refusing standard access (fail closed)", t.Name, t.AllowedDays)
	}
	dayAllowed := func(wd time.Weekday) bool {
		if strings.TrimSpace(t.AllowedDays) == "" {
			return true
		}
		return allowedDays[wd]
	}

	if strings.TrimSpace(t.WindowStart) == "" && strings.TrimSpace(t.WindowEnd) == "" {
		if dayAllowed(localNow.Weekday()) {
			return true, ""
		}
		return false, formatWindowDenial(t, localNow, tzName)
	}

	startMins, sErr := parseHHMM(t.WindowStart)
	endMins, eErr := parseHHMM(t.WindowEnd)
	if sErr != nil || eErr != nil || startMins == endMins {
		// Fail closed if persisted window boundaries are corrupted.
		return false, fmt.Sprintf("target %s has invalid maintenance window hours (%q-%q); refusing standard access (fail closed)", t.Name, t.WindowStart, t.WindowEnd)
	}

	if startMins < endMins {
		// Same-day window: [startMins, endMins)
		if dayAllowed(localNow.Weekday()) && curMins >= startMins && curMins < endMins {
			return true, ""
		}
		return false, formatWindowDenial(t, localNow, tzName)
	}

	// Overnight window: [startMins, 24:00) on day D, or [00:00, endMins) belonging to day D-1.
	if curMins >= startMins && dayAllowed(localNow.Weekday()) {
		return true, ""
	}
	if curMins < endMins {
		prevDay := (localNow.Weekday() + 6) % 7
		if dayAllowed(prevDay) {
			return true, ""
		}
	}
	return false, formatWindowDenial(t, localNow, tzName)
}

func formatWindowDenial(t Target, localNow time.Time, tzName string) string {
	var spec []string
	if t.AllowedDays != "" {
		spec = append(spec, t.AllowedDays)
	}
	if t.WindowStart != "" && t.WindowEnd != "" {
		spec = append(spec, t.WindowStart+"-"+t.WindowEnd)
	}
	windowDesc := strings.Join(spec, " ") + " " + tzName
	return fmt.Sprintf("target %s only permits standard JIT access during %s (current local time: %s); use audited Break-Glass for genuine emergencies",
		t.Name, windowDesc, localNow.Format("Mon 15:04 MST"))
}

func parseDaySetStrict(daysRaw string) (map[time.Weekday]bool, bool) {
	daysRaw = strings.TrimSpace(daysRaw)
	if daysRaw == "" {
		return nil, true
	}
	set := make(map[time.Weekday]bool)
	for _, tok := range strings.Split(daysRaw, ",") {
		key := strings.ToLower(strings.TrimSpace(tok))
		if key == "" {
			continue
		}
		wd, ok := canonicalDayNames[key]
		if !ok {
			return nil, false
		}
		set[wd] = true
	}
	if len(set) == 0 {
		return nil, false
	}
	return set, true
}

func isASCIIDigits(s string) bool {
	if len(s) == 0 || len(s) > 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseHHMM(s string) (int, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || !isASCIIDigits(parts[0]) || !isASCIIDigits(parts[1]) {
		return 0, errors.New("must be HH:MM")
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour must be 00..23")
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute must be 00..59")
	}
	return h*60 + m, nil
}
