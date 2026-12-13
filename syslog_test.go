package main

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPriValue(t *testing.T) {
	cases := []struct {
		facility, severity string
		want               int
	}{
		{"kern", "emerg", 0},
		{"local0", "info", 134},
		{"local7", "debug", 191},
		{"auth", "warning", 36},
	}
	for _, c := range cases {
		if got := priValue(facilities[c.facility], severities[c.severity]); got != c.want {
			t.Errorf("priValue(%s, %s) = %d, want %d", c.facility, c.severity, got, c.want)
		}
	}
}

func TestFacilityAndSeverityTables(t *testing.T) {
	if len(facilities) != 20 {
		t.Errorf("facilities has %d entries, want 20 (kern..ftp, local0..local7)", len(facilities))
	}
	if len(severities) != 8 {
		t.Errorf("severities has %d entries, want 8", len(severities))
	}
	for name, code := range severities {
		if code < 0 || code >= severitiesPerFacility {
			t.Errorf("severity %s = %d, want 0..7", name, code)
		}
	}
}

func TestValidateRFC5424Field_Boundaries(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		maxLen  int
		wantErr bool
	}{
		{"empty is allowed", "", 4, false},
		{"exactly max length", strings.Repeat("a", maxAppNameLen), maxAppNameLen, false},
		{"one over max length", strings.Repeat("a", maxAppNameLen+1), maxAppNameLen, true},
		{"lowest printable (!)", "!", 4, false},
		{"highest printable (~)", "~", 4, false},
		{"space rejected", "a b", 4, true},
		{"DEL rejected", "a\x7f", 4, true},
		{"tab rejected", "a\tb", 4, true},
		{"non-ASCII rejected", "é", 4, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateRFC5424Field("FIELD", c.value, c.maxLen)
			if (err != nil) != c.wantErr {
				t.Fatalf("validateRFC5424Field(%q) err = %v, wantErr %v", c.value, err, c.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "FIELD") {
				t.Errorf("error %q does not name the field", err)
			}
		})
	}
}

func TestIsControl(t *testing.T) {
	for _, r := range []rune{0x00, '\n', '\r', 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f} {
		if !isControl(r) {
			t.Errorf("isControl(%U) = false, want true", r)
		}
	}
	for _, r := range []rune{' ', 'a', '~', 0xa0, 'é', '世'} {
		if isControl(r) {
			t.Errorf("isControl(%U) = true, want false", r)
		}
	}
}

func TestOrNil(t *testing.T) {
	if got := orNil(""); got != nilValue {
		t.Errorf("orNil(\"\") = %q, want %q", got, nilValue)
	}
	if got := orNil("host"); got != "host" {
		t.Errorf("orNil(host) = %q", got)
	}
}

func TestBuildSyslog_TimestampIsUTCMillis(t *testing.T) {
	loc := time.FixedZone("UTC+2", 2*60*60)
	ts := time.Date(2026, 3, 4, 7, 8, 9, 123456789, loc)
	got := buildSyslog(134, ts, "h", "a", "m")
	want := "<134>1 2026-03-04T05:08:09.123Z h a - - - m"
	if got != want {
		t.Errorf("buildSyslog = %q, want %q", got, want)
	}
}

func TestBuildSyslog_KeepsNonControlUnicode(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := buildSyslog(134, ts, "h", "a", `{"name":"Zoë 世界"}`)
	if !strings.HasSuffix(got, ` {"name":"Zoë 世界"}`) {
		t.Errorf("non-control Unicode was altered: %q", got)
	}
}

func TestFrameFor_CountsBytesNotRunes(t *testing.T) {
	msg := "é世" // 2 + 3 bytes
	got := string(frameFor(networkTCP, msg))
	if want := strconv.Itoa(len(msg)) + " " + msg; got != want || !strings.HasPrefix(got, "5 ") {
		t.Errorf("tcp frame = %q, want %q", got, want)
	}
}
