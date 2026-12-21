package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// RFC 5424 facility and severity name → numeric maps. PRI = facility*8 + severity.
var facilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

var severities = map[string]int{
	"emerg": 0, "alert": 1, "crit": 2, "err": 3,
	"warning": 4, "notice": 5, "info": 6, "debug": 7,
}

// severitiesPerFacility is the facility multiplier in PRI = facility*8 + severity.
const severitiesPerFacility = 8

// RFC 5424 §6.2.3/§6.2.4 field-length limits for APP-NAME and HOSTNAME.
const (
	maxAppNameLen  = 48
	maxHostnameLen = 255
)

// RFC 5424 PRINTUSASCII bounds (%d33-126): the characters allowed in APP-NAME
// and HOSTNAME.
const (
	printUSASCIIMin = 33
	printUSASCIIMax = 126
)

// nilValue is the RFC 5424 NILVALUE, written for an empty header field.
const nilValue = "-"

// rfc5424TimeFormat is the TIMESTAMP layout: RFC 3339 in UTC with millisecond
// precision.
const rfc5424TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// priValue computes the RFC 5424 PRI value for numeric facility and severity codes.
func priValue(facility, severity int) int {
	return facility*severitiesPerFacility + severity
}

// validateRFC5424Field rejects a value that can't legally sit in an RFC 5424
// APP-NAME or HOSTNAME field: both are 1*maxLen PRINTUSASCII (%d33-126), a range
// that excludes space. A value containing a space or other non-printable
// character shifts every field after it once a collector splits the header on
// whitespace; an empty value is left alone here since it resolves to "-".
func validateRFC5424Field(name, value string, maxLen int) error {
	if value == "" {
		return nil
	}
	if len(value) > maxLen {
		return fmt.Errorf("%s %q is %d bytes, want at most %d", name, value, len(value), maxLen)
	}
	for _, r := range value {
		if r < printUSASCIIMin || r > printUSASCIIMax {
			return fmt.Errorf("%s %q contains %q, want only RFC 5424 PRINTUSASCII (33-126)", name, value, r)
		}
	}
	return nil
}

// fallbackHostname returns the OS hostname for the RFC 5424 HOSTNAME field
// when SYSLOG_HOSTNAME is unset. A lookup error or a hostname that fails
// validateRFC5424Field yields "" instead, which the formatter renders as the
// nil value "-", so an unusual OS hostname can't shift the header fields.
func fallbackHostname(lookup func() (string, error)) string {
	h, err := lookup()
	if err != nil || validateRFC5424Field("hostname", h, maxHostnameLen) != nil {
		return ""
	}
	return h
}

// isControl reports whether r is a C0 control, DEL, or a C1 control.
func isControl(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

// orNil returns v, or the RFC 5424 NILVALUE when v is empty.
func orNil(v string) string {
	if v == "" {
		return nilValue
	}
	return v
}

// buildSyslog renders one RFC 5424 message:
//
//	<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
//
// PROCID, MSGID and STRUCTURED-DATA are nil ("-"); MSG carries the JSON body
// collapsed to a single line so it stays one syslog record. Every control
// character (C0, DEL and C1) in the body is replaced by a space, so a body
// cannot inject terminal escapes or extra records; invalid UTF-8 bytes become
// U+FFFD.
func buildSyslog(pri int, ts time.Time, host, app, msg string) string {
	msg = strings.Map(func(r rune) rune {
		if isControl(r) {
			return ' '
		}
		return r
	}, msg)
	return fmt.Sprintf("<%d>1 %s %s %s - - - %s",
		pri, ts.UTC().Format(rfc5424TimeFormat), orNil(host), orNil(app), msg)
}

// frameFor wraps a syslog message for the wire. TCP uses RFC 6587
// octet-counting ("<len> <msg>") so a stream collector can split records
// unambiguously; UDP sends the bare message as one datagram.
func frameFor(network, msg string) []byte {
	if network == networkTCP {
		return []byte(strconv.Itoa(len(msg)) + " " + msg)
	}
	return []byte(msg)
}
