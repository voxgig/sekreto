package sekreto

import (
	"strconv"
	"strings"
)

func SafeAddr(addr string) string {
	mark := strings.Index(addr, "://")
	if -1 == mark {
		return addr
	}

	rest := addr[mark+3:]
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); -1 != end {
		authority = rest[:end]
	}

	at := strings.LastIndex(authority, "@")
	if -1 == at {
		return addr
	}

	return addr[:mark+3] + "[redacted]" + addr[mark+3+at:]
}

func CheckAddr(addr string) error {
	host, _, err := SplitAddr(addr)
	if nil != err {
		return err
	}

	if strings.HasPrefix(addr, "https://") {
		return nil
	}

	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return nil
	}

	return Fail("sekreto: refusing to send a token in plaintext to " + SafeAddr(addr) + " (use https)")
}

// SplitAddr answers the host in lower case, brackets and all, and the port:
// the scheme's own where the address names none. It refuses all that
// CheckAddr does but plaintext.
func SplitAddr(addr string) (string, int, error) {
	scheme := ""
	if strings.HasPrefix(addr, "https://") {
		scheme = "https://"
	} else if strings.HasPrefix(addr, "http://") {
		scheme = "http://"
	} else {
		return "", 0, Fail("sekreto: not an http(s) address: " + SafeAddr(addr))
	}

	rest := addr[len(scheme):]
	end := strings.IndexAny(rest, "/?#")
	authority := rest
	if -1 != end {
		authority = rest[:end]
	}

	if strings.Contains(authority, "@") {
		return "", 0, Fail("sekreto: refusing an address with embedded credentials: " + SafeAddr(addr))
	}

	// A bracketed IPv6 literal keeps its brackets. Splitting the authority on
	// the first colon yields "[", so http://[::1]:8200 could never match -
	// which made the "[::1]" entry above unreachable, and refused a
	// legitimate local vault.
	mark := strings.Index(authority+":", ":")
	if strings.HasPrefix(authority, "[") {
		mark = strings.Index(authority, "]") + 1
	}
	host, port := strings.ToLower(authority[:mark]), authority[mark:]

	if "" == port || ":" == port {
		if "https://" == scheme {
			return host, 443, nil
		}
		return host, 80, nil
	}

	// ParseUint takes digits alone: Atoi would take a sign.
	number, err := strconv.ParseUint(port[1:], 10, 16)
	if ':' != port[0] || nil != err || 0 == number {
		return "", 0, Fail("sekreto: not a valid http(s) address: " + SafeAddr(addr))
	}

	return host, int(number), nil
}
