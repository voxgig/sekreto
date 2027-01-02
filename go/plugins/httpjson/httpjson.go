package httpjson

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/voxgig/sekreto/go/internal/jstext"
	"github.com/voxgig/sekreto/go/sekreto"
)

// A vault API never legitimately redirects, and a followed redirect would
// carry X-Vault-Token to the redirect's host (and could downgrade https to
// http) - checkaddr only validates the configured address, so it cannot
// see the target. Refuse to follow one.
var client = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{Proxy: nil},
}

const maxbody = 8 * 1024 * 1024

func SafeURL(target string) string {
	return strings.SplitN(target, "?", 2)[0]
}

// HeaderValue takes the blanks off both ends of a header's value, and refuses
// one that is not printable ASCII. INTERNAL: exported for the port's own tool.
func HeaderValue(name string, value string, target string) (string, error) {
	sent := strings.Trim(value, "\t\n\r ")

	for _, char := range []byte(sent) {
		if '\t' != char && (' ' > char || '~' < char) {
			return "", sekreto.Fail("sekreto: cannot send the " + name + " header to " +
				SafeURL(target) + ": it holds a character that no header can carry")
		}
	}

	return sent, nil
}

// Call makes one JSON round-trip, returning the status and decoded
// body. Network failure is always an error - an unreachable store is a
// store that could not answer. A refusal is returned as refuse made it,
// before anything is opened.
func Call(method string, target string, headers map[string]string, payload string,
	refuse sekreto.Refuse) (int, any, error) {
	if nil != refuse {
		if refused := refuse(method, target); nil != refused {
			return 0, nil, refused
		}
	}

	if _, _, err := sekreto.SplitAddr(SafeURL(target)); nil != err {
		return 0, nil, err
	}

	var reader io.Reader
	if "" != payload {
		reader = strings.NewReader(payload)
	}

	request, err := http.NewRequest(method, target, reader)
	if nil != err {
		return 0, nil, sekreto.Fail("sekreto: bad url: " + SafeURL(target))
	}

	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		value, err := HeaderValue(name, headers[name], target)
		if nil != err {
			return 0, nil, err
		}
		request.Header.Set(name, value)
	}

	var begun atomic.Bool
	request = request.WithContext(httptrace.WithClientTrace(request.Context(),
		&httptrace.ClientTrace{GotFirstResponseByte: func() { begun.Store(true) }}))

	response, err := client.Do(request)
	if nil != err {
		// The wrapper repeats the query. What it wraps repeats the answer
		// once one has begun, and so can its error for the time limit.
		why := errors.Unwrap(err)
		if begun.Load() {
			if !os.IsTimeout(err) {
				return 0, nil, sekreto.Fail("sekreto: malformed response from " + SafeURL(target))
			}
			why = context.DeadlineExceeded
		}
		return 0, nil, sekreto.Fail("sekreto: cannot reach " + SafeURL(target) + ": " + why.Error())
	}
	defer response.Body.Close()

	if _, named := response.Header["Content-Length"]; named && 0 > response.ContentLength {
		return 0, nil, sekreto.Fail("sekreto: malformed response from " + SafeURL(target))
	}

	// LimitReader, not ReadAll: an endless body would otherwise be
	// accumulated in memory until the deadline, which on a loopback or
	// datacentre link is gigabytes. One byte over the bound is enough to
	// know it was exceeded.
	text, err := io.ReadAll(io.LimitReader(response.Body, maxbody+1))
	if nil != err {
		return response.StatusCode, nil, sekreto.Fail("sekreto: cannot read " + SafeURL(target))
	}
	if maxbody < int64(len(text)) {
		return response.StatusCode, nil, sekreto.Fail("sekreto: oversized response from " + SafeURL(target))
	}

	var body any
	if err := json.Unmarshal(text, &body); nil != err {
		if http.StatusOK == response.StatusCode {
			return response.StatusCode, nil, sekreto.Fail("sekreto: malformed response from " +
				SafeURL(target))
		}
		body = nil
	}

	return response.StatusCode, body, nil
}

func Get(target string, headers map[string]string, refuse sekreto.Refuse) (int, any, error) {
	return Call(http.MethodGet, target, headers, "", refuse)
}

func Dig(body any, keys ...string) any {
	node := body

	for _, key := range keys {
		object, is := node.(map[string]any)
		if !is {
			return nil
		}
		node = object[key]
	}

	return node
}

func DigText(body any, keys ...string) string {
	value := Dig(body, keys...)
	if nil == value {
		return ""
	}
	return ToString(value)
}

func ToNumber(value any) float64 {
	switch typed := value.(type) {
	case float64:
		return typed
	case string:
		return jstext.Number(typed)
	default:
		return 0
	}
}

const secondsinacentury = 100 * 365 * 24 * 3600.0

func Expiry(lifetime any) time.Time {
	seconds := ToNumber(lifetime)
	if !(0 < seconds) || math.IsInf(seconds, 1) {
		return time.Time{}
	}

	wait := math.Max(seconds-60, 1)
	if secondsinacentury < wait {
		wait = secondsinacentury
	}

	return time.Now().Add(time.Duration(wait * float64(time.Second)))
}

func Due(renewat time.Time) bool {
	return !renewat.IsZero() && !time.Now().Before(renewat)
}

func ToString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case bool:
		return strconv.FormatBool(typed)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	default:
		text, err := sekreto.WriteJSON(typed)
		if nil != err {
			return ""
		}
		return string(text)
	}
}

// Escape is RFC 3986 escaping, which is stricter than most standard
// escapers: everything but the unreserved characters is escaped, with
// uppercase hex - `!`, `'`, `(`, `)` and `*` included. It is what AWS
// signing wants, and what the canonical port's encodeURIComponent-built
// query strings decode identically from.
func Escape(text string) string {
	const hexdigit = "0123456789ABCDEF"

	var out strings.Builder

	for _, char := range []byte(text) {
		if 'A' <= char && 'Z' >= char || 'a' <= char && 'z' >= char ||
			'0' <= char && '9' >= char ||
			'-' == char || '_' == char || '.' == char || '~' == char {
			out.WriteByte(char)
		} else {
			out.WriteByte('%')
			out.WriteByte(hexdigit[char>>4])
			out.WriteByte(hexdigit[char&0xf])
		}
	}

	return out.String()
}
