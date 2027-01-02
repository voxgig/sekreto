package aws

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/voxgig/sekreto/go/plugins/httpjson"
	"github.com/voxgig/sekreto/go/sekreto"
)

// Sigv4Input is one request to sign. The JSON tags match the shared
// spec's sigv4 group, so a spec case decodes straight into it.
type Sigv4Input struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Service string            `json:"service"`
	Region  string            `json:"region"`
	KeyID   string            `json:"keyid"`
	Secret  string            `json:"secret"`
	// Session is the STS session token; signed as x-amz-security-token
	// when present.
	Session string `json:"session"`
	// Datetime is the signing moment, YYYYMMDDTHHMMSSZ. Passed in, never
	// sampled, so the function stays pure.
	Datetime string `json:"datetime"`
}

// whitespace is one run of whitespace, collapsed to a single space in
// canonical header values.
var whitespace = regexp.MustCompile(`\s+`)

func sha256hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func hmacsha256(key []byte, text string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(text))
	return mac.Sum(nil)
}

// percentdecode undoes percent-encoding without treating `+` as a space,
// the way the canonical port's decodeURIComponent does.
func percentdecode(text string) (string, error) {
	decoded, err := url.PathUnescape(text)
	if nil != err || !utf8.ValidString(decoded) {
		return "", sekreto.Fail("sekreto: sigv4: malformed escape in the query")
	}
	return decoded, nil
}

// canonicalquery is the canonical query string: each pair RFC 3986-escaped,
// sorted by escaped key then escaped value.
func canonicalquery(query string) (string, error) {
	if "" == query {
		return "", nil
	}

	pairs := [][2]string{}
	for _, pair := range strings.Split(query, "&") {
		key := pair
		value := ""
		if eq := strings.Index(pair, "="); -1 != eq {
			key = pair[:eq]
			value = pair[eq+1:]
		}

		key, err := percentdecode(key)
		if nil != err {
			return "", err
		}
		value, err = percentdecode(value)
		if nil != err {
			return "", err
		}
		pairs = append(pairs, [2]string{httpjson.Escape(key), httpjson.Escape(value)})
	}

	sort.Slice(pairs, func(left, right int) bool {
		if pairs[left][0] != pairs[right][0] {
			return pairs[left][0] < pairs[right][0]
		}
		return pairs[left][1] < pairs[right][1]
	})

	parts := []string{}
	for _, pair := range pairs {
		parts = append(parts, pair[0]+"="+pair[1])
	}

	return strings.Join(parts, "&"), nil
}

var addrparts = regexp.MustCompile(`(?s)^([^/?#]*//)?(?:[^/?#]*@)?([^/?#]*)(.*)$`)

// plainaddr is the address with its host as it is signed: in lower case,
// the port a plain number, and the scheme's own left out.
func plainaddr(addr string) (string, error) {
	parts := addrparts.FindStringSubmatch(addr)
	scheme, rest := strings.ToLower(parts[1]), parts[3]
	path, _, _ := strings.Cut(rest, "?")

	host, port, err := sekreto.SplitAddr(scheme + parts[2] + path)
	if nil != err {
		return "", err
	}

	if ("https://" == scheme && 443 == port) || ("http://" == scheme && 80 == port) {
		return scheme + host + rest, nil
	}
	return scheme + host + ":" + strconv.Itoa(port) + rest, nil
}

// SigV4 signs one request. It returns the headers to attach: authorization,
// x-amz-date, and x-amz-security-token when a session token was given.
func SigV4(input *Sigv4Input) (map[string]string, error) {
	addr, err := plainaddr(input.URL)
	if nil != err {
		return nil, err
	}

	parsed, err := url.Parse(addr)
	if nil != err {
		bare, _, _ := strings.Cut(addr, "?")
		return nil, sekreto.Fail("sekreto: not a valid http(s) address: " + bare)
	}

	query, err := canonicalquery(parsed.RawQuery)
	if nil != err {
		return nil, err
	}

	date := input.Datetime
	if 8 < len(date) {
		date = date[:8]
	}
	body := input.Body

	headers := map[string]string{}
	for key, value := range input.Headers {
		headers[strings.ToLower(key)] = whitespace.ReplaceAllString(strings.TrimSpace(value), " ")
	}
	headers["host"] = parsed.Host
	headers["x-amz-date"] = input.Datetime
	if "" != input.Session {
		headers["x-amz-security-token"] = input.Session
	}

	names := []string{}
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)

	var canonicalheaders strings.Builder
	for _, name := range names {
		canonicalheaders.WriteString(name + ":" + headers[name] + "\n")
	}
	signedheaders := strings.Join(names, ";")

	path := parsed.EscapedPath()
	if "" == path {
		path = "/"
	}

	canonicalrequest := strings.Join([]string{
		strings.ToUpper(input.Method),
		path,
		query,
		canonicalheaders.String(),
		signedheaders,
		sha256hex(body),
	}, "\n")

	scope := date + "/" + input.Region + "/" + input.Service + "/aws4_request"

	stringtosign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		input.Datetime,
		scope,
		sha256hex(canonicalrequest),
	}, "\n")

	kdate := hmacsha256([]byte("AWS4"+input.Secret), date)
	kregion := hmacsha256(kdate, input.Region)
	kservice := hmacsha256(kregion, input.Service)
	ksigning := hmacsha256(kservice, "aws4_request")
	signature := hex.EncodeToString(hmacsha256(ksigning, stringtosign))

	out := map[string]string{
		"authorization": "AWS4-HMAC-SHA256 Credential=" + input.KeyID + "/" + scope +
			", SignedHeaders=" + signedheaders + ", Signature=" + signature,
		"x-amz-date": input.Datetime,
	}

	if "" != input.Session {
		out["x-amz-security-token"] = input.Session
	}

	return out, nil
}
