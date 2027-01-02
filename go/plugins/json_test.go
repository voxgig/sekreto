// Which texts a store's answer and a `SecretString` may be. A port of
// typescript/test/json.test.ts.

package plugins_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/voxgig/sekreto/go/plugins"
	"github.com/voxgig/sekreto/go/sekreto"
)

// Texts that JSON.parse refuses.
var notjson = []string{
	`{"a":1} x`, `{"a":1}{"a":2}`, `{"a":1}}`, `{"a":1},`, "1 2", "[1]]", "truex", "nullx",
	`{"a":1 "b":2}`, "[1 2]", `{"a":1]`, "[1}", `{"a":1,}`, "[1,]", `{,"a":1}`, "[,1]",
	`{"a":1,,"b":2}`, "[1,,2]", `{"a"}`, `{"a" 1}`, `{"a"=1}`, `{"a":}`, `{"a"::1}`, "{a:1}",
	"{'a':1}", "'a'", "tru", "True", "undefined", `"\q"`, `"\'"`, `"\x41"`, `"\U0041"`, `"\0"`,
	"\"\\\n\"", `/* c */{"a":1}`, `{"a":1/* c */}`, `{"a":1}//c`, "{\"a\":1//c\n}", "#c\n{\"a\":1}",
	"\"x\x01y\"", "\"x\ty\"", "\"x\ny\"", "\"x\ry\"", "\"x\x1fy\"", "\"x\x00y\"", "{\"x\ty\":1}",
	"[\f1]", "[\v1]", "[\x001]", "[\x1c1]", "[\u00851]", "[\u00a01]", "[\u16801]", "[\u20001]",
	"[\u20281]", "[\u202f1]", "[\u205f1]", "[\u30001]", "\f1", "1\f", "1\x00", `{"a":"b`, `{"a":"b"`,
	`{"a":`, `{"a"`, `{"a`, "{", "[1", "[", `"a`, `"a\`, `"a\u00`, "", " ",
}

// Texts that it reads, each with what it holds under `a`.
var isjson = []struct{ text, want string }{
	{" \t\r\n{ \"b\" : [ ] , \"c\" : [ 1 , 2 ] , \"a\" : \"x\" } \t\r\n", "x"},
	{`{"b":{},"c":null,"d":true,"e":false,"f":-0.5e+1,"a":"x"}`, "x"},
	{`{"a":"\"\\\/\b\f\n\r\t\u0041\u00e9\u20AC"}`, "\"\\/\b\f\n\r\tA\u00e9\u20ac"},
	{`{"a":"\\q"}`, `\q`}, {`{"a":"// \"/* \\"}`, `// "/* \`},
	{"{\"a\":\"\x7f\u0085\u2028\"}", "\x7f\u0085\u2028"}, {`{"a":"x","a":"y"}`, "y"},
	{`{"a":"x","b":1,"a":{"a":"z"},"a":"y"}`, "y"}, {`{"":"x","a":"y"}`, "y"},
}

// What a chain of one store makes of an answer.
func asked(t *testing.T, spec sekreto.ProviderSpec, name string, answer string) (string, bool, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()

	spec.Addr = server.URL
	sek, err := sekreto.New(&sekreto.Options{
		Plugins: plugins.All(), Providers: []*sekreto.ProviderSpec{&spec},
	})
	if nil != err {
		t.Fatal(err)
	}
	return sek.Try(name)
}

func secretstring(t *testing.T, text string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"SecretString": text})
	if nil != err {
		t.Fatal(err)
	}
	return string(body)
}

func TestATextIsReadAsJSONParseReadsIt(t *testing.T) {
	vault := sekreto.ProviderSpec{Kind: "hashicorp", Token: "t", KV: 1}
	aws := sekreto.ProviderSpec{Kind: "awssecrets", Region: "r", KeyID: "k", Secret: "s"}

	for _, text := range notjson {
		_, _, err := asked(t, vault, "api.a", text)
		if nil == err || !strings.Contains(err.Error(), "malformed response") {
			t.Errorf("%q as an answer: %v", text, err)
		}

		value, _, err := asked(t, aws, "api", secretstring(t, text))
		if nil != err || text != value {
			t.Errorf("%q as a SecretString: %q %v", text, value, err)
		}

		value, has, err := asked(t, aws, "api.a", secretstring(t, text))
		if nil != err || has {
			t.Errorf("a field of %q: %q %v", text, value, err)
		}
	}

	for _, row := range isjson {
		value, _, err := asked(t, vault, "api.a", `{"data":`+row.text+`}`)
		if nil != err || row.want != value {
			t.Errorf("%q in an answer: %q %v", row.text, value, err)
		}

		value, _, err = asked(t, aws, "api.a", secretstring(t, row.text))
		if nil != err || row.want != value {
			t.Errorf("%q as a SecretString: %q %v", row.text, value, err)
		}
	}
}
