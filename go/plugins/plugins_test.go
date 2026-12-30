// The plugin seam, from the plugins' side: the full set holds every kind,
// every kind builds from a spec, one plugin is enough for a chain that
// names only it, and a provider's refusal of its own configuration comes
// back out of the host as the SekretoError it went in as.

package plugins_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	plugin "github.com/voxgig/plugin/go/plugin"

	"github.com/voxgig/sekreto/go/plugins"
	"github.com/voxgig/sekreto/go/plugins/hashicorp"
	"github.com/voxgig/sekreto/go/sekreto"
)

var kinds = []string{
	"awsparams", "awssecrets", "azuresecrets", "boru", "doppler", "gcpsecrets",
	"hashicorp", "infisical", "minivault", "onepassword", "secretspec",
}

func TestTheFullSetHoldsEveryKind(t *testing.T) {
	names := []string{}
	for _, def := range plugins.All() {
		names = append(names, def.Name)
	}
	sort.Strings(names)

	if strings.Join(kinds, " ") != strings.Join(names, " ") {
		t.Fatalf("plugins: %v", names)
	}

	shipped := append([]string{}, sekreto.Kinds.Plugin...)
	sort.Strings(shipped)
	if strings.Join(kinds, " ") != strings.Join(shipped, " ") {
		t.Fatalf("Kinds.Plugin: %v", shipped)
	}
}

func TestEveryKindBuildsFromASpec(t *testing.T) {
	all := append(append([]string{}, sekreto.Kinds.Builtin...), kinds...)
	sort.Strings(all)

	// One spec that satisfies every kind's configuration check. The
	// vault's file is not opened here: its handle is lazy, and nothing
	// reaches a store until a lookup.
	chain := []*sekreto.ProviderSpec{}
	for _, kind := range all {
		chain = append(chain, &sekreto.ProviderSpec{
			Kind: kind, Addr: "http://127.0.0.1:8200", Token: "t",
			Dir: "/tmp", File: "/tmp/.env", Values: map[string]string{},
			Passphrase: "p",
		})
	}

	sek, err := sekreto.New(&sekreto.Options{Plugins: plugins.All(), Providers: chain})
	if nil != err {
		t.Fatal(err)
	}

	if strings.Join(all, " ") != strings.Join(sek.Stores(), " ") {
		t.Fatalf("stores: %v", sek.Stores())
	}
	for ref, status := range sek.Host().List() {
		if plugin.StatusLive != status {
			t.Fatalf("%s is %s", ref, status)
		}
	}
}

func TestOnePluginIsEnough(t *testing.T) {
	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{hashicorp.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "memory", Values: map[string]string{"API_TOKEN": "tok01"}},
			{Kind: "hashicorp", Name: "prod", Addr: "https://vault.example.com", Token: "t"},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	if "memory prod" != strings.Join(sek.Stores(), " ") {
		t.Fatalf("stores: %v", sek.Stores())
	}
	if "memory hashicorp:https://vault.example.com/secret" != strings.Join(sek.Sources(), " ") {
		t.Fatalf("sources: %v", sek.Sources())
	}
	if value, _ := sek.Get("api.token"); "tok01" != value {
		t.Fatalf("got %q", value)
	}

	list := sek.Host().List()
	if 2 != len(list) || plugin.StatusLive != list["memory"] || plugin.StatusLive != list["hashicorp$prod"] {
		t.Fatalf("list: %v", list)
	}
	if "dotenv env file hashicorp memory" != strings.Join(sek.Catalog().Names(), " ") {
		t.Fatalf("catalog: %v", sek.Catalog().Names())
	}

	_, err = sekreto.New(&sekreto.Options{
		Plugins:   []plugin.Definition{hashicorp.Plugin},
		Providers: []*sekreto.ProviderSpec{{Kind: "doppler", Token: "t"}},
	})
	want := "sekreto: unknown provider kind: doppler (available: dotenv, env, file, hashicorp, memory)" +
		" - doppler is a sekreto plugin, not built in: pass it in the Plugins option"
	if nil == err || want != err.Error() {
		t.Fatalf("got %v", err)
	}
}

// A provider that refuses its own configuration returns a SekretoError
// from inside the plugin's Define. The spec pins that message byte for
// byte, so it must come back out of the host as itself - not wrapped as
// plugin_define_failed, and not as a PluginError.
func TestARefusalComesBackOutAsItself(t *testing.T) {
	_, err := sekreto.New(&sekreto.Options{
		Plugins:   []plugin.Definition{hashicorp.Plugin},
		Providers: []*sekreto.ProviderSpec{{Kind: "hashicorp", Addr: "http://127.0.0.1:1", Token: "t", KV: 3}},
	})

	if nil == err || "sekreto: hashicorp: unsupported kv version: 3" != err.Error() {
		t.Fatalf("got %v", err)
	}
	if _, is := err.(*sekreto.SekretoError); !is {
		t.Fatalf("not a SekretoError: %T", err)
	}
}

// A spec, a list of specs and a list of pointers to them are each decoded
// into twice. The second document's kv is the one the store is opened
// with: the first's is not left beside it.
func TestASecondDocumentsKVReplacesTheFirsts(t *testing.T) {
	const refused = "sekreto: hashicorp: unsupported kv version: "
	const body = `"kind":"hashicorp","addr":"http://127.0.0.1:1","token":"t"`

	cases := []struct {
		first, second string
		kv            int
		kvjson        string
		wanted        string
	}{
		{`"kv":1.0`, `"kv":2`, 2, "", ""},
		{`"kv":"two"`, `"kv":1`, 1, "", ""},
		{`"kv":1.5`, `"kv":null`, 0, "", ""},
		{`"kv":2`, `"kv":"two"`, 0, `"two"`, refused + "two"},
		{`"kv":3`, `"kv":1.0`, 0, "1.0", ""},
		{`"kv":1.5`, `"kv":2,"kvjson":"1"`, 2, "1", ""},
		{`"kv":1.5`, `"kvjson":"2"`, 0, "2", ""},
		{`"kv":1.5`, `"mount":"kv"`, 0, "1.5", refused + "1.5"},
		{`"kv":1`, `"mount":"kv"`, 1, "", ""},
	}

	for _, entry := range cases {
		first := "{" + body + "," + entry.first + "}"
		second := "{" + body + "," + entry.second + "}"
		name := entry.first + " then " + entry.second

		one := &sekreto.ProviderSpec{}
		var list []sekreto.ProviderSpec
		var pointers []*sekreto.ProviderSpec

		for _, document := range []string{first, second} {
			if err := json.Unmarshal([]byte(document), one); nil != err {
				t.Fatalf("%s: %v", name, err)
			}
			if err := json.Unmarshal([]byte("["+document+"]"), &list); nil != err {
				t.Fatalf("%s: %v", name, err)
			}
			if err := json.Unmarshal([]byte("["+document+"]"), &pointers); nil != err {
				t.Fatalf("%s: %v", name, err)
			}
		}

		for _, spec := range []*sekreto.ProviderSpec{one, &list[0], pointers[0]} {
			if entry.kv != spec.KV || entry.kvjson != spec.KVJSON {
				t.Fatalf("%s: wanted KV %d and KVJSON %q, got %d and %q",
					name, entry.kv, entry.kvjson, spec.KV, spec.KVJSON)
			}

			got := ""
			_, err := sekreto.New(&sekreto.Options{
				Plugins:   []plugin.Definition{hashicorp.Plugin},
				Providers: []*sekreto.ProviderSpec{spec},
			})
			if nil != err {
				got = err.Error()
			}

			if entry.wanted != got {
				t.Fatalf("%s: wanted %q, got %q", name, entry.wanted, got)
			}
		}
	}
}

// A document's `iterations` is none given, a count a stretch runs, or -1,
// which the vault refuses. A document without one leaves the spec's own.
func TestADocumentsRoundCountIsACountOrNone(t *testing.T) {
	cases := []struct {
		written string
		want    int
	}{
		{"null", 0}, {"0", 0}, {`""`, 0}, {"false", 0},
		{"1", 1}, {"1000", 1000}, {"1000.0", 1000}, {"2147483647", 2147483647},
		{"1.5", -1}, {`"5"`, -1}, {`"five"`, -1}, {"true", -1}, {"[1000]", -1},
		{`{"a":1}`, -1}, {"-1", -1}, {"2147483648", -1}, {"4294967297", -1},
		{"1e21", -1}, {"1e999", -1},
	}

	for _, entry := range cases {
		spec := &sekreto.ProviderSpec{}
		document := `{"kind":"minivault","iterations":` + entry.written + `}`
		if err := json.Unmarshal([]byte(document), spec); nil != err {
			t.Fatalf("%s: %v", entry.written, err)
		}
		if entry.want != spec.Iterations {
			t.Fatalf("%s: wanted %d, got %d", entry.written, entry.want, spec.Iterations)
		}
	}

	kept := &sekreto.ProviderSpec{Iterations: 7}
	if err := json.Unmarshal([]byte(`{"kind":"minivault"}`), kept); nil != err {
		t.Fatal(err)
	}
	if 7 != kept.Iterations {
		t.Fatalf("no iterations: wanted 7, got %d", kept.Iterations)
	}
}

// A document's kv reaches the store's check as it was written, by SpecOf
// and by KVJSON alike. Read as an int on the way, "two" and 1.5 were
// refused in the decoder's words, which name a Go type.
func TestADocumentsKVIsJudgedAsWritten(t *testing.T) {
	cases := [][2]string{
		{"1", ""},
		{"2", ""},
		{"1.0", ""},
		{"null", ""},
		{"0", ""},
		{`""`, ""},
		{"false", ""},
		{"3", "3"},
		{"1.5", "1.5"},
		{`"two"`, "two"},
		{`"1"`, "1"},
		{"true", "true"},
		{"-1", "-1"},
		{"4294967297", "4294967297"},
		{"[1]", "[1]"},
		{`{"a":1}`, `{"a":1}`},
	}

	for _, entry := range cases {
		written, wanted := entry[0], ""
		if "" != entry[1] {
			wanted = "sekreto: hashicorp: unsupported kv version: " + entry[1]
		}

		var options map[string]any
		document := `{"kind":"hashicorp","addr":"http://127.0.0.1:1","token":"t","kv":` + written + `}`
		if err := json.Unmarshal([]byte(document), &options); nil != err {
			t.Fatalf("%s: %v", written, err)
		}

		read, err := sekreto.SpecOf(options)
		if nil != err {
			t.Fatalf("SpecOf %s: %v", written, err)
		}

		direct := &sekreto.ProviderSpec{}
		if err := json.Unmarshal([]byte(document), direct); nil != err {
			t.Fatalf("Unmarshal %s: %v", written, err)
		}

		set := &sekreto.ProviderSpec{Kind: "hashicorp", Addr: "http://127.0.0.1:1", Token: "t", KVJSON: written}

		for _, spec := range []*sekreto.ProviderSpec{read, direct, set} {
			got := ""
			_, err := sekreto.New(&sekreto.Options{
				Plugins:   []plugin.Definition{hashicorp.Plugin},
				Providers: []*sekreto.ProviderSpec{spec},
			})
			if nil != err {
				got = err.Error()
			}

			if wanted != got {
				t.Fatalf("kv %s: wanted %q, got %q", written, wanted, got)
			}
		}
	}
}
