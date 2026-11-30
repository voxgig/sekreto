// The Refuse option, past what the shared spec can show: an allowed request
// still goes out, and every request is asked, the login too. A port of
// typescript/test/refuse.test.ts.

package plugins_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/voxgig/sekreto/go/plugins"
	"github.com/voxgig/sekreto/go/plugins/hashicorp"
	"github.com/voxgig/sekreto/go/sekreto"
)

type vault struct {
	mu   sync.Mutex
	seen []string
}

func (v *vault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	v.mu.Lock()
	v.seen = append(v.seen, r.Method+" "+r.URL.RequestURI())
	v.mu.Unlock()
	w.Header().Set("content-type", "application/json")
	switch {
	case http.MethodPost == r.Method && "/v1/auth/approle/login" == r.URL.Path:
		_, _ = w.Write([]byte(`{"auth":{"client_token":"tok","lease_duration":0}}`))
	case http.MethodGet == r.Method && "/v1/secret/data/api" == r.URL.Path:
		_, _ = w.Write([]byte(`{"data":{"data":{"token":"S3"}}}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{}`))
	}
}

func (v *vault) requests() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return strings.Join(v.seen, ", ")
}

func approle(addr string) *sekreto.ProviderSpec {
	return &sekreto.ProviderSpec{Kind: "hashicorp", Addr: addr,
		Auth: &sekreto.AuthSpec{Method: "approle", RoleID: "r", SecretID: "s"}}
}

func TestRefuseIsAskedBeforeEveryRequestAndNilLetsItGo(t *testing.T) {
	store := &vault{}
	server := httptest.NewServer(store)
	defer server.Close()

	asked := []string{}
	sek, err := sekreto.New(&sekreto.Options{
		Plugins:   plugins.All(),
		Providers: []*sekreto.ProviderSpec{approle(server.URL)},
		Refuse: func(method string, url string) error {
			asked = append(asked, method+" "+url)
			return nil
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	value, err := sek.Get("api.token")
	if nil != err || "S3" != value {
		t.Fatalf("get: %q %v", value, err)
	}
	want := "POST " + server.URL + "/v1/auth/approle/login, GET " + server.URL + "/v1/secret/data/api"
	if want != strings.Join(asked, ", ") {
		t.Fatalf("asked: %v", asked)
	}
	if "POST /v1/auth/approle/login, GET /v1/secret/data/api" != store.requests() {
		t.Fatalf("sent: %s", store.requests())
	}
}

func TestARefusalSendsNothingAndReturnsTheCallbacksOwnError(t *testing.T) {
	store := &vault{}
	server := httptest.NewServer(store)
	defer server.Close()

	blocked := errors.New("blocked")
	sek, err := sekreto.New(&sekreto.Options{
		Plugins: plugins.All(),
		Providers: []*sekreto.ProviderSpec{
			approle(server.URL),
			{Kind: "memory", Values: map[string]string{"API_TOKEN": "weaker"}},
		},
		Refuse: func(method string, url string) error {
			if http.MethodGet == method {
				return nil
			}
			return blocked
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	if _, err := sek.Get("api.token"); blocked != err {
		t.Fatalf("Get: %v", err)
	}
	if _, found, err := sek.Try("api.token"); found || blocked != err {
		t.Fatalf("Try: %v %v", found, err)
	}
	if _, found, err := sek.TryFrom("hashicorp", "api.token"); found || blocked != err {
		t.Fatalf("TryFrom: %v %v", found, err)
	}
	if "" != store.requests() {
		t.Fatalf("sent: %s", store.requests())
	}
}

func TestAProviderBuiltByHandTakesRefuse(t *testing.T) {
	store := &vault{}
	server := httptest.NewServer(store)
	defer server.Close()

	refused := sekreto.Fail("by hand")
	sek, err := sekreto.New(&sekreto.Options{
		Providers: []*sekreto.ProviderSpec{{Provider: &hashicorp.Provider{
			Addr: server.URL, Token: "t",
			Refuse: func(string, string) error { return refused },
		}}},
	})
	if nil != err {
		t.Fatal(err)
	}

	if _, err := sek.Get("api.token"); refused != err {
		t.Fatalf("Get: %v", err)
	}
	if "" != store.requests() {
		t.Fatalf("sent: %s", store.requests())
	}
}
