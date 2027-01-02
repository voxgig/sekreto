package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/voxgig/sekreto/go/internal/jstext"
	"github.com/voxgig/sekreto/go/plugins"
	"github.com/voxgig/sekreto/go/plugins/httpjson"
	"github.com/voxgig/sekreto/go/sekreto"
)

const lang = "go"

var kvshape = regexp.MustCompile(`^[+-]?[0-9]+`)

// kvof reads VAULT_KV as the canonical's parseInt(text, 10) does, past
// JavaScript's white space. No number is 0, which is none given.
func kvof(text string) int {
	found := kvshape.FindString(jstext.PastSpace(text))
	if "" == found {
		return 0
	}

	// Past its range Atoi gives the limit, which the store refuses.
	kv, _ := strconv.Atoi(found)
	return kv
}

func envor(name string, fallback string) string {
	if value, has := os.LookupEnv(name); has && "" != value {
		return value
	}
	return fallback
}

func chainfor(source string) []*sekreto.ProviderSpec {
	envspec := &sekreto.ProviderSpec{Kind: "env", Prefix: os.Getenv("SEKRETO_PREFIX")}
	dotenvspec := &sekreto.ProviderSpec{
		Kind: "dotenv",
		File: envor("SEKRETO_DOTENV", ".env"),
	}
	filespec := &sekreto.ProviderSpec{
		Kind: "file",
		Dir:  envor("SEKRETO_FILEDIR", "/run/secrets"),
	}

	kv := kvof(os.Getenv("VAULT_KV"))

	var auth *sekreto.AuthSpec
	if "" != os.Getenv("VAULT_AUTH") {
		auth = &sekreto.AuthSpec{
			Method:   os.Getenv("VAULT_AUTH"),
			Role:     os.Getenv("VAULT_ROLE"),
			JwtFile:  os.Getenv("VAULT_JWT_FILE"),
			RoleID:   os.Getenv("VAULT_ROLE_ID"),
			SecretID: os.Getenv("VAULT_SECRET_ID"),
		}
	}

	hashicorpspec := &sekreto.ProviderSpec{
		Kind:           "hashicorp",
		Addr:           os.Getenv("VAULT_ADDR"),
		Token:          os.Getenv("VAULT_TOKEN"),
		Mount:          os.Getenv("VAULT_MOUNT"),
		KV:             kv,
		VaultNamespace: os.Getenv("VAULT_NAMESPACE"),
		Auth:           auth,
	}
	boruspec := &sekreto.ProviderSpec{
		Kind:      "boru",
		Command:   envor("BORU_COMMAND", "boru"),
		Namespace: os.Getenv("BORU_NAMESPACE"),
		Home:      os.Getenv("BORU_HOME"),
	}

	// The same vault over its wire protocol (`boru vault serve`) instead
	// of the CLI: an address plus a capability token from `vault grant`.
	boruwirespec := &sekreto.ProviderSpec{
		Kind:      "boru",
		Addr:      os.Getenv("BORU_ADDR"),
		Token:     os.Getenv("BORU_TOKEN"),
		Namespace: os.Getenv("BORU_NAMESPACE"),
	}

	awssecretsspec := &sekreto.ProviderSpec{
		Kind:   "awssecrets",
		Region: os.Getenv("AWS_REGION"),
		Addr:   os.Getenv("AWS_ENDPOINT"),
	}

	awsparamsspec := &sekreto.ProviderSpec{
		Kind:   "awsparams",
		Region: os.Getenv("AWS_REGION"),
		Addr:   os.Getenv("AWS_ENDPOINT"),
		Prefix: os.Getenv("AWS_PARAM_PREFIX"),
	}

	gcpspec := &sekreto.ProviderSpec{
		Kind:         "gcpsecrets",
		Project:      os.Getenv("GCP_PROJECT"),
		Addr:         os.Getenv("GCP_ADDR"),
		MetadataAddr: os.Getenv("GCP_METADATA_ADDR"),
	}

	azurespec := &sekreto.ProviderSpec{
		Kind:         "azuresecrets",
		Vault:        os.Getenv("AZURE_VAULT"),
		Token:        os.Getenv("AZURE_TOKEN"),
		Tenant:       os.Getenv("AZURE_TENANT"),
		ClientID:     os.Getenv("AZURE_CLIENT_ID"),
		ClientSecret: os.Getenv("AZURE_CLIENT_SECRET"),
		LoginAddr:    os.Getenv("AZURE_LOGIN_ADDR"),
		ImdsAddr:     os.Getenv("AZURE_IMDS_ADDR"),
	}

	onepasswordspec := &sekreto.ProviderSpec{
		Kind:  "onepassword",
		Addr:  os.Getenv("OP_CONNECT_HOST"),
		Token: os.Getenv("OP_CONNECT_TOKEN"),
		Vault: os.Getenv("OP_VAULT"),
	}

	dopplerspec := &sekreto.ProviderSpec{
		Kind:    "doppler",
		Token:   os.Getenv("DOPPLER_TOKEN"),
		Project: os.Getenv("DOPPLER_PROJECT"),
		Config:  os.Getenv("DOPPLER_CONFIG"),
		Addr:    os.Getenv("DOPPLER_ADDR"),
	}

	// SecretSpec's own environment variables where it has them, so a
	// shell already set up for secretspec needs nothing further.
	secretspecspec := &sekreto.ProviderSpec{
		Kind:    "secretspec",
		Command: envor("SECRETSPEC_COMMAND", "secretspec"),
		File:    os.Getenv("SECRETSPEC_FILE"),
		Profile: os.Getenv("SECRETSPEC_PROFILE"),
		Backend: os.Getenv("SECRETSPEC_PROVIDER"),
		Reason:  os.Getenv("SECRETSPEC_REASON"),
	}

	// The mini vault, read-only here: the CLI is an app that needs a
	// secret, and writing one is a separate act with its own API.
	minivaultspec := &sekreto.ProviderSpec{
		Kind:       "minivault",
		File:       os.Getenv("SEKRETO_VAULT_FILE"),
		VaultKey:   os.Getenv("SEKRETO_VAULT_KEY"),
		Passphrase: os.Getenv("SEKRETO_VAULT_PASSPHRASE"),
	}

	infisicalspec := &sekreto.ProviderSpec{
		Kind:         "infisical",
		Addr:         os.Getenv("INFISICAL_ADDR"),
		Token:        os.Getenv("INFISICAL_TOKEN"),
		ClientID:     os.Getenv("INFISICAL_CLIENT_ID"),
		ClientSecret: os.Getenv("INFISICAL_CLIENT_SECRET"),
		Project:      os.Getenv("INFISICAL_PROJECT"),
		Environment:  os.Getenv("INFISICAL_ENV"),
		Path:         os.Getenv("INFISICAL_PATH"),
	}

	switch source {
	case "env":
		return []*sekreto.ProviderSpec{envspec}
	case "dotenv":
		return []*sekreto.ProviderSpec{dotenvspec}
	case "file":
		return []*sekreto.ProviderSpec{filespec}
	case "hashicorp":
		return []*sekreto.ProviderSpec{hashicorpspec}
	case "boru":
		return []*sekreto.ProviderSpec{boruspec}
	case "boruwire":
		return []*sekreto.ProviderSpec{boruwirespec}
	case "awssecrets":
		return []*sekreto.ProviderSpec{awssecretsspec}
	case "awsparams":
		return []*sekreto.ProviderSpec{awsparamsspec}
	case "gcpsecrets":
		return []*sekreto.ProviderSpec{gcpspec}
	case "azuresecrets":
		return []*sekreto.ProviderSpec{azurespec}
	case "onepassword":
		return []*sekreto.ProviderSpec{onepasswordspec}
	case "doppler":
		return []*sekreto.ProviderSpec{dopplerspec}
	case "infisical":
		return []*sekreto.ProviderSpec{infisicalspec}
	case "secretspec":
		return []*sekreto.ProviderSpec{secretspecspec}
	case "minivault":
		return []*sekreto.ProviderSpec{minivaultspec}
	default:
		// The default: the chain an app would actually ship with - local
		// overrides first, shared vaults last.
		return []*sekreto.ProviderSpec{envspec, dotenvspec, hashicorpspec, boruspec}
	}
}

func run() int {
	args := os.Args[1:]

	url := "http://127.0.0.1:8099/whoami"
	if 0 < len(args) {
		url = args[0]
	}

	source := "chain"
	for index, arg := range args {
		if "--source" == arg && index+1 < len(args) {
			source = args[index+1]
		}
	}

	// --store names a store outright: the secret must come from that one,
	// not from whichever provider happens to answer first.
	store := ""
	for index, arg := range args {
		if "--store" == arg && index+1 < len(args) {
			store = args[index+1]
		}
	}

	secrets, err := sekreto.New(&sekreto.Options{
		Plugins:   plugins.All(),
		Providers: chainfor(source),
		Refuse:    refusing(),
	})
	if nil != err {
		fmt.Fprintln(os.Stderr, "sekreto-cli: "+err.Error())
		return 2
	}

	var token string
	if "" == store {
		token, err = secrets.Get("api.token")
	} else {
		token, err = secrets.GetFrom(store, "api.token")
	}
	if nil != err {
		fmt.Fprintln(os.Stderr, "sekreto-cli: "+err.Error())
		return 2
	}

	request, err := http.NewRequest(http.MethodGet, url, nil)
	if nil != err {
		fmt.Fprintln(os.Stderr, "sekreto-cli: bad url: "+url)
		return 2
	}

	bearer, err := httpjson.HeaderValue("Authorization", "Bearer "+token, url)
	if nil != err {
		fmt.Fprintln(os.Stderr, "sekreto-cli: "+err.Error())
		return 1
	}

	request.Header.Set("Authorization", bearer)
	request.Header.Set("X-Sekreto-Lang", lang)

	response, err := http.DefaultClient.Do(request)
	if nil != err {
		fmt.Fprintln(os.Stderr, "sekreto-cli: "+secrets.Redact(err.Error()))
		return 1
	}
	defer response.Body.Close()

	text, _ := io.ReadAll(response.Body)

	if http.StatusOK != response.StatusCode {
		// Never print the token itself, even when the call fails.
		fmt.Fprintln(os.Stderr, "sekreto-cli: "+secrets.Redact(string(text)))
		return 1
	}

	var body map[string]any
	_ = json.Unmarshal(text, &body)

	caller, _ := body["caller"].(string)

	// A struct, not a map: encoding/json sorts map keys, and every port must
	// print the same bytes for test/integration.sh to compare them.
	out, _ := sekreto.WriteJSON(struct {
		Ok     bool   `json:"ok"`
		Lang   string `json:"lang"`
		Source string `json:"source"`
		Store  string `json:"store"`
		Caller string `json:"caller"`
	}{Ok: true, Lang: lang, Source: source, Store: store, Caller: caller})

	fmt.Println(string(out))

	return 0
}

// refusing reads SEKRETO_REFUSE, the methods this run refuses,
// comma-separated: how test/integration.sh drives Options.Refuse.
func refusing() sekreto.Refuse {
	listed, has := os.LookupEnv("SEKRETO_REFUSE")
	if !has {
		return nil
	}

	methods := strings.Split(listed, ",")
	return func(method string, url string) error {
		for _, one := range methods {
			if method == strings.TrimSpace(one) {
				return errors.New("refused " + method + " " + url)
			}
		}
		return nil
	}
}

func main() {
	os.Exit(run())
}
