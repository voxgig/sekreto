package minivault_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	plugin "github.com/voxgig/plugin/go/plugin"

	"github.com/voxgig/sekreto/go/plugins/minivault"
	"github.com/voxgig/sekreto/go/sekreto"
)

const master = "master-passphrase"

// The rounds every test here uses. The library default is 210000, which
// is the point of PBKDF2 and the wrong thing to pay per assertion.
const rounds = 1000

var made int

func vaultpath(t *testing.T) string {
	made++
	return filepath.Join(t.TempDir(), "vault"+strconv.Itoa(made)+".skmv")
}

func fresh(t *testing.T) *minivault.Vault {
	t.Helper()

	vault, err := minivault.Create(&minivault.Options{
		File: vaultpath(t), Passphrase: master, Iterations: rounds})
	if nil != err {
		t.Fatal(err)
	}

	return vault
}

// fixture copies a committed vault, so that a test which writes cannot
// edit the bytes the format contract is made of.
// Where the committed vaults live, found by walking up.
func fixturedir(t *testing.T) string {
	t.Helper()

	dir := "."
	for step := 0; step < 8; step++ {
		cand := filepath.Join(dir, "test", "fixture")
		if _, err := os.Stat(filepath.Join(cand, "minivault.skmv")); nil == err {
			return cand
		}
		dir = filepath.Join(dir, "..")
	}

	t.Fatal("sekreto: the fixture directory was not found")
	return ""
}

// Every committed vault, sorted.
func fixtures(t *testing.T) []string {
	t.Helper()

	held, err := os.ReadDir(fixturedir(t))
	if nil != err {
		t.Fatal(err)
	}

	names := []string{}
	for _, entry := range held {
		if strings.HasSuffix(entry.Name(), ".skmv") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	return names
}

// A committed vault, copied so that a case which writes cannot edit the
// bytes the format contract is made of.
func fixture(t *testing.T, name string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(fixturedir(t), name))
	if nil != err {
		t.Fatal(err)
	}

	mine := vaultpath(t)
	if err := os.WriteFile(mine, raw, 0o600); nil != err {
		t.Fatal(err)
	}

	return mine
}

func set(t *testing.T, vault *minivault.Vault, name string, value string) {
	t.Helper()
	if err := vault.Set(name, value); nil != err {
		t.Fatal(err)
	}
}

func get(t *testing.T, vault *minivault.Vault, name string) (string, bool) {
	t.Helper()
	value, has, err := vault.Get(name)
	if nil != err {
		t.Fatal(err)
	}
	return value, has
}

func list(t *testing.T, vault *minivault.Vault) []string {
	t.Helper()
	names, err := vault.List()
	if nil != err {
		t.Fatal(err)
	}
	return names
}

func same(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func refuses(t *testing.T, err error, message string) {
	t.Helper()
	if nil == err {
		t.Fatalf("expected a refusal: %s", message)
	}
	if message != err.Error() {
		t.Fatalf("got %q, want %q", err.Error(), message)
	}
}

// --- one file, one key -------------------------------------------------

func TestANewVaultHoldsNothing(t *testing.T) {
	vault := fresh(t)

	info, err := vault.Info()
	if nil != err {
		t.Fatal(err)
	}
	if minivault.MasterKey != info.Key || !info.Master || !info.Write || 0 != len(info.Grants) {
		t.Fatalf("info: %+v", info)
	}

	same(t, list(t, vault))

	if _, has := get(t, vault, "api.token"); has {
		t.Fatal("a new vault answered")
	}
}

func TestAWrittenSecretComesBack(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	set(t, vault, "db.pass", "hunter2")

	same(t, list(t, vault), "api.token", "db.pass")

	if value, has := get(t, vault, "api.token"); "tok01" != value || !has {
		t.Fatalf("api.token: %q %v", value, has)
	}

	// A SECOND HANDLE, not the same object: what is being checked is the
	// file, and a handle that answered from memory would pass either way.
	reopened, err := minivault.Open(&minivault.Options{File: vault.File(), Passphrase: master})
	if nil != err {
		t.Fatal(err)
	}
	if value, has := get(t, reopened, "db.pass"); "hunter2" != value || !has {
		t.Fatalf("db.pass: %q %v", value, has)
	}
}

func TestTheFileNamesNothingInPlaintext(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	raw, err := os.ReadFile(vault.File())
	if nil != err {
		t.Fatal(err)
	}

	if "SKMV" != string(raw[0:4]) || 1 != raw[4] {
		t.Fatalf("header: % x", raw[0:5])
	}

	// The key ids are plaintext and documented as such; a secret name is
	// not, and neither is a value.
	if !bytes.Contains(raw, []byte(minivault.MasterKey)) {
		t.Fatal("the key id is not plaintext")
	}
	if bytes.Contains(raw, []byte("api.token")) {
		t.Fatal("a secret name is in the clear")
	}
	if bytes.Contains(raw, []byte("tok01")) {
		t.Fatal("a secret value is in the clear")
	}
}

func TestRewritingANameReplacesIt(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "first")
	set(t, vault, "api.token", "second")

	same(t, list(t, vault), "api.token")
	if value, _ := get(t, vault, "api.token"); "second" != value {
		t.Fatalf("api.token: %q", value)
	}
}

func TestRemoveDropsAName(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Remove("api.token"); nil != err {
		t.Fatal(err)
	}

	same(t, list(t, vault))
	refuses(t, vault.Remove("api.token"), "sekreto: minivault: no such secret: api.token")
}

func TestABadNameIsRefused(t *testing.T) {
	vault := fresh(t)

	refuses(t, vault.Set("Api.Token", "x"), "sekreto: invalid name: Api.Token")

	_, _, err := vault.Get("api token")
	refuses(t, err, "sekreto: invalid name: api token")
}

// --- restricted keys ---------------------------------------------------

func TestARestrictedKeyMissesOnTheRest(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	set(t, vault, "db.pass", "hunter2")

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	ci, err := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-pass"})
	if nil != err {
		t.Fatal(err)
	}

	info, err := ci.Info()
	if nil != err {
		t.Fatal(err)
	}
	if info.Master || info.Write {
		t.Fatalf("info: %+v", info)
	}
	same(t, info.Grants, "api.token")

	if value, has := get(t, ci, "api.token"); "tok01" != value || !has {
		t.Fatalf("api.token: %q %v", value, has)
	}

	// Not an error: the vault answers as the key that opened it, so a
	// name outside the grant is a name this store does not hold.
	if _, has := get(t, ci, "db.pass"); has {
		t.Fatal("a restricted key read outside its grant")
	}

	// And it is never told the name exists.
	same(t, list(t, ci), "api.token")
}

func TestAReadOnlyKeyRefusesToWrite(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "db.pass", "hunter2")

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ro", Passphrase: "ro-pass", Names: []string{"db.pass"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "rw", Passphrase: "rw-pass", Names: []string{"db.pass"}, Write: true,
		Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	readonly, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ro", Passphrase: "ro-pass"})
	refuses(t, readonly.Set("db.pass", "x"), "sekreto: minivault: key ro is read-only")

	writable, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "rw", Passphrase: "rw-pass"})
	if err := writable.Set("db.pass", "rotated"); nil != err {
		t.Fatal(err)
	}

	if value, _ := get(t, vault, "db.pass"); "rotated" != value {
		t.Fatalf("db.pass: %q", value)
	}
}

func TestARestrictedKeyCannotWriteWhatItWasNotGranted(t *testing.T) {
	vault := fresh(t)

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "rw", Passphrase: "rw-pass", Names: []string{"db.pass"}, Write: true,
		Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	writable, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "rw", Passphrase: "rw-pass"})

	refuses(t, writable.Set("api.token", "x"),
		"sekreto: minivault: key rw was not granted api.token")
}

// A GRANT CAN PRECEDE THE SECRET, because the key for a name is derived
// from the name rather than stored against an entry. This is also the one
// path on which a restricted key reaches Set for a name that has no entry
// yet - and is refused, because writing a NEW name needs the master's
// name key.
func TestAGrantedNameThatDoesNotExistYet(t *testing.T) {
	vault := fresh(t)

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "rw", Passphrase: "rw-pass", Names: []string{"later.value"}, Write: true,
		Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	writable, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "rw", Passphrase: "rw-pass"})

	same(t, list(t, writable))
	if _, has := get(t, writable, "later.value"); has {
		t.Fatal("a grant invented a secret")
	}
	refuses(t, writable.Set("later.value", "mine"),
		"sekreto: minivault: creating the secret later.value needs a master key, and rw is restricted")

	set(t, vault, "later.value", "from the master")

	same(t, list(t, writable), "later.value")
	if value, _ := get(t, writable, "later.value"); "from the master" != value {
		t.Fatalf("later.value: %q", value)
	}

	if err := writable.Set("later.value", "now mine"); nil != err {
		t.Fatal(err)
	}
	if value, _ := get(t, vault, "later.value"); "now mine" != value {
		t.Fatalf("later.value: %q", value)
	}
}

func TestTheMasterListsEveryKey(t *testing.T) {
	vault := fresh(t)

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ops", Passphrase: "ops-pass", Names: []string{"db.pass", "api.token"},
		Write: true, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	keys, err := vault.Keys()
	if nil != err {
		t.Fatal(err)
	}
	if 3 != len(keys) {
		t.Fatalf("keys: %d", len(keys))
	}

	if minivault.MasterKey != keys[0].Key || !keys[0].Master || !keys[0].Write {
		t.Fatalf("master: %+v", keys[0])
	}
	if "ci" != keys[1].Key || keys[1].Master || keys[1].Write {
		t.Fatalf("ci: %+v", keys[1])
	}
	same(t, keys[1].Grants, "api.token")
	if "ops" != keys[2].Key || keys[2].Master || !keys[2].Write {
		t.Fatalf("ops: %+v", keys[2])
	}
	same(t, keys[2].Grants, "api.token", "db.pass")
}

func TestTheMasterOnlyMethodsRefuseARestrictedKey(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	ci, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-pass"})

	restricted := " needs a master key, and ci is restricted"

	_, err := ci.Keys()
	refuses(t, err, "sekreto: minivault: listing the keys"+restricted)
	refuses(t, ci.Remove("api.token"), "sekreto: minivault: removing a secret"+restricted)
	refuses(t, ci.Grant(&minivault.GrantSpec{Key: "x", Passphrase: "p"}),
		"sekreto: minivault: granting a key"+restricted)
	refuses(t, ci.Revoke(minivault.MasterKey), "sekreto: minivault: revoking a key"+restricted)
	refuses(t, ci.Rotate(), "sekreto: minivault: rotating the vault"+restricted)
}

func TestARepeatedKeyIdIsRefused(t *testing.T) {
	vault := fresh(t)

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Iterations: rounds}); nil != err {
		t.Fatal(err)
	}

	refuses(t, vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "other", Iterations: rounds}),
		"sekreto: minivault: key already exists: ci")
}

func TestRevokeDropsAKey(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}
	if err := vault.Revoke("ci"); nil != err {
		t.Fatal(err)
	}

	keys, _ := vault.Keys()
	if 1 != len(keys) {
		t.Fatalf("keys: %d", len(keys))
	}

	gone, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-pass"})
	_, err := gone.List()
	refuses(t, err, "sekreto: minivault: no such key: ci")

	refuses(t, vault.Revoke(minivault.MasterKey),
		"sekreto: minivault: a key cannot revoke itself: master")
	refuses(t, vault.Revoke("nobody"), "sekreto: minivault: no such key: nobody")
}

// Revoking bars the LIVE file; anyone who copied it keeps what they had.
// Rotating is what takes a secret back, and the cost is stated rather
// than hidden: every other key goes with it.
func TestRotateKeepsTheSecretsAndDropsEveryOtherKey(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	set(t, vault, "db.pass", "hunter2")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	before, err := os.ReadFile(vault.File())
	if nil != err {
		t.Fatal(err)
	}

	if err := vault.Rotate(); nil != err {
		t.Fatal(err)
	}

	same(t, list(t, vault), "api.token", "db.pass")
	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	keys, _ := vault.Keys()
	if 1 != len(keys) || minivault.MasterKey != keys[0].Key {
		t.Fatalf("keys: %+v", keys)
	}

	gone, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-pass"})
	_, err = gone.List()
	refuses(t, err, "sekreto: minivault: no such key: ci")

	after, _ := os.ReadFile(vault.File())
	if bytes.Equal(before, after) {
		t.Fatal("rotate left the bytes alone")
	}

	// The master passphrase is unchanged: rotating is not a password
	// change, and saying so is cheaper than a support question.
	reopened, _ := minivault.Open(&minivault.Options{File: vault.File(), Passphrase: master})
	if value, _ := get(t, reopened, "db.pass"); "hunter2" != value {
		t.Fatalf("db.pass: %q", value)
	}
}

// --- rekey -------------------------------------------------------------

type keyrecord struct {
	id    string
	salt  string
	iters uint32
}

// keyrecords reads each key record's id, salt and rounds straight off the
// bytes: what Rekey promises about the salt is invisible through the API.
func keyrecords(t *testing.T, file string) []keyrecord {
	t.Helper()

	raw, err := os.ReadFile(file)
	if nil != err {
		t.Fatal(err)
	}

	at := 8
	u8 := func() int { at++; return int(raw[at-1]) }
	u32 := func() uint32 { at += 4; return binary.BigEndian.Uint32(raw[at-4 : at]) }
	take := func(length int) []byte { at += length; return raw[at-length : at] }

	out := []keyrecord{}
	for count := u32(); 0 < count; count-- {
		id := string(take(u8()))
		salt := hex.EncodeToString(take(u8()))
		iters := u32()
		take(u8())
		take(int(u32()))
		take(u8())
		take(int(u32()))
		out = append(out, keyrecord{id: id, salt: salt, iters: iters})
	}
	return out
}

func recordof(t *testing.T, file string, id string) keyrecord {
	t.Helper()
	for _, record := range keyrecords(t, file) {
		if id == record.id {
			return record
		}
	}
	t.Fatalf("no key record: %s", id)
	return keyrecord{}
}

func ids(records []keyrecord) []string {
	out := []string{}
	for _, record := range records {
		out = append(out, record.id)
	}
	return out
}

func wrong(key string) string {
	return "sekreto: minivault: wrong passphrase for key " + key + ", or a damaged vault"
}

func opened(t *testing.T, file string, key string, passphrase string) *minivault.Vault {
	t.Helper()
	vault, err := minivault.Open(&minivault.Options{File: file, Key: key, Passphrase: passphrase})
	if nil != err {
		t.Fatal(err)
	}
	return vault
}

func rekey(t *testing.T, vault *minivault.Vault, passphrase string, options *minivault.RekeyOptions) {
	t.Helper()
	if err := vault.Rekey(passphrase, options); nil != err {
		t.Fatal(err)
	}
}

func grant(t *testing.T, vault *minivault.Vault, spec *minivault.GrantSpec) {
	t.Helper()
	if err := vault.Grant(spec); nil != err {
		t.Fatal(err)
	}
}

func keysof(t *testing.T, vault *minivault.Vault) []*minivault.KeyInfo {
	t.Helper()
	keys, err := vault.Keys()
	if nil != err {
		t.Fatal(err)
	}
	return keys
}

func TestRekeyRetiresTheOldPassphraseAndTheNewOneOpensTheKey(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	rekey(t, vault, "new-master", nil)

	_, _, err := opened(t, vault.File(), "", master).Get("api.token")
	refuses(t, err, wrong(minivault.MasterKey))
	if value, _ := get(t, opened(t, vault.File(), "", "new-master"), "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

func TestRekeyKeepsTheKeyIdItsRoleEveryGrantAndEverySecret(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")
	set(t, vault, "db.pass", "hunter2")
	grant(t, vault, &minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds})
	keys := keysof(t, vault)

	rekey(t, vault, "new-master", nil)

	reopened := opened(t, vault.File(), "", "new-master")
	info, err := reopened.Info()
	if nil != err {
		t.Fatal(err)
	}
	if minivault.MasterKey != info.Key || !info.Master || !info.Write || 0 != len(info.Grants) {
		t.Fatalf("info: %+v", info)
	}
	if !reflect.DeepEqual(keysof(t, reopened), keys) {
		t.Fatalf("keys: %+v, want %+v", keysof(t, reopened), keys)
	}
	same(t, list(t, reopened), "api.token", "db.pass")
	if value, _ := get(t, reopened, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
	if value, _ := get(t, reopened, "db.pass"); "hunter2" != value {
		t.Fatalf("db.pass: %q", value)
	}
	same(t, ids(keyrecords(t, vault.File())), minivault.MasterKey, "ci")
}

func TestRekeyLeavesEveryOtherKeyOpeningWithItsOwnPassphrase(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")
	grant(t, vault, &minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds})
	before := recordof(t, vault.File(), "ci")

	rekey(t, vault, "new-master", nil)

	if after := recordof(t, vault.File(), "ci"); before != after {
		t.Fatalf("ci: %+v, was %+v", after, before)
	}
	if value, _ := get(t, opened(t, vault.File(), "ci", "ci-pass"), "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

func TestRekeyDrawsAFreshSaltEvenForTheSamePassphrase(t *testing.T) {
	vault := fresh(t)
	before := recordof(t, vault.File(), minivault.MasterKey)

	rekey(t, vault, master, nil)

	after := recordof(t, vault.File(), minivault.MasterKey)
	if after.salt == before.salt || len(after.salt) != len(before.salt) {
		t.Fatalf("salt: %s, was %s", after.salt, before.salt)
	}
	same(t, list(t, opened(t, vault.File(), "", master)))
}

func TestRekeyKeepsTheIterationCountUnlessItIsGivenOne(t *testing.T) {
	vault := fresh(t)
	iters := func() uint32 { return recordof(t, vault.File(), minivault.MasterKey).iters }

	rekey(t, vault, "second", nil)
	if rounds != iters() {
		t.Fatalf("iters: %d", iters())
	}

	rekey(t, vault, "third", &minivault.RekeyOptions{Iterations: 0})
	if rounds != iters() {
		t.Fatalf("iters: %d", iters())
	}

	rekey(t, vault, "fourth", &minivault.RekeyOptions{Iterations: 1500})
	if 1500 != iters() {
		t.Fatalf("iters: %d", iters())
	}
	same(t, list(t, opened(t, vault.File(), "", "fourth")))

	rekey(t, vault, "fifth", &minivault.RekeyOptions{})
	if 1500 != iters() {
		t.Fatalf("iters: %d", iters())
	}
}

func TestRekeyRefusesABadPassphraseOrIterationCountAndChangesNothing(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")
	before, err := os.ReadFile(vault.File())
	if nil != err {
		t.Fatal(err)
	}

	err = vault.Rekey("", nil)
	refuses(t, err, "sekreto: minivault: a rekey needs a passphrase")
	var serr *sekreto.SekretoError
	if !errors.As(err, &serr) {
		t.Fatalf("not a SekretoError: %T", err)
	}

	// A Go int cannot be fractional, NaN or text; out of range is the rest.
	for _, iterations := range []int{-1, 1 << 32} {
		err := vault.Rekey("new-master", &minivault.RekeyOptions{Iterations: iterations})
		refuses(t, err,
			"sekreto: minivault: rekey iterations must be a whole number from 1 to 4294967295")
		if !errors.As(err, &serr) {
			t.Fatalf("not a SekretoError: %T", err)
		}
	}

	after, _ := os.ReadFile(vault.File())
	if !bytes.Equal(before, after) {
		t.Fatal("a refused rekey wrote the file")
	}
	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

func TestRekeyRefusesACountNoStretchRunsAndChangesNothing(t *testing.T) {
	var past, most int64 = 2147483648, 4294967295

	for _, iterations := range []int{int(past), int(most)} {
		t.Run(strconv.Itoa(iterations), func(t *testing.T) {
			vault := fresh(t)
			set(t, vault, "api.token", "tok01")
			before, _ := os.ReadFile(vault.File())

			err := vault.Rekey("new-master", &minivault.RekeyOptions{Iterations: iterations})
			refuses(t, err,
				"sekreto: minivault: unusable round count: "+strconv.Itoa(iterations))

			after, _ := os.ReadFile(vault.File())
			if !bytes.Equal(before, after) {
				t.Fatal("a refused rekey wrote the file")
			}
			if value, _ := get(t, vault, "api.token"); "tok01" != value {
				t.Fatalf("api.token: %q", value)
			}
		})
	}
}

func TestRekeyThroughAWrongPassphraseRaisesAndWritesNothing(t *testing.T) {
	vault := fresh(t)
	before, _ := os.ReadFile(vault.File())

	refuses(t, opened(t, vault.File(), "", "not it").Rekey("mine now", nil),
		wrong(minivault.MasterKey))

	after, _ := os.ReadFile(vault.File())
	if !bytes.Equal(before, after) {
		t.Fatal("a refused rekey wrote the file")
	}
}

func TestAHandleKeepsWorkingAfterItsOwnRekeyAndTheOldPassphraseRaises(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	other := opened(t, vault.File(), "", master)
	if value, _ := get(t, other, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	rekey(t, vault, "new-master", nil)

	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
	set(t, vault, "db.pass", "hunter2")
	vault.Close()
	if value, _ := get(t, vault, "db.pass"); "hunter2" != value {
		t.Fatalf("db.pass: %q", value)
	}

	// A RAISE, never a miss: a vault that missed here would send a chain
	// on to a weaker store.
	_, _, err := other.Get("api.token")
	refuses(t, err, wrong(minivault.MasterKey))
	_, err = opened(t, vault.File(), "", master).Has("api.token")
	refuses(t, err, wrong(minivault.MasterKey))
}

func TestARestrictedKeyRekeysItselfReadOnlyOrNot(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")
	set(t, vault, "db.pass", "hunter2")
	grant(t, vault, &minivault.GrantSpec{
		Key: "ro", Passphrase: "ro-pass", Names: []string{"api.token"}, Iterations: rounds})
	grant(t, vault, &minivault.GrantSpec{
		Key: "rw", Passphrase: "rw-pass", Names: []string{"db.pass"}, Write: true,
		Iterations: rounds})
	keys := keysof(t, vault)

	readonly := opened(t, vault.File(), "ro", "ro-pass")
	rekey(t, readonly, "ro-new", nil)
	if value, _ := get(t, readonly, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
	refuses(t, readonly.Set("api.token", "x"), "sekreto: minivault: key ro is read-only")

	writable := opened(t, vault.File(), "rw", "rw-pass")
	rekey(t, writable, "rw-new", &minivault.RekeyOptions{Iterations: 1200})
	set(t, writable, "db.pass", "rotated")

	_, err := opened(t, vault.File(), "ro", "ro-pass").List()
	refuses(t, err, wrong("ro"))
	info, err := opened(t, vault.File(), "ro", "ro-new").Info()
	if nil != err {
		t.Fatal(err)
	}
	if "ro" != info.Key || info.Master || info.Write {
		t.Fatalf("info: %+v", info)
	}
	same(t, info.Grants, "api.token")
	if 1200 != recordof(t, vault.File(), "rw").iters {
		t.Fatalf("rw iters: %d", recordof(t, vault.File(), "rw").iters)
	}

	// The master's view is untouched: rekeying needs no root, and the
	// metadata a master sealed is carried over as it was.
	if !reflect.DeepEqual(keysof(t, vault), keys) {
		t.Fatalf("keys: %+v, want %+v", keysof(t, vault), keys)
	}
	if value, _ := get(t, vault, "db.pass"); "rotated" != value {
		t.Fatalf("db.pass: %q", value)
	}
	if value, _ := get(t, opened(t, vault.File(), "", master), "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

func TestRotateThenRekeyWithdrawsEveryGrantAndRetiresThePassphrase(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")
	grant(t, vault, &minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds})

	if err := vault.Rotate(); nil != err {
		t.Fatal(err)
	}
	rekey(t, vault, "new-master", nil)

	keys := keysof(t, vault)
	if 1 != len(keys) || minivault.MasterKey != keys[0].Key {
		t.Fatalf("keys: %+v", keys)
	}
	_, err := opened(t, vault.File(), "ci", "ci-pass").List()
	refuses(t, err, "sekreto: minivault: no such key: ci")
	_, err = opened(t, vault.File(), "", master).List()
	refuses(t, err, wrong(minivault.MasterKey))
	if value, _ := get(t, opened(t, vault.File(), "", "new-master"), "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

// --- refusals ----------------------------------------------------------

func TestAWrongPassphraseAnUnknownKeyAndAMissingFile(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	wrong, _ := minivault.Open(&minivault.Options{File: vault.File(), Passphrase: "not it"})
	_, _, err := wrong.Get("api.token")
	refuses(t, err, "sekreto: minivault: wrong passphrase for key master, or a damaged vault")

	ghost, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ghost", Passphrase: master})
	_, _, err = ghost.Get("api.token")
	refuses(t, err, "sekreto: minivault: no such key: ghost")

	missing := vaultpath(t)
	absent, _ := minivault.Open(&minivault.Options{File: missing, Passphrase: master})
	_, _, err = absent.Get("api.token")
	refuses(t, err, "sekreto: minivault: no vault file: "+missing)
}

func TestADamagedFileIsRefused(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	raw, err := os.ReadFile(vault.File())
	if nil != err {
		t.Fatal(err)
	}

	broken := func(name string, content []byte) error {
		file := filepath.Join(filepath.Dir(vault.File()), name)
		if err := os.WriteFile(file, content, 0o600); nil != err {
			t.Fatal(err)
		}
		handle, _ := minivault.Open(&minivault.Options{File: file, Passphrase: master})
		_, _, err := handle.Get("api.token")
		if nil == err {
			t.Fatalf("%s was read", name)
		}
		return err
	}

	if err := broken("cut.skmv", raw[:len(raw)-20]); !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("cut: %v", err)
	}

	refuses(t, broken("extra.skmv", append(append([]byte{}, raw...), 0)),
		"sekreto: minivault: the vault file has trailing bytes")

	refuses(t, broken("wrong.skmv", []byte("not a vault at all, but long enough")),
		"sekreto: minivault: not a vault file")

	// A FLIPPED BIT IN THE CIPHERTEXT, which is what a GCM tag is for: a
	// vault that decrypts to something plausible would be worse than one
	// that refuses.
	bent := append([]byte{}, raw...)
	bent[len(bent)-1] ^= 0xff
	if err := broken("damaged.skmv", bent); !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged: %v", err)
	}
}

func TestCreatingOverAnExistingVaultIsRefused(t *testing.T) {
	vault := fresh(t)

	_, err := minivault.Create(&minivault.Options{
		File: vault.File(), Passphrase: "other", Iterations: rounds})
	refuses(t, err, "sekreto: minivault: vault file already exists: "+vault.File())
}

func TestAVaultNeedsAFileAndAPassphrase(t *testing.T) {
	_, err := minivault.Open(&minivault.Options{Passphrase: master})
	refuses(t, err, "sekreto: minivault: a vault needs a file")

	_, err = minivault.Open(&minivault.Options{File: vaultpath(t)})
	refuses(t, err, "sekreto: minivault: a vault needs a passphrase")
}

// An EMPTY key is no key, so it means `master`. It is not a contrived
// case: the CLI reads SEKRETO_VAULT_KEY, and an unset shell variable
// expands to the empty string rather than to nothing at all.
func TestAnEmptyKeyMeansTheMasterKey(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	opened, err := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "", Passphrase: master})
	if nil != err {
		t.Fatal(err)
	}

	if value, _ := get(t, opened, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	info, err := opened.Info()
	if nil != err {
		t.Fatal(err)
	}
	if minivault.MasterKey != info.Key {
		t.Fatalf("key: %q", info.Key)
	}
}

// A count below one, or past what a stretch runs, is refused where a key
// would be made, and makes no vault.
func TestAnUnusableRoundCountMakesNoVault(t *testing.T) {
	var past int64 = 2147483648

	for _, iterations := range []int{-1, -1000, int(past)} {
		want := "sekreto: minivault: unusable round count: " + strconv.Itoa(iterations)
		file := vaultpath(t)

		_, err := minivault.Create(&minivault.Options{
			File: file, Passphrase: master, Iterations: iterations})
		if nil == err || want != err.Error() {
			t.Fatalf("create %d: %v", iterations, err)
		}

		creates, err := minivault.Open(&minivault.Options{
			File: file, Passphrase: master, Iterations: iterations, Create: true})
		if nil != err {
			t.Fatal(err)
		}
		if _, err := creates.List(); nil == err || want != err.Error() {
			t.Fatalf("a store that creates %d: %v", iterations, err)
		}

		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a file of %d: %v", iterations, err)
		}
	}

	vault := fresh(t)
	err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: -1})
	if nil == err || "sekreto: minivault: unusable round count: -1" != err.Error() {
		t.Fatalf("grant: %v", err)
	}
}

// The count is read back off the file's bytes.
func TestACountOfZeroIsNoneGiven(t *testing.T) {
	made := vaultpath(t)
	if _, err := minivault.Create(&minivault.Options{
		File: made, Passphrase: master, Iterations: 0}); nil != err {
		t.Fatal(err)
	}
	if iters := recordof(t, made, "master").iters; 210000 != iters {
		t.Fatalf("create: %d", iters)
	}

	opened := vaultpath(t)
	creates, err := minivault.Open(&minivault.Options{
		File: opened, Passphrase: master, Iterations: 0, Create: true})
	if nil != err {
		t.Fatal(err)
	}
	if _, err := creates.List(); nil != err {
		t.Fatal(err)
	}
	if iters := recordof(t, opened, "master").iters; 210000 != iters {
		t.Fatalf("a store that creates: %d", iters)
	}

	vault := fresh(t)
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: 0}); nil != err {
		t.Fatal(err)
	}
	if iters := recordof(t, vault.File(), "ci").iters; rounds != iters {
		t.Fatalf("grant: %d", iters)
	}
}

// setiters overwrites the round count of the first key record on disk.
func setiters(t *testing.T, file string, iters uint32) {
	t.Helper()

	raw, err := os.ReadFile(file)
	if nil != err {
		t.Fatal(err)
	}

	at := 12
	at += 1 + int(raw[at])
	at += 1 + int(raw[at])
	binary.BigEndian.PutUint32(raw[at:at+4], iters)

	if err := os.WriteFile(file, raw, 0o600); nil != err {
		t.Fatal(err)
	}
}

func TestAKeyRecordWhoseCountNoStretchRunsIsRefused(t *testing.T) {
	for _, iters := range []uint32{0, 2147483648, 4294967295} {
		t.Run(strconv.FormatUint(uint64(iters), 10), func(t *testing.T) {
			file := vaultpath(t)
			made, err := minivault.Create(&minivault.Options{
				File: file, Passphrase: master, Iterations: 1})
			if nil != err {
				t.Fatal(err)
			}
			set(t, made, "api.token", "tok01")

			setiters(t, file, iters)
			changed, _ := os.ReadFile(file)
			want := "sekreto: minivault: unusable round count: " +
				strconv.FormatUint(uint64(iters), 10)

			_, _, err = opened(t, file, "", master).Get("api.token")
			refuses(t, err, want)

			// `made` holds the ring it unwrapped before the count changed,
			// so its Rekey is the first to stretch over the record's count.
			refuses(t, made.Rekey("new-master", nil), want)

			after, _ := os.ReadFile(file)
			if !bytes.Equal(changed, after) {
				t.Fatal("a refused rekey wrote the file")
			}
		})
	}
}

func TestCreateMakesTheFileWhenAsked(t *testing.T) {
	file := vaultpath(t)

	made, err := minivault.Open(&minivault.Options{
		File: file, Passphrase: master, Iterations: rounds, Create: true})
	if nil != err {
		t.Fatal(err)
	}
	set(t, made, "api.token", "tok01")

	reopened, _ := minivault.Open(&minivault.Options{File: file, Passphrase: master})
	if value, _ := get(t, reopened, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

// --- the format, across ports ------------------------------------------

func TestAKeyGrantedNothingStillWritesAGrantsMap(t *testing.T) {
	vault := fresh(t)

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-phrase", Names: []string{}, Iterations: rounds}); nil != err {
		t.Fatal(err)
	}

	info, err := os.Stat(vault.File())
	if nil != err {
		t.Fatal(err)
	}
	if 401 != info.Size() {
		t.Fatalf("vault is %d bytes, canonical writes 401", info.Size())
	}

	// ...and it is still a usable handle that reaches nothing.
	ci, err := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-phrase"})
	if nil != err {
		t.Fatal(err)
	}
	same(t, list(t, ci))
}

func TestTheCommittedFixtureReads(t *testing.T) {
	names := fixtures(t)
	if 0 == len(names) {
		t.Fatal("sekreto: no committed vault was found")
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) { readfixture(t, name) })
	}
}

func TestTheCommittedFixtureRekeysAndOnlyTheNewPassphraseOpensIt(t *testing.T) {
	names := fixtures(t)
	if 0 == len(names) {
		t.Fatal("sekreto: no committed vault was found")
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			file := fixture(t, name)

			rekey(t, opened(t, file, "", "fixture-master"), "fixture-rekeyed", nil)

			_, err := opened(t, file, "", "fixture-master").List()
			refuses(t, err, wrong(minivault.MasterKey))
			rekeyed := opened(t, file, "", "fixture-rekeyed")
			if value, _ := get(t, rekeyed, "deep.nested.name"); "fixture-deep" != value {
				t.Fatalf("deep.nested.name: %q", value)
			}
			if 3 != len(keysof(t, rekeyed)) {
				t.Fatalf("keys: %d", len(keysof(t, rekeyed)))
			}
			reader := opened(t, file, "reader", "fixture-reader")
			if value, _ := get(t, reader, "api.token"); "fixture-token" != value {
				t.Fatalf("api.token: %q", value)
			}
		})
	}
}

// THE REKEYED FIXTURE IS THIS PORT'S REKEY OUTPUT, which every port then
// reads: each key record carries a salt its base file does not.
func TestTheCommittedRekeyedFixtureDiffersFromItsBaseInEverySalt(t *testing.T) {
	base := keyrecords(t, filepath.Join(fixturedir(t), "minivault-go.skmv"))
	rekeyed := keyrecords(t, filepath.Join(fixturedir(t), "minivault-go-rekey.skmv"))

	same(t, ids(rekeyed), ids(base)...)
	for index, record := range rekeyed {
		if rounds != record.iters {
			t.Fatalf("%s iters: %d", record.id, record.iters)
		}
		if record.salt == base[index].salt {
			t.Fatalf("%s kept its salt", record.id)
		}
	}
}

func readfixture(t *testing.T, name string) {
	file := fixture(t, name)

	vault, err := minivault.Open(&minivault.Options{File: file, Passphrase: "fixture-master"})
	if nil != err {
		t.Fatal(err)
	}

	same(t, list(t, vault), "api.token", "db.pass", "deep.nested.name")

	for name, want := range map[string]string{
		"api.token":        "fixture-token",
		"db.pass":          "fixture-pass",
		"deep.nested.name": "fixture-deep",
	} {
		if value, has := get(t, vault, name); want != value || !has {
			t.Fatalf("%s: %q %v", name, value, has)
		}
	}

	keys, err := vault.Keys()
	if nil != err {
		t.Fatal(err)
	}
	if 3 != len(keys) {
		t.Fatalf("keys: %d", len(keys))
	}
	if !keys[0].Master || "reader" != keys[1].Key || keys[1].Write || !keys[2].Write {
		t.Fatalf("keys: %+v %+v %+v", keys[0], keys[1], keys[2])
	}
	same(t, keys[1].Grants, "api.token")
	same(t, keys[2].Grants, "db.pass")

	reader, _ := minivault.Open(&minivault.Options{
		File: file, Key: "reader", Passphrase: "fixture-reader"})
	same(t, list(t, reader), "api.token")
	if value, _ := get(t, reader, "api.token"); "fixture-token" != value {
		t.Fatalf("api.token: %q", value)
	}
	if _, has := get(t, reader, "db.pass"); has {
		t.Fatal("reader read outside its grant")
	}

	writer, _ := minivault.Open(&minivault.Options{
		File: file, Key: "writer", Passphrase: "fixture-writer"})
	if err := writer.Set("db.pass", "written by this port"); nil != err {
		t.Fatal(err)
	}
	if value, _ := get(t, vault, "db.pass"); "written by this port" != value {
		t.Fatalf("db.pass: %q", value)
	}
}

// --- what a handle must not let a caller do ----------------------------

// A READ-ONLY KEY MUST STAY READ-ONLY. Set asks Info.Write whether this
// key may write, so handing the caller the value that answer lives in
// let it flip its own permission: a key minted without Write overwrote a
// granted secret.
func TestTheKeyInformationACallerGetsIsACopy(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ro", Passphrase: "ro-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	readonly, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ro", Passphrase: "ro-pass"})

	info, err := readonly.Info()
	if nil != err {
		t.Fatal(err)
	}
	if info.Write {
		t.Fatal("a read-only key reported Write")
	}

	info.Write = true
	info.Master = true
	info.Grants = append(info.Grants, "db.pass")

	refuses(t, readonly.Set("api.token", "escalated"),
		"sekreto: minivault: key ro is read-only")

	_, err = readonly.Keys()
	if nil == err {
		t.Fatal("a restricted key listed the keys")
	}

	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	// ...and the next reading of it is unaffected by what was done to
	// the last one.
	again, err := readonly.Info()
	if nil != err {
		t.Fatal(err)
	}
	if again.Write || again.Master {
		t.Fatalf("info: %+v", again)
	}
	same(t, again.Grants, "api.token")
}

// REVOKING BARS THE LIVE FILE, which is what this library says it does.
// A handle that derived its keys once and never looked at the file again
// kept answering from memory, so the promise held only for a handle
// opened after the revoke.
func TestARevokedKeyStopsReadingFromAnOpenHandle(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	ci, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "ci-pass"})
	if value, _ := get(t, ci, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	if err := vault.Revoke("ci"); nil != err {
		t.Fatal(err)
	}

	_, _, err := ci.Get("api.token")
	refuses(t, err, "sekreto: minivault: no such key: ci")

	_, err = ci.List()
	refuses(t, err, "sekreto: minivault: no such key: ci")
}

func TestAReGrantedKeyIdRefusesTheOldPassphrase(t *testing.T) {
	vault := fresh(t)

	set(t, vault, "api.token", "tok01")
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "first", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	ci, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "first"})
	if value, _ := get(t, ci, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	if err := vault.Revoke("ci"); nil != err {
		t.Fatal(err)
	}
	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "second", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	_, _, err := ci.Get("api.token")
	refuses(t, err, "sekreto: minivault: wrong passphrase for key ci, or a damaged vault")

	next, _ := minivault.Open(&minivault.Options{
		File: vault.File(), Key: "ci", Passphrase: "second"})
	if value, _ := get(t, next, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}

// A length the format cannot record. `small` writes one byte, so a
// longer id wrapped it and the writer appended the whole thing anyway:
// every field after it shifted, and a Grant replaced a working vault
// with an unreadable one without saying so.
func TestAKeyIdLongerThanTheFormatAllows(t *testing.T) {
	long := strings.Repeat("k", 256)

	_, err := minivault.Create(&minivault.Options{
		File: vaultpath(t), Key: long, Passphrase: master, Iterations: rounds})
	if nil == err || !strings.Contains(err.Error(), "key id is longer than 255 bytes") {
		t.Fatalf("create: %v", err)
	}

	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	err = vault.Grant(&minivault.GrantSpec{Key: long, Passphrase: "p", Iterations: rounds})
	if nil == err || !strings.Contains(err.Error(), "key id is longer than 255 bytes") {
		t.Fatalf("grant: %v", err)
	}

	// The vault it would have destroyed is untouched.
	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}

	err = vault.Grant(&minivault.GrantSpec{
		Key: strings.Repeat("é", 128), Passphrase: "p", Iterations: rounds})
	if nil == err || !strings.Contains(err.Error(), "key id is longer than 255 bytes") {
		t.Fatalf("grant multibyte: %v", err)
	}
}

func TestTwoHandlesOnOneFileSerializeTheirWrites(t *testing.T) {
	vault := fresh(t)
	file := vault.File()

	const writers = 4
	const each = 10

	done := make(chan error, writers)

	for index := 0; index < writers; index++ {
		go func(index int) {
			handle, err := minivault.Open(&minivault.Options{File: file, Passphrase: master})
			if nil != err {
				done <- err
				return
			}
			for round := 0; round < each; round++ {
				name := "w" + strconv.Itoa(index) + ".v"
				if err := handle.Set(name, strconv.Itoa(round)); nil != err {
					done <- err
					return
				}
			}
			done <- nil
		}(index)
	}

	for index := 0; index < writers; index++ {
		if err := <-done; nil != err {
			t.Fatal(err)
		}
	}

	// EVERY writer's name survives. A lost update drops one entirely,
	// because the losing rename carries a snapshot taken before it.
	names, err := vault.List()
	if nil != err {
		t.Fatal(err)
	}
	if writers != len(names) {
		t.Fatalf("names: %v", names)
	}
	for index := 0; index < writers; index++ {
		value, has, err := vault.Get("w" + strconv.Itoa(index) + ".v")
		if nil != err || !has || strconv.Itoa(each-1) != value {
			t.Fatalf("w%d.v: %q %v %v", index, value, has, err)
		}
	}
}

// --- the chain ---------------------------------------------------------

func TestAVaultIsOneStoreInAChain(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "from the vault")

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "memory", Values: map[string]string{"DB_PASS": "from memory"}},
			{Kind: "minivault", File: vault.File(), Passphrase: master},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	if value, err := sek.Get("api.token"); "from the vault" != value || nil != err {
		t.Fatalf("api.token: %q %v", value, err)
	}
	if value, err := sek.Get("db.pass"); "from memory" != value || nil != err {
		t.Fatalf("db.pass: %q %v", value, err)
	}
	if value, err := sek.GetFrom("minivault", "api.token"); "from the vault" != value || nil != err {
		t.Fatalf("getfrom: %q %v", value, err)
	}

	same(t, sek.Sources(), "memory", "minivault:"+vault.File())
	same(t, sek.Stores(), "memory", "minivault")
}

func TestARestrictedKeyInAChainFallsThrough(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "from the vault")
	set(t, vault, "db.pass", "vault password")

	if err := vault.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"api.token"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", File: vault.File(), VaultKey: "ci", Passphrase: "ci-pass"},
			{Kind: "memory", Values: map[string]string{"DB_PASS": "the fallback"}},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	if value, _ := sek.Get("api.token"); "from the vault" != value {
		t.Fatalf("api.token: %q", value)
	}
	if value, _ := sek.Get("db.pass"); "the fallback" != value {
		t.Fatalf("db.pass: %q", value)
	}
	if value, has, err := sek.TryFrom("minivault", "db.pass"); has || nil != err {
		t.Fatalf("tryfrom: %q %v %v", value, has, err)
	}
}

// --- the programmatic API ----------------------------------------------

// THE POINT OF THE EXPORT. A chain reads; a vault is also written to, and
// voxgig/plugin's exports are how a definition publishes an API of its
// own beside the provider the host asked it for.
func TestTheVaultBehindAStoreIsReachableAsAnAPI(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "first")

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", File: vault.File(), Passphrase: master},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	api, err := minivault.VaultOf(sek, "")
	if nil != err {
		t.Fatal(err)
	}

	if vault.File() != api.File() {
		t.Fatalf("file: %q", api.File())
	}
	same(t, list(t, api), "api.token")

	if err := api.Set("added.here", "through the host"); nil != err {
		t.Fatal(err)
	}
	if err := api.Grant(&minivault.GrantSpec{
		Key: "ci", Passphrase: "ci-pass", Names: []string{"added.here"}, Iterations: rounds,
	}); nil != err {
		t.Fatal(err)
	}

	// The file is what changed, so a chain built afterwards sees it.
	after, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", File: vault.File(), VaultKey: "ci", Passphrase: "ci-pass"},
		},
	})
	if nil != err {
		t.Fatal(err)
	}
	if value, err := after.Get("added.here"); "through the host" != value || nil != err {
		t.Fatalf("added.here: %q %v", value, err)
	}
}

func TestTwoVaultsAreTwoStores(t *testing.T) {
	one := fresh(t)
	set(t, one, "api.token", "first")
	two := fresh(t)
	set(t, two, "api.token", "second")

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", Name: "app", File: one.File(), Passphrase: master},
			{Kind: "minivault", Name: "ops", File: two.File(), Passphrase: master},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	same(t, sek.Stores(), "app", "ops")

	if value, _ := sek.GetFrom("app", "api.token"); "first" != value {
		t.Fatalf("app: %q", value)
	}
	if value, _ := sek.GetFrom("ops", "api.token"); "second" != value {
		t.Fatalf("ops: %q", value)
	}

	if _, err := minivault.VaultOf(sek, ""); nil == err {
		t.Fatal("the alias picked one of two")
	}
	named, err := minivault.VaultOf(sek, "ops")
	if nil != err {
		t.Fatal(err)
	}
	if two.File() != named.File() {
		t.Fatalf("file: %q", named.File())
	}
}

func TestAnExplicitStoreNameMustExist(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "first")

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", Name: "app", File: vault.File(), Passphrase: master},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	_, err = minivault.VaultOf(sek, "minivault")
	refuses(t, err, "sekreto: minivault: no minivault store named minivault in this chain")

	_, err = minivault.VaultOf(sek, "nosuchstore")
	refuses(t, err, "sekreto: minivault: no minivault store named nosuchstore in this chain")

	// The omitted argument still uses the alias, which is the whole point
	// of having one.
	for _, store := range []string{"", "app"} {
		found, err := minivault.VaultOf(sek, store)
		if nil != err {
			t.Fatal(err)
		}
		if vault.File() != found.File() {
			t.Fatalf("%q: %s", store, found.File())
		}
	}
}

func TestAChainWithNoVaultSaysSo(t *testing.T) {
	sek, err := sekreto.New(&sekreto.Options{
		Providers: []*sekreto.ProviderSpec{{Kind: "memory", Values: map[string]string{}}},
	})
	if nil != err {
		t.Fatal(err)
	}

	_, err = minivault.VaultOf(sek, "")
	refuses(t, err, "sekreto: minivault: no minivault store in this chain")
}

// --- configuration -----------------------------------------------------

func TestAChainMissingTheFileOrThePassphraseIsRefused(t *testing.T) {
	_, err := sekreto.New(&sekreto.Options{
		Plugins:   []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{{Kind: "minivault"}},
	})
	refuses(t, err, "sekreto: minivault: a vault needs a file")

	var serr *sekreto.SekretoError
	if !errors.As(err, &serr) {
		t.Fatalf("not a SekretoError: %T", err)
	}

	_, err = sekreto.New(&sekreto.Options{
		Plugins:   []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{{Kind: "minivault", File: vaultpath(t)}},
	})
	refuses(t, err, "sekreto: minivault: a vault needs a passphrase")
}

// Nothing is opened at construction, which is what makes a chain with a
// vault in it cost no key derivation until a secret is wanted - and also
// means a missing file surfaces at the first lookup.
func TestTheFileIsReachedAtTheFirstLookup(t *testing.T) {
	file := vaultpath(t)

	sek, err := sekreto.New(&sekreto.Options{
		Plugins: []plugin.Definition{minivault.Plugin},
		Providers: []*sekreto.ProviderSpec{
			{Kind: "minivault", File: file, Passphrase: master},
		},
	})
	if nil != err {
		t.Fatal(err)
	}

	if status := sek.Host().List()["minivault"]; "live" != string(status) {
		t.Fatalf("status: %v", status)
	}

	_, err = sek.Get("api.token")
	refuses(t, err, "sekreto: minivault: no vault file: "+file)
}

func TestCloseForgetsTheDerivedKeys(t *testing.T) {
	vault := fresh(t)
	set(t, vault, "api.token", "tok01")

	vault.Close()

	if value, _ := get(t, vault, "api.token"); "tok01" != value {
		t.Fatalf("api.token: %q", value)
	}
}
