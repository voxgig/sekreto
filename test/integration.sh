#!/usr/bin/env bash
#
# The end-to-end proof, against mock servers.
#
# spec/sekreto.json proves each port computes the same answers. This proves
# they can actually get a secret and use it: for every language, and for
# every secret source, run that port's CLI against a real token-protected
# API and check what comes back.
#
# The token lives in four different places - an environment variable, a
# .env file, a HashiCorp vault and a boru vault - and the CLI is never told
# which one it came from. That indirection is the whole library.
#
# The servers here are MOCKS: each speaks its vendor's published wire
# protocol, reimplemented in-tree (see test/mockhashicorp.js and friends).
# That makes this suite fast and hermetic enough to run on every push. It
# also makes it a claim - "this is what the real server does" - which
# test/realstores.sh checks against the real servers in Docker.
#
# Usage: test/integration.sh [lang...]      (default: every built port)
#
# A port that is not built is skipped, so a partial checkout still tests
# what it has. Set REQUIRE_ALL=1 to turn that skip into a failure - CI does,
# because there a missing CLI means a build broke, and a skipped port that
# reads as green is how a broken port ships.

set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)

# What a check is, and how a port's CLI is invoked, is shared with
# test/realstores.sh so that the two suites cannot drift.
# shellcheck source=test/checks.sh
. "$HERE/checks.sh"

API_PORT=${API_PORT:-8099}
VAULT_PORT=${VAULT_PORT:-8200}
VAULT2_PORT=${VAULT2_PORT:-8201}
AWS_PORT=${AWS_PORT:-8202}
GCP_PORT=${GCP_PORT:-8203}
AZURE_PORT=${AZURE_PORT:-8204}
OP_PORT=${OP_PORT:-8205}
DOPPLER_PORT=${DOPPLER_PORT:-8206}
INFISICAL_PORT=${INFISICAL_PORT:-8207}
BORU_SERVE_PORT=${BORU_SERVE_PORT:-8208}
# A vault that holds a DIFFERENT secret, so a lookup of this suite's one
# secret answers 404. See the "404 is a miss" check.
VAULT404_PORT=${VAULT404_PORT:-8209}

# The one secret that matters. Long enough that redaction applies to it.
TOKEN=${API_TOKEN:-s3cr3t-integration-token}
VAULT_TOKEN=vault-root-token

# Fixed test credentials for the cloud mocks. The AWS pair is the same
# example pair AWS's own SigV4 test suite publishes.
AWS_KEYID=AKIDEXAMPLE
AWS_SECRETKEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
SA_JWT=eyJhbGciOiJub25lIn0.integration-service-account.jwt
APPROLE_ID=approle-role-id
APPROLE_SECRET=approle-secret-id
GCP_PROJECT=proj-integration
AZ_TENANT=tenant-integration
AZ_CLIENT=client-integration
AZ_SECRET=azure-client-secret
OP_TOKEN=op-connect-token
OP_VAULT_NAME=devvault
DOPPLER_TOK=dp.st.integration
INF_CLIENT=machine-integration
INF_SECRET=infisical-client-secret
INF_WORKSPACE=w-integration
INF_ENV=prod

# boru is read through its own CLI, not a wire protocol, so the boru checks
# need the real binary. Point BORU at it, or drop it on PATH; without it the
# boru checks are skipped rather than faked.
BORU=${BORU:-$(command -v boru || true)}
BORU_PASSPHRASE=integration-passphrase

# SecretSpec is read through its own CLI, like boru, so like boru it is
# tested against the real binary or not at all. There is no mock and
# there should not be one: the thing being tested is whether sekreto
# reads what that program prints and tells its two failure shapes apart.
SECRETSPEC=${SECRETSPEC:-$(command -v secretspec || true)}

API_URL=http://127.0.0.1:$API_PORT/whoami

# The same API, answering with a caller full of characters that every JSON
# writer treats differently. See check_escapes in checks.sh.
ESCAPES_URL=http://127.0.0.1:$API_PORT/whoami-escapes

WORK=$(mktemp -d)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

# Start one mock, and prove the server that answers is OURS.
#
#   startmock <port> <name> <logfile> <command...>
#
# waitport alone is not enough. A mock that cannot bind - because a real
# Vault, a leftover run, or an unrelated service already holds the port -
# dies, but waitport connects to the squatter and reports success, so the
# suite goes on to test the wrong server. That is not hypothetical: a
# `vault server -dev` on its own default port 8200 turns every HashiCorp
# check into a test of the real Vault with the mock's credentials, which
# reads as a sekreto failure. A friendlier squatter would read as a pass.
#
# So the port is claimed before anything is started, where the answer is
# knowable without a race.
startmock() {
  local port=$1 name=$2 log=$3
  shift 3

  portfree "$port" "$name" || exit 1

  "$@" >"$log" 2>&1 &
  PIDS+=("$!")

  if ! waitport "$port" "$name"; then
    cat "$log"
    exit 1
  fi
}

# ---------------------------------------------------------------- servers

echo '== starting servers =='

startmock "$API_PORT" api "$WORK/api.log" \
  env API_TOKEN="$TOKEN" PORT="$API_PORT" node "$ROOT/api/server.js"

startmock "$VAULT_PORT" hashicorp "$WORK/vault.log" \
  node "$HERE/mockhashicorp.js" "$VAULT_PORT" "$VAULT_TOKEN" "api.token=$TOKEN"

# A second vault that behaves like Vault Enterprise: it demands a
# namespace on every request, serves KV v1 as well as v2, and hands out
# its token only through kubernetes/approle logins - so the auth paths
# are proven, not just the happy GET.
startmock "$VAULT2_PORT" hashicorp2 "$WORK/vault2.log" \
  node "$HERE/mockhashicorp.js" "$VAULT2_PORT" "$VAULT_TOKEN" \
  --namespace=teamA --jwt="$SA_JWT" --role=app \
  --roleid="$APPROLE_ID" --secretid="$APPROLE_SECRET" \
  "api.token=$TOKEN"

# A vault that is up, healthy and authenticating, and simply does not have
# the secret being asked for - it holds another one. That is what makes its
# answer a 404 rather than a connection error or a 403, which is precisely
# the case "a miss is not a failure" is about.
startmock "$VAULT404_PORT" hashicorp404 "$WORK/vault404.log" \
  node "$HERE/mockhashicorp.js" "$VAULT404_PORT" "$VAULT_TOKEN" "other.secret=not-the-token"

startmock "$AWS_PORT" aws "$WORK/aws.log" \
  node "$HERE/mockaws.js" "$AWS_PORT" "$AWS_KEYID" "$AWS_SECRETKEY" "api.token=$TOKEN"

startmock "$GCP_PORT" gcp "$WORK/gcp.log" \
  node "$HERE/mockgcp.js" "$GCP_PORT" "$GCP_PROJECT" gcp-access-token "api.token=$TOKEN"

startmock "$AZURE_PORT" azure "$WORK/azure.log" \
  node "$HERE/mockazure.js" "$AZURE_PORT" "$AZ_TENANT" "$AZ_CLIENT" "$AZ_SECRET" \
  azure-access-token "api.token=$TOKEN"

startmock "$OP_PORT" onepassword "$WORK/op.log" \
  node "$HERE/mockonepassword.js" "$OP_PORT" "$OP_TOKEN" "$OP_VAULT_NAME" "api.token=$TOKEN"

startmock "$DOPPLER_PORT" doppler "$WORK/doppler.log" \
  node "$HERE/mockdoppler.js" "$DOPPLER_PORT" "$DOPPLER_TOK" "api.token=$TOKEN"

startmock "$INFISICAL_PORT" infisical "$WORK/infisical.log" \
  node "$HERE/mockinfisical.js" "$INFISICAL_PORT" "$INF_CLIENT" "$INF_SECRET" \
  "$INF_WORKSPACE" "$INF_ENV" "api.token=$TOKEN"

echo "   api        http://127.0.0.1:$API_PORT"
echo "   hashicorp  http://127.0.0.1:$VAULT_PORT (and enterprise-style on $VAULT2_PORT)"
echo "   aws        http://127.0.0.1:$AWS_PORT"
echo "   gcp        http://127.0.0.1:$GCP_PORT"
echo "   azure      http://127.0.0.1:$AZURE_PORT"
echo "   1password  http://127.0.0.1:$OP_PORT"
echo "   doppler    http://127.0.0.1:$DOPPLER_PORT"
echo "   infisical  http://127.0.0.1:$INFISICAL_PORT"

# A real boru vault, holding the same secret under the same name. boru
# stores it in an encrypted keyring on disk; nothing goes over a socket.
BORU_HOME_DIR="$WORK/boruhome"

BORU_WIRE_TOKEN=""

if [ -n "$BORU" ]; then
  mkdir -p "$BORU_HOME_DIR"
  if BORU_HOME="$BORU_HOME_DIR" BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE" \
       "$BORU" vault init --backend=file >"$WORK/boru.log" 2>&1 &&
     printf '%s\n' "$TOKEN" | BORU_HOME="$BORU_HOME_DIR" \
       BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE" \
       "$BORU" vault add api.token --from-stdin >>"$WORK/boru.log" 2>&1; then
    echo "   boru       $BORU (vault at $BORU_HOME_DIR)"
  else
    echo "   boru       FAILED to set up; see $WORK/boru.log" >&2
    BORU=""
  fi
fi

# The same boru vault over its wire protocol: grant a root-namespace
# capability and start `boru vault serve`. A boru without the serve mode
# (an older build) skips these checks rather than faking them - like the
# CLI checks, the wire checks run against the real binary or not at all.
if [ -n "$BORU" ]; then
  BORU_WIRE_TOKEN=$(BORU_HOME="$BORU_HOME_DIR" BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE" \
    "$BORU" vault grant '*' 2>>"$WORK/boru.log" | awk '/^token:/{print $2}')
  if [ -n "$BORU_WIRE_TOKEN" ]; then
    BORU_HOME="$BORU_HOME_DIR" BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE" \
      "$BORU" vault serve --listen=127.0.0.1:"$BORU_SERVE_PORT" \
      >"$WORK/boruserve.log" 2>&1 &
    PIDS+=($!)
    if waitport "$BORU_SERVE_PORT" boru-serve 2>/dev/null; then
      echo "   boru wire  http://127.0.0.1:$BORU_SERVE_PORT (vault serve)"
    else
      echo "   boru wire  serve did not start, wire checks skipped" >&2
      BORU_WIRE_TOKEN=""
    fi
  else
    echo "   boru wire  this boru has no wildcard grant/serve, wire checks skipped"
  fi
fi

if [ -z "$BORU" ]; then
  echo "   boru       not installed, boru checks skipped"
fi
echo

# Every CLI runs from an empty directory, so a stray .env anywhere in the
# repo cannot make a run pass by accident. Each .env used is named outright.
mkdir -p "$WORK/run" "$WORK/dotenv" "$WORK/wrong"
RUNDIR="$WORK/run"

cat >"$WORK/dotenv/.env" <<EOF
# written by test/integration.sh
API_TOKEN=$TOKEN
EOF

# The same file in a folder whose name is past ASCII.
mkdir -p "$WORK/dotenv/é☃"
cp "$WORK/dotenv/.env" "$WORK/dotenv/é☃/.env"

# A stand-in for boru there, which answers only an alias and a home that
# arrive whole.
cat >"$WORK/dotenv/é☃/boru" <<EOF
#!/bin/sh
[ "\$4|\${BORU_HOME##*/}" = "é☃:api.token|é☃" ] || exit 1
echo "$TOKEN"
EOF
chmod +x "$WORK/dotenv/é☃/boru"

# A .env holding the wrong token, to prove a source is really being used.
cat >"$WORK/wrong/.env" <<EOF
API_TOKEN=not-the-real-token
EOF

# A mounted-secret directory, as Kubernetes or Docker would write it: one
# file per secret, environment-style name, trailing newline and all - the
# provider must strip that newline or the bearer token goes over the wire
# broken.
mkdir -p "$WORK/filedir"
printf '%s\n' "$TOKEN" >"$WORK/filedir/API_TOKEN"

# The service-account JWT the kubernetes-auth login presents.
printf '%s' "$SA_JWT" >"$WORK/jwt"

# A SecretSpec project: the declaration, a backend holding the secret,
# and an empty backend to miss against. Absolute paths throughout,
# because every CLI runs from an empty directory and secretspec resolves
# both its declaration and a dotenv:// backend relative to the cwd.
mkdir -p "$WORK/ss"
cat >"$WORK/ss/secretspec.toml" <<'EOF'
[project]
name = "sekreto-integration"
revision = "1.0"

[profiles.default]
API_TOKEN = { description = "the token the api wants", required = true }
EOF
printf 'API_TOKEN=%s\n' "$TOKEN" >"$WORK/ss/.env"
printf '\n' >"$WORK/ss/empty.env"

# A mini vault, written by the CANONICAL port and read by every port that
# ships the kind. There is no server here and no mock: the store IS the
# file, so what this proves is that a vault one port wrote is one another
# port reads, through the CLI rather than from inside the library.
#
# That is the half a per-port suite cannot reach. Each port can write and
# read its own vault perfectly while disagreeing with every other about
# where a length prefix goes, and only a file that crossed ports sees it.
mkdir -p "$WORK/minivault"
MINIVAULT_FILE="$WORK/minivault/app.skmv"
if [ -f "$ROOT/typescript/dist/plugins/minivault.js" ]; then
  node "$HERE/minivaultinit.js" "$MINIVAULT_FILE" "$TOKEN" >/dev/null
else
  MINIVAULT_FILE=""
fi

# --------------------------------------------------------------- the runs

# The UTF-8 locale this machine has, for a VAULT_KV with a character past
# ASCII. It is found by trying each: a shell that has the locale counts a
# character of two bytes as one. A machine need not have the `locale`
# command.
kvlocale() {
  local cand count
  for cand in C.UTF-8 en_US.UTF-8; do
    count=$(LC_ALL=$cand "$BASH" -c 'text=$(printf "\303\251"); printf %s "${#text}"' 2>/dev/null)
    if [ 1 = "$count" ]; then
      printf '%s' "$cand"
      return 0
    fi
  done
}
KVLOCALE=$(kvlocale)
KVLONG=$(printf '%0401d' 0 | tr 0 9)

# kvrun <lang> <VAULT_KV> <why> <label> [<assignment>]: one run of the tool
# with that VAULT_KV. Nothing listens on the port, so the GET is refused.
kvrun() {
  WHY="$3" LABEL="$4" STORE= check "$1" hashicorp deny \
    SEKRETO_REFUSE=GET \
    VAULT_ADDR=http://127.0.0.1:1 \
    VAULT_TOKEN=t \
    VAULT_MOUNT=secret \
    VAULT_KV="$2" \
    ${5:+"$5"}
}

# kvcheck <lang> <VAULT_KV> <1|2|refused number> [<name of the text>]: what
# the tool makes of VAULT_KV. The refused GET names the path, which has
# `data` in it for version 2 and not for version 1.
# A text given a name holds a character past ASCII and is checked twice:
# with no locale, as every other check runs, and under $KVLOCALE. A machine
# with no UTF-8 locale says that the second run was skipped.
kvcheck() {
  local why="unsupported kv version: $3"
  case "$3" in
  1) why='refused GET http://127.0.0.1:1/v1/secret/api' ;;
  2) why='refused GET http://127.0.0.1:1/v1/secret/data/api' ;;
  esac

  if [ -z "${4:-}" ]; then
    kvrun "$1" "$2" "$why" "$1/hashicorp VAULT_KV '$2'"
    return
  fi

  kvrun "$1" "$2" "$why" "$1/hashicorp VAULT_KV $4 no locale"
  if [ -n "$KVLOCALE" ]; then
    kvrun "$1" "$2" "$why" "$1/hashicorp VAULT_KV $4 LC_ALL=$KVLOCALE" "LC_ALL=$KVLOCALE"
  else
    noted_skip "$1/hashicorp VAULT_KV $4 under UTF-8" "this machine has no UTF-8 locale"
  fi
}

LANGS=${*:-$ALL_LANGS}

for lang in $LANGS; do
  port_ready "$lang" || continue

  # 1. The secret in an environment variable.
  check "$lang" env ok API_TOKEN="$TOKEN"

  # 1a. The same call, but the API answers with a caller that needs
  #     escaping: every port must print the same bytes for it.
  check_escapes "$lang"

  # 2. The secret in a .env file. Note that API_TOKEN is NOT in the
  #    environment here, so a port that quietly falls back would fail.
  check "$lang" dotenv ok SEKRETO_DOTENV="$WORK/dotenv/.env"

  # 2a. The same under a folder's name past ASCII. No locale is set here, so
  #     a port that writes a path by the locale does not find the file.
  LABEL="$lang/dotenv past ASCII" \
    check "$lang" dotenv ok SEKRETO_DOTENV="$WORK/dotenv/é☃/.env"

  # 3. The secret in a HashiCorp vault, over its real KV v2 wire protocol.
  STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=secret

  # 3b. A 404 FROM THE VAULT IS A MISS, NOT A FAILURE. The same vault, the
  #     same token, pointed at a mount it does not have: the store answers
  #     404, which means "no secret here" and must let the chain finish
  #     rather than stop it. A chain of one then runs out and the CLI says
  #     the secret is unknown.
  #
  #     A port that treats the 404 as a failure fails HERE and nowhere
  #     else: an audit deleted hashicorp's 404 branch and conformance, the
  #     behaviour suite, the seam suite AND this suite all stayed green.
  #     The corpus cannot cover it - every hashicorp case there refuses
  #     before a socket, by design, so no spec entry ever sees an HTTP
  #     status. This is the miss-versus-failure rule, which the design
  #     calls the worst thing this library can get wrong, and until now
  #     nothing in the repository tested it end to end.
  WHY='unknown secret' LABEL="$lang/hashicorp 404 is a miss" \
    STORE= check "$lang" hashicorp denied \
    VAULT_ADDR="http://127.0.0.1:$VAULT404_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=secret

  # 3c. A 200 WHOSE BODY IS NOT JSON IS A FAILURE, NOT A MISS. Under the
  #     first two mounts the vault answers with a number that JSON has not,
  #     "01" and then "NaN". Under the next four a `\u` escape is not four
  #     hex digits: a sign, a digit of another script or an underscore
  #     stands in one's place. The last nine, one each: the escape `\q`,
  #     text after the value, no comma between two names, the other bracket
  #     at the end of a map, a comment, a line feed inside a text, a form
  #     feed in front, a byte 00 behind, and an end inside the secret.
  #     JSON.parse refuses them all, so a port whose reader takes one goes
  #     on with a value no other port has.
  for mount in leadingzero nan escapeplus escapeminus escapewide escapeunderscore \
    escapeother textafter nocomma otherbracket comment linefeed formfeed nulafter cutoff; do
    WHY='malformed response' LABEL="$lang/hashicorp not JSON: $mount" \
      STORE= check "$lang" hashicorp denied \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN" \
      VAULT_MOUNT="$mount"
  done

  # 3d. AN ANSWER IN CHUNKS. Under the first mount the secret comes in two
  #     good ones. Under the next three the first size line is no size:
  #     a number with a sign, one that wraps past 64 bits once the place in
  #     the body is added to it, and the largest 64 bits hold. Under the
  #     last no line end stands behind the chunk. The store did not answer,
  #     so the error must be the port's own, which names the address, and
  #     not one of its language's. The time limit is for a port that reads
  #     the same place again without end.
  LABEL="$lang/hashicorp in chunks" STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=chunked

  for mount in sizenegative sizewraps sizelargest chunkopen; do
    WHY="http://127.0.0.1:$VAULT_PORT/v1/$mount/data/api" LIMIT=20 \
      LABEL="$lang/hashicorp bad chunk: $mount" \
      STORE= check "$lang" hashicorp denied \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN" \
      VAULT_MOUNT="$mount"
  done

  # 3e. AN ANSWER THAT IS NOT HTTP. No status line at all, a status that is
  #     404 or 200 to whoever reads a radix, brackets or a number that wraps
  #     around, and a body where the next header should stand. No port may
  #     take one for a secret or for a miss, nor repeat it in its error.
  #     python's client and the JVM's read a sign or letters behind three
  #     digits before the port sees them.
  broken='statusnone statusbrackets statushex statusoctal statuswraps32 statuswraps64
    headeropen'
  case "$lang" in
    python | java | kotlin | scala | clojure) ;;
    *) broken="$broken statusplus statusletters" ;;
  esac

  for mount in $broken; do
    WHY="http://127.0.0.1:$VAULT_PORT/v1/$mount/data/api" LIMIT=20 \
      LABEL="$lang/hashicorp not HTTP: $mount" \
      STORE= check "$lang" hashicorp denied \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN" \
      VAULT_MOUNT="$mount"
  done

  # 3f. A LENGTH THAT IS NOT THE BODY'S. The body is shorter, for a 404 as
  #     well, which is then no miss. Or the length has a radix, a sign or an
  #     exponent, wraps around, is past every integer type, or stands there
  #     twice. The secret is whole behind most of them, for a port that
  #     reads to the end. go's client joins two that agree, and it and
  #     dart's drop one that stands beside chunks, before the port sees them.
  broken='lengthcut lengthmiss lengthhex lengthplus lengthminus lengthwraps
    lengthexponent lengthlong lengthfirst lengthlast'
  case "$lang" in
    go) ;;
    dart) broken="$broken lengthsame" ;;
    *) broken="$broken lengthsame lengthchunks" ;;
  esac

  for mount in $broken; do
    WHY="http://127.0.0.1:$VAULT_PORT/v1/$mount/data/api" LIMIT=20 \
      LABEL="$lang/hashicorp bad length: $mount" \
      STORE= check "$lang" hashicorp denied \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN" \
      VAULT_MOUNT="$mount"
  done

  # 3g. A TOKEN THAT NO HEADER CAN CARRY. A line break in one writes a
  #     header of its own where a port sends the value as it is, and a
  #     character past ASCII arrives as another one. Each is refused before
  #     anything is sent, and the error holds no part of the value. The
  #     token may come from a store as well, in the answer to a login.
  for odd in 'line break' accent snowman; do
    case "$odd" in
    'line break') behind=$'\r\nX-Injected: yes' ;;
    accent) behind=$'\xc3\xa9' ;;
    snowman) behind=$'\xe2\x98\x83' ;;
    esac

    WHY="cannot send the X-Vault-Token header to http://127.0.0.1:$VAULT_PORT/v1/secret/data/api" \
      LABEL="$lang/hashicorp token: $odd" HIDE="$VAULT_TOKEN" LIMIT=20 \
      STORE= check "$lang" hashicorp deny \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN$behind"
  done

  WHY="cannot send the X-Vault-Token header to http://127.0.0.1:$VAULT_PORT/v1/secret/data/api" \
    LABEL="$lang/hashicorp login token: line break" HIDE="$VAULT_TOKEN" LIMIT=20 \
    STORE= check "$lang" hashicorp deny \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_AUTH=approle \
    VAULT_ROLE_ID=linebreak \
    VAULT_SECRET_ID="$APPROLE_SECRET"

  #     A line end behind the token is no part of it.
  LABEL="$lang/hashicorp token: line end" STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN"$'\n'

  #     The tool's own request holds to the same rule.
  WHY="cannot send the Authorization header to $API_URL" LIMIT=20 \
    LABEL="$lang/env secret: line break" STORE= check "$lang" env deny \
    API_TOKEN="$TOKEN"$'\r\nX-Injected: yes'

  # 3h. A 599 FROM THE STORE IS A STATUS LIKE ANOTHER. perl's client has the
  #     same number for a failure of its own, with the reason as the body, so
  #     what a store says behind one could pass for a reason.
  WHY="sekreto: hashicorp error: 599: http://127.0.0.1:$VAULT_PORT/v1/status599/data/api" \
    LABEL="$lang/hashicorp 599" LIMIT=20 \
    STORE= check "$lang" hashicorp denied \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=status599

  # 3i. A LONG EXPONENT. Beside the secret stand two numbers that JSON.parse
  #     reads as 0, with exponents of ten digits and of twenty. A port that
  #     works out the power of ten runs out of memory or time there, and one
  #     that holds the exponent in an integer type refuses the answer.
  LABEL="$lang/hashicorp long exponents" LIMIT=20 STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=exponents

  # 3j. A FIELD THAT IS THERE TWICE. The last one counts, as JSON.parse has
  #     it, and the first is not the secret.
  LABEL="$lang/hashicorp a field twice" STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    VAULT_MOUNT=twice

  # 3k. JSON OF ANOTHER SHAPE IS A MISS. The whole answer is a list, then a
  #     text, and then one of them stands where the fields should be. There
  #     is no secret in it, and a port must say so itself, with no error of
  #     its language.
  for mount in onlylist onlytext datalist datatext; do
    WHY='unknown secret' LABEL="$lang/hashicorp another shape: $mount" \
      STORE= check "$lang" hashicorp denied \
      VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
      VAULT_TOKEN="$VAULT_TOKEN" \
      VAULT_MOUNT="$mount"
  done

  # 4. The secret in a real boru vault, read through the boru CLI.
  if [ -n "$BORU" ]; then
    STORE= check "$lang" boru ok \
      BORU_COMMAND="$BORU" \
      BORU_HOME="$BORU_HOME_DIR" \
      BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE"
  else
    noted_skip "$lang/boru" "no boru binary"
  fi

  # 4a. A program, an argument, and a variable past ASCII, with no locale. A
  #     JVM cannot write an argument there, and has to say so.
  whole=ok
  case $lang in java | kotlin | scala | clojure) whole=deny ;; esac
  LABEL="$lang/boru past ASCII" WHY='in this locale' check "$lang" boru $whole \
    BORU_COMMAND="$WORK/dotenv/é☃/boru" \
    BORU_NAMESPACE='é☃' \
    BORU_HOME="$WORK/dotenv/é☃"

  # 5. The full chain, with only the HashiCorp vault holding the secret:
  #    this is the real configuration, where earlier providers miss and a
  #    later one hits.
  STORE= check "$lang" chain ok \
    SEKRETO_DOTENV="$WORK/nonexistent/.env" \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    BORU_COMMAND=/nonexistent/boru

  # 6. Directed access. The whole chain is configured and every store holds
  #    the secret, but --store names one: the answer must come from it.
  STORE=hashicorp check "$lang" chain ok \
    API_TOKEN="$TOKEN" \
    SEKRETO_DOTENV="$WORK/dotenv/.env" \
    VAULT_ADDR="http://127.0.0.1:$VAULT_PORT" \
    VAULT_TOKEN="$VAULT_TOKEN" \
    BORU_COMMAND=/nonexistent/boru

  if [ -n "$BORU" ]; then
    STORE=boru check "$lang" chain ok \
      API_TOKEN=not-the-real-token \
      BORU_COMMAND="$BORU" \
      BORU_HOME="$BORU_HOME_DIR" \
      BORU_VAULT_PASSPHRASE="$BORU_PASSPHRASE"
  else
    noted_skip "$lang/chain->boru" "no boru binary"
  fi

  # 7. The secret in a mounted-secret directory (a Kubernetes/Docker
  #    secret volume), trailing newline stripped.
  STORE= check "$lang" file ok SEKRETO_FILEDIR="$WORK/filedir"

  # 8. Vault Enterprise manners, all in one pass: a kubernetes login
  #    (JWT from a file), the namespace header on every request, and a
  #    KV v1 read.
  STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT2_PORT" \
    VAULT_KV=1 \
    VAULT_NAMESPACE=teamA \
    VAULT_AUTH=kubernetes \
    VAULT_ROLE=app \
    VAULT_JWT_FILE="$WORK/jwt"

  # 9. The same vault via an approle login, back on KV v2.
  STORE= check "$lang" hashicorp ok \
    VAULT_ADDR="http://127.0.0.1:$VAULT2_PORT" \
    VAULT_NAMESPACE=teamA \
    VAULT_AUTH=approle \
    VAULT_ROLE_ID="$APPROLE_ID" \
    VAULT_SECRET_ID="$APPROLE_SECRET"

  # 9a. The `refuse` option, end to end. SEKRETO_REFUSE lists the methods
  #     the CLI's callback refuses. Naming neither method the provider
  #     sends lets the login and the read go as before, so the callback
  #     was asked and answered nothing; naming POST stops the login, and
  #     the error is the callback's own, not a store error.
  LABEL="$lang/hashicorp refuse lets it go" STORE= check "$lang" hashicorp ok \
    SEKRETO_REFUSE=DELETE \
    VAULT_ADDR="http://127.0.0.1:$VAULT2_PORT" \
    VAULT_NAMESPACE=teamA \
    VAULT_AUTH=approle \
    VAULT_ROLE_ID="$APPROLE_ID" \
    VAULT_SECRET_ID="$APPROLE_SECRET"

  WHY="refused POST http://127.0.0.1:$VAULT2_PORT/v1/auth/approle/login" \
    LABEL="$lang/hashicorp refuse refuses" STORE= check "$lang" hashicorp deny \
    SEKRETO_REFUSE=POST \
    VAULT_ADDR="http://127.0.0.1:$VAULT2_PORT" \
    VAULT_NAMESPACE=teamA \
    VAULT_AUTH=approle \
    VAULT_ROLE_ID="$APPROLE_ID" \
    VAULT_SECRET_ID="$APPROLE_SECRET"

  # 9b. VAULT_KV IS READ AS THE CANONICAL'S parseInt(text, 10) READS IT:
  #     spaces, a sign, then digits, and whatever follows them is dropped.
  #     Text with no number in it is none given, which is version 2.
  kvcheck "$lang" '1abc' 1
  kvcheck "$lang" ' 1' 1
  kvcheck "$lang" '+1' 1
  kvcheck "$lang" '1.9' 1
  kvcheck "$lang" '1e3' 1
  kvcheck "$lang" 'abc' 2
  kvcheck "$lang" '0x1' 2
  kvcheck "$lang" '3x' 3
  kvcheck "$lang" '-1' -1
  kvcheck "$lang" '007' 7

  #     The spaces are JavaScript's white space: wider than ASCII's, and
  #     not Unicode's, in which U+0085 is a space too.
  kvcheck "$lang" $'\xc2\xa01' 1 'U+00A0 1'
  kvcheck "$lang" $'\xe3\x80\x801' 1 'U+3000 1'
  kvcheck "$lang" $'\xef\xbb\xbf1' 1 'U+FEFF 1'
  kvcheck "$lang" $'\xe2\x80\xa81' 1 'U+2028 1'
  kvcheck "$lang" $'\xc2\xa03' 3 'U+00A0 3'
  kvcheck "$lang" $'\xc2\x851' 2 'U+0085 1'

  #     A number past every integer type is still a number, and no version.
  kvrun "$lang" "$KVLONG" 'unsupported kv version: ' "$lang/hashicorp VAULT_KV of 401 digits"

  # 10. AWS, both stores. The mock re-derives the SigV4 signature of
  #     every request, so a port whose signing is off by a byte fails
  #     here the way it would against real AWS.
  STORE= check "$lang" awssecrets ok \
    AWS_ENDPOINT="http://127.0.0.1:$AWS_PORT" \
    AWS_REGION=us-east-1 \
    AWS_ACCESS_KEY_ID="$AWS_KEYID" \
    AWS_SECRET_ACCESS_KEY="$AWS_SECRETKEY"

  STORE= check "$lang" awsparams ok \
    AWS_ENDPOINT="http://127.0.0.1:$AWS_PORT" \
    AWS_REGION=us-east-1 \
    AWS_ACCESS_KEY_ID="$AWS_KEYID" \
    AWS_SECRET_ACCESS_KEY="$AWS_SECRETKEY"

  #     The signature covers `Host`, so a port has to sign the host that it
  #     sends, whatever the address looks like.
  STORE= LABEL="$lang/awssecrets with a zero in front of the port" \
    check "$lang" awssecrets ok \
    AWS_ENDPOINT="http://127.0.0.1:0$AWS_PORT" \
    AWS_REGION=us-east-1 \
    AWS_ACCESS_KEY_ID="$AWS_KEYID" \
    AWS_SECRET_ACCESS_KEY="$AWS_SECRETKEY"

  #     In the region `textafter` the SecretString is a map with more text
  #     behind it. That is no JSON, so it is a plain text with no fields,
  #     and a port that reads the map out of it hands over the wrong one.
  WHY='unknown secret' LABEL="$lang/awssecrets text after the map" \
    STORE= check "$lang" awssecrets denied \
    AWS_ENDPOINT="http://127.0.0.1:$AWS_PORT" \
    AWS_REGION=textafter \
    AWS_ACCESS_KEY_ID="$AWS_KEYID" \
    AWS_SECRET_ACCESS_KEY="$AWS_SECRETKEY"

  # 11. The wrong AWS secret key signs a wrong signature: refused, and
  #     the real token must not appear in the failure output.
  STORE= check "$lang" awssecrets deny \
    AWS_ENDPOINT="http://127.0.0.1:$AWS_PORT" \
    AWS_REGION=us-east-1 \
    AWS_ACCESS_KEY_ID="$AWS_KEYID" \
    AWS_SECRET_ACCESS_KEY=not-the-signing-key

  # 12. GCP Secret Manager, with the token fetched from the (mock)
  #     metadata server - the on-platform auth path.
  STORE= check "$lang" gcpsecrets ok \
    GCP_ADDR="http://127.0.0.1:$GCP_PORT" \
    GCP_METADATA_ADDR="http://127.0.0.1:$GCP_PORT" \
    GCP_PROJECT="$GCP_PROJECT"

  # 13. Azure Key Vault, via a client-credentials login.
  STORE= check "$lang" azuresecrets ok \
    AZURE_VAULT="http://127.0.0.1:$AZURE_PORT" \
    AZURE_TENANT="$AZ_TENANT" \
    AZURE_CLIENT_ID="$AZ_CLIENT" \
    AZURE_CLIENT_SECRET="$AZ_SECRET" \
    AZURE_LOGIN_ADDR="http://127.0.0.1:$AZURE_PORT"

  # 14. 1Password, through a Connect server.
  STORE= check "$lang" onepassword ok \
    OP_CONNECT_HOST="http://127.0.0.1:$OP_PORT" \
    OP_CONNECT_TOKEN="$OP_TOKEN" \
    OP_VAULT="$OP_VAULT_NAME"

  # 15. Doppler, via its bulk download.
  STORE= check "$lang" doppler ok \
    DOPPLER_ADDR="http://127.0.0.1:$DOPPLER_PORT" \
    DOPPLER_TOKEN="$DOPPLER_TOK"

  # 16. Infisical, via a universal-auth (machine identity) login.
  STORE= check "$lang" infisical ok \
    INFISICAL_ADDR="http://127.0.0.1:$INFISICAL_PORT" \
    INFISICAL_CLIENT_ID="$INF_CLIENT" \
    INFISICAL_CLIENT_SECRET="$INF_SECRET" \
    INFISICAL_PROJECT="$INF_WORKSPACE" \
    INFISICAL_ENV="$INF_ENV"

  # 17. The boru vault again, over its wire protocol (`vault serve`)
  #     with a granted capability token.
  if [ -n "$BORU_WIRE_TOKEN" ]; then
    STORE= check "$lang" boruwire ok \
      BORU_ADDR="http://127.0.0.1:$BORU_SERVE_PORT" \
      BORU_TOKEN="$BORU_WIRE_TOKEN"
  else
    noted_skip "$lang/boruwire" "no boru vault serve"
  fi

  # 18. SecretSpec, through its own CLI. Three checks, because the
  #     interesting part is not the happy read: a declared secret with no
  #     value must be a MISS so the chain carries on, while a backend
  #     that does not exist must RAISE. SecretSpec words both as "not
  #     found", so a port that matches loosely passes the first and fails
  #     the second - silently falling through to a weaker store.
  if [ -n "$SECRETSPEC" ]; then
    STORE= check "$lang" secretspec ok \
      SECRETSPEC_COMMAND="$SECRETSPEC" \
      SECRETSPEC_FILE="$WORK/ss/secretspec.toml" \
      SECRETSPEC_PROVIDER="dotenv://$WORK/ss/.env"

    LABEL="$lang/secretspec-miss" WHY='unknown secret' STORE= check "$lang" secretspec deny \
      SECRETSPEC_COMMAND="$SECRETSPEC" \
      SECRETSPEC_FILE="$WORK/ss/secretspec.toml" \
      SECRETSPEC_PROVIDER="dotenv://$WORK/ss/empty.env"

    LABEL="$lang/secretspec-raise" WHY='secretspec error' STORE= check "$lang" secretspec deny \
      SECRETSPEC_COMMAND="$SECRETSPEC" \
      SECRETSPEC_FILE="$WORK/ss/secretspec.toml" \
      SECRETSPEC_PROVIDER=nosuchbackend
  else
    noted_skip "$lang/secretspec" "no secretspec binary"
  fi

  # 19. THE MINI VAULT, written by the canonical port. Three checks,
  #     because the key is what the vault is about: the master key reads
  #     the token; a restricted key granted `api.token` reads the same
  #     value and nothing else; and a wrong passphrase must RAISE rather
  #     than answer a miss, because a vault that falls through on a bad
  #     passphrase sends the chain to a weaker store.
  #
  #     Skipped where a port has no `minivault` kind yet, and where the
  #     canonical port is not built to write the file with.
  case " $MINIVAULT_LANGS " in
  *" $lang "*)
    if [ -n "$MINIVAULT_FILE" ]; then
      STORE= check "$lang" minivault ok \
        SEKRETO_VAULT_FILE="$MINIVAULT_FILE" \
        SEKRETO_VAULT_PASSPHRASE=integration-master

      LABEL="$lang/minivault-granted" STORE= check "$lang" minivault ok \
        SEKRETO_VAULT_FILE="$MINIVAULT_FILE" \
        SEKRETO_VAULT_KEY=reader \
        SEKRETO_VAULT_PASSPHRASE=integration-reader

      LABEL="$lang/minivault-wrongpass" WHY='wrong passphrase' \
        STORE= check "$lang" minivault deny \
        SEKRETO_VAULT_FILE="$MINIVAULT_FILE" \
        SEKRETO_VAULT_PASSPHRASE=not-the-passphrase
    else
      noted_skip "$lang/minivault" "typescript not built to write the vault"
    fi
    ;;
  *)
    noted_skip "$lang/minivault" "port has no minivault kind yet"
    ;;
  esac

  # 20. A store that is not in the chain is a mistake, not a miss.
  STORE=nosuchstore check "$lang" env deny API_TOKEN="$TOKEN"

  # 21. No secret anywhere: the CLI must fail, not call the API unauthenticated.
  STORE= check "$lang" env deny SEKRETO_PREFIX=NOSUCH_

  # 22. The wrong secret: the API must refuse it, and the CLI must not print
  #    the real token while complaining.
  STORE= check "$lang" dotenv deny SEKRETO_DOTENV="$WORK/wrong/.env"
done

# --------------------------------------------------------------- the tally

tally
