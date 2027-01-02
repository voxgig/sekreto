#!/bin/sh
#
# Files whose names are past ASCII, for the suites that ask whether a name is
# handed over as UTF-8 whatever the locale.
#
#   paths.sh make <folder>   make them
#   paths.sh look <folder>   say which names are there, for a test to read
#
# printf makes the names, so no locale has a part in them. The stand-ins for
# boru and secretspec print what they were given.

set -e

at=$2
utf8=$(printf '\303\251\342\230\203')
both=$(printf '\303\251')
bothlatin1=$(printf '\351')
latin1=$(printf '\350')

if [ look = "$1" ]; then
  # The vault that the test made, by the name it was given.
  [ ! -f "$at/$utf8/$utf8.skmv" ] || printf 'named\tyes\n'
  [ ! -d "$at/$latin1" ] || printf 'latin1 there\tyes\n'
  exit 0
fi

mkdir -p "$at/$utf8" "$at/$both" "$at/plain"
printf 'API_TOKEN=from-dotenv\n' > "$at/$utf8/.env"
printf 'API_TOKEN=from-utf8\n' > "$at/$both/.env"
printf 'from-file\n' > "$at/$utf8/API_TOKEN"
printf 'from-prefix\n' > "$at/plain/${utf8}_API_TOKEN"
printf 'the.jwt\n' > "$at/$utf8/jwt"
cp "$(dirname "$0")/fixture/minivault.skmv" "$at/$utf8/vault.skmv"

cat > "$at/$utf8/boru" <<'END'
#!/bin/sh
printf '%s|%s|\303\251\342\230\203\n' "$4" "${BORU_HOME##*/}"
END

cat > "$at/$utf8/secretspec" <<'END'
#!/bin/sh
printf '%s|%s|%s\n' "${2##*/}" "$4" "$6"
END

chmod +x "$at/$utf8/boru" "$at/$utf8/secretspec"

# Names as a program in a Latin-1 locale writes them: one beside the UTF-8
# one, and one alone. Some systems take no such name.
if mkdir "$at/$bothlatin1" "$at/$latin1" 2>/dev/null; then
  printf 'API_TOKEN=from-latin1\n' > "$at/$bothlatin1/.env"
  printf 'API_TOKEN=from-latin1\n' > "$at/$latin1/.env"
fi
