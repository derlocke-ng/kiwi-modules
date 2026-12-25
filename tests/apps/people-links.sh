#!/bin/bash
# What Immich's script for a person who leaves does to public links (modules/immich/immich-people.sh.j2), in a real PostgreSQL with
# the columns of Immich's that it touches. Not in CI: it needs a container engine.
#
#   tests/apps/people-links.sh [podman|docker]
set -euo pipefail
cd "$(dirname "$0")/../.."
rt=${1:-podman}; pre=kiwi-links-$$; db=$pre-immich-db; w=$(mktemp -d); fails=0
trap '"$rt" rm -f "$db" >/dev/null 2>&1; rm -rf "$w"' EXIT
sed "s/{{ '\([^']*\)' }}/\1/g; s/{{ runtime }}/$rt/g; s/{{ container_prefix }}/$pre/g; s/{{ hostname }}/lab/g" modules/immich/immich-people.sh.j2 > "$w/immich.sh"
"$rt" run -d --name "$db" --network none -e POSTGRES_USER=immich -e POSTGRES_HOST_AUTH_METHOD=trust docker.io/library/postgres:18 >/dev/null
sql() { "$rt" exec -i "$db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt; }
for _ in {1..60}; do "$rt" exec "$db" psql -h 127.0.0.1 -U immich -d immich -c 'select 1' >/dev/null 2>&1 && break; sleep 1; done
is() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else printf 'FAIL %s\n  %s\n  %s\n' "$1" "$2" "$3"; fails=$((fails + 1)); fi; }
links() { sql <<< "set timezone to 'UTC'; select string_agg(id || ' ' || coalesce(\"expiresAt\"::text, '-'), ', ' order by id) from shared_link;"; }
A=aaaaaaaa-1111-4111-8111-111111111111 B=bbbbbbbb-1111-4111-8111-111111111111 C=cccccccc-1111-4111-8111-111111111111
sql <<SQL
alter database immich set timezone to 'Europe/Berlin';
create table "user" (id int, "oauthId" text, password text, "isAdmin" bool);
create table session ("userId" int); create table api_key ("userId" int);
create table shared_link (id int, "userId" int, "expiresAt" timestamptz);
insert into "user" values (1, '$A', '', false), (2, '$B', 'x', false), (3, '', 'x', true), (4, '$C', '', false);
insert into shared_link values (1, 1, null), (2, 1, '2096-02-29 10:30:00.123+00'), (3, 1, '2020-01-01 00:00:00+00'), (4, 2, null), (5, 3, null);
SQL
before=$(links)
is "its links end" "$(bash "$w/immich.sh" end $A)" "changed $A"$'\n'done
closed=$(links)
is "each keeps what it was" "$closed" "1 1500-01-01 00:00:00+00, 2 1696-02-29 10:30:00.123+00, 3 2020-01-01 00:00:00+00, 4 -, 5 -"
is "none of them is open" "$(sql <<< 'select count(*) from shared_link where "userId" = 1 and ("expiresAt" is null or "expiresAt" > now())')" 0
bash "$w/immich.sh" end $A >/dev/null; is "a second time changes nothing" "$(links)" "$closed"
is "they open again" "$(bash "$w/immich.sh" begin $A)" "changed $A"$'\n'done
is "as they were" "$(links)" "$before"
bash "$w/immich.sh" begin $A $B >/dev/null; is "nothing to open: nothing changes" "$(links)" "$before"
# 400 years before these is still to come: they count as links without an end
sql <<< "insert into shared_link values (6, 4, '2299-12-31 23:59:00+00'), (7, 4, '2300-01-01 00:00:00+00'), (8, 4, '9999-12-31 00:00:00+00'), (9, 4, 'infinity');"
bash "$w/immich.sh" end $C >/dev/null; closed=$(links); bash "$w/immich.sh" end $C >/dev/null
is "an end from 2300 on is closed too" "${closed#*5 -, }" "6 1899-12-31 23:59:00+00, 7 1500-01-01 00:00:00+00, 8 1500-01-01 00:00:00+00, 9 1500-01-01 00:00:00+00"
is "and stays so" "$(links)" "$closed"
bash "$w/immich.sh" begin $C >/dev/null; closed=$(links)
is "it opens without an end" "${closed#*5 -, }" "6 2299-12-31 23:59:00+00, 7 -, 8 -, 9 -"
exit $((fails > 0))
