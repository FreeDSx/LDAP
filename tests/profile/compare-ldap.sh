#!/usr/bin/env bash
# One-command fair LDAP benchmark.

# NOTE: Not storage-parity. Each server uses its own native backend.
#
# Usage (from the repo root):
#
#   composer compare-ldap -- [--source=freedsx|openldap|opendj|389ds] [--target=freedsx|openldap|opendj|389ds]
#       [--seed-entries=2000] [--seed-groups=0] [--seed-group-size=0] [--cpus=auto] [--storage=sqlite] [--runner=pcntl] [--mix=default]
#       [--search-value=<prefix>] [--duration=15] [--warmup=3] [--clients=8] [--driver-processes=1] [--keep-up]
#       [--persistent] [--swoole-workers=0] [--server-cpuset=auto] [--driver-cpuset=auto] [--jit=function]
#       [--password-hash=strong] [--features=baseline] [--target-runner=<runner>] [--target-swoole-workers=0]
#
# --storage/--runner/--jit apply only to a freedsx side.
# --target-runner and --target-swoole-workers set the second side when both are freedsx, to compare two runners.
# --features=production runs every side as a production directory would: LDAPS with the test certificate, an audit log of
# every write, a password policy recording each bind's outcome without locking anyone out, and failed binds in the mix.
# OpenLDAP stamps an entry's last bind at most once a second where the others stamp every bind, which it cannot refine.
# --password-hash=strong (the default) stores every password under a scheme costing about the same to verify: argon2id
# on FreeDSx and OpenLDAP, PBKDF2-SHA512 on 389DS and OpenDJ with rounds matched to it. Each server hashes its own, and
# the report prints each side's measured bind cost. --password-hash=ssha stores salted SHA-1 everywhere instead.
# --jit (function, tracing, or off) is the same for every runner, so a runner comparison is not also a JIT one.
# --search-value is the cn prefix the subtree, sorted, paged and VLV searches filter on. By default it matches 1,111
# seeded entries from --seed-entries=1999 on (seed-1 at 2k, seed-24 at 25k); --search-value=seed- matches all.
# --persistent keeps every server's data in a named volume instead of memory.
# --server-cpuset and --driver-cpuset split the CPUs Docker sees in half by default, the server taking any odd one, and
# --cpus defaults to the size of the server's set. Pass both cpusets to choose your own split.
#
# Every side seeds as its root identity but runs the workload as a non-root bench administrator held to its own access
# control: a group with full access and userPassword withheld from everyone.
#
# Examples:
#
#   # FreeDSx (sqlite) vs OpenDJ at 25k
#   composer compare-ldap -- --target=opendj --seed-entries=25000
#
#   # FreeDSx vs 389DS
#   composer compare-ldap -- --target=389ds --seed-entries=25000
#
#   # Any-vs-any: neither side is FreeDSx (both seeded over LDAP)
#   composer compare-ldap -- --source=openldap --target=opendj
#
#   # One FreeDSx runner vs another
#   composer compare-ldap -- --target=freedsx --runner=pcntl --target-runner=fiber
#
set -euo pipefail

cd "$(dirname "$0")/../.."
COMPOSE=(-f tests/profile/docker-compose.yml)

SOURCE=freedsx
TARGET=openldap
SEED=2000
SEED_GROUPS=0
SEED_GROUP_SIZE=0
CPUS=auto
STORAGE=sqlite
RUNNER=pcntl
MIX=default
SEARCHVAL=""
DURATION=15
WARMUP=3
CLIENTS=8
DRIVER_PROCS=1
KEEP_UP=0
WORKERS=0
TARGET_RUNNER=""
TARGET_WORKERS=0
SERVER_CPUSET=auto
DRIVER_CPUSET=auto
JIT=function
PASSWORD_HASH=strong
FEATURES=baseline

for arg in "$@"; do
    case "$arg" in
        --source=*)           SOURCE="${arg#*=}" ;;
        --target=*)           TARGET="${arg#*=}" ;;
        --target-runner=*)    TARGET_RUNNER="${arg#*=}" ;;
        --target-swoole-workers=*) TARGET_WORKERS="${arg#*=}" ;;
        --seed-entries=*)     SEED="${arg#*=}" ;;
        --seed-groups=*)      SEED_GROUPS="${arg#*=}" ;;
        --seed-group-size=*)  SEED_GROUP_SIZE="${arg#*=}" ;;
        --cpus=*)             CPUS="${arg#*=}" ;;
        --storage=*)          STORAGE="${arg#*=}" ;;
        --runner=*)           RUNNER="${arg#*=}" ;;
        --mix=*)              MIX="${arg#*=}" ;;
        --search-value=*)     SEARCHVAL="${arg#*=}" ;;
        --duration=*)         DURATION="${arg#*=}" ;;
        --warmup=*)           WARMUP="${arg#*=}" ;;
        --clients=*)          CLIENTS="${arg#*=}" ;;
        --driver-processes=*) DRIVER_PROCS="${arg#*=}" ;;
        --swoole-workers=*)   WORKERS="${arg#*=}" ;;
        --server-cpuset=*)    SERVER_CPUSET="${arg#*=}" ;;
        --driver-cpuset=*)    DRIVER_CPUSET="${arg#*=}" ;;
        --jit=*)              JIT="${arg#*=}" ;;
        --password-hash=*)    PASSWORD_HASH="${arg#*=}" ;;
        --features=*)         FEATURES="${arg#*=}" ;;
        --keep-up)            KEEP_UP=1 ;;
        --persistent)         COMPOSE+=(-f tests/profile/docker-compose.persistent.yml) ;;
        -h|--help)            sed -n '2,44p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)                    echo "unknown arg: $arg" >&2; exit 2 ;;
    esac
done

# A bad value would otherwise reach php as an opcache setting and only surface as a server that will not start.
case "$JIT" in
    off|function|tracing) ;;
    *) echo "unknown --jit value: $JIT (expected off, function, or tracing)" >&2; exit 2 ;;
esac

case "$PASSWORD_HASH" in
    strong|ssha) ;;
    *) echo "unknown --password-hash value: $PASSWORD_HASH (expected strong or ssha)" >&2; exit 2 ;;
esac

case "$FEATURES" in
    baseline) ;;
    production) COMPOSE+=(-f tests/profile/docker-compose.tls.yml) ;;
    *) echo "unknown --features value: $FEATURES (expected baseline or production)" >&2; exit 2 ;;
esac

# Counts the CPUs a cpuset list such as 0-3,6 names.
cpuset_size() {
    local count=0 part
    local IFS=,
    for part in $1; do
        if [[ "$part" == *-* ]]; then
            count=$(( count + ${part#*-} - ${part%-*} + 1 ))
        else
            count=$(( count + 1 ))
        fi
    done
    echo "$count"
}

# Each side gets half the CPUs, since a driver on too few cores holds back only the faster server and skews the ratio.
resolve_cpu_split() {
    if [[ "$SERVER_CPUSET" == "auto" && "$DRIVER_CPUSET" == "auto" ]]; then
        local total server
        total=$(docker info --format '{{.NCPU}}')
        if (( total < 4 )); then
            echo "Docker sees $total CPUs and an automatic split needs at least 4: pass --server-cpuset and --driver-cpuset" >&2
            exit 2
        fi
        server=$(( (total + 1) / 2 ))
        SERVER_CPUSET="0-$(( server - 1 ))"
        DRIVER_CPUSET="$server-$(( total - 1 ))"
    elif [[ "$SERVER_CPUSET" == "auto" || "$DRIVER_CPUSET" == "auto" ]]; then
        echo "--server-cpuset and --driver-cpuset are passed together or not at all" >&2
        exit 2
    fi

    if [[ "$CPUS" == "auto" ]]; then
        CPUS=$(cpuset_size "$SERVER_CPUSET")
    fi
}

resolve_cpu_split

# Rounds at which PBKDF2-SHA512 costs what argon2id at 7 MiB and 5 passes does per bind (about 11 ms, Docker on Apple silicon).
PBKDF2_ROUNDS_389DS=56000
PBKDF2_ROUNDS_OPENDJ=32000

# The non-root identity a reference side runs the workload as, created by its setup hook.
BENCH_RUN_PW="P@ssword12345"
# Pre-encoded {SSHA} of BENCH_RUN_PW, which the driver has each server hash again under --password-hash=strong.
BENCH_RUN_PW_HASH="{SSHA}sSdiTIT0MbdlzPesoNF+lJtOcJRmZHhiZW5jaA=="
# Setup hook output, kept for when a run identity check fails.
SETUP_LOG="tests/profile/out/compare-setup.log"

# Resolve a service key to its compose service, container, internal LDAP port, root bind, run bind, base DN, display
# label, per-service setup hook, the ordering rule its sorted searches name for sn, and its LDAPS port. Sets
# ${prefix}_SVC / _CONT / _PORT / _BIND / _PW / _RUN_BIND / _RUN_PW / _BASE / _LABEL / _SETUP / _SORT_RULE /
# _LDAPS_PORT / _PASSWORD_SOURCE.
resolve_svc() {
    local key="$1" p="$2"
    case "$key" in
        freedsx)
            local suffix="" runner="$RUNNER" workers="$WORKERS"
            if [[ "$p" == "TGT" && "$SOURCE" == "freedsx" ]]; then
                suffix=-target runner="$TARGET_RUNNER" workers="$TARGET_WORKERS"
            fi
            if [[ "$runner" == "swoole" && "$workers" != "0" ]]; then
                runner="swoole:$workers"
            fi
            # The admin is a member of cn=admins and held to the rules, unlike the privileged manager.
            declare -g "${p}_SVC=freedsx-server$suffix" "${p}_CONT=freedsx-profile-server$suffix" "${p}_PORT=10389" \
                "${p}_BIND=cn=admin,dc=foo,dc=bar" "${p}_PW=12345" "${p}_BASE=dc=foo,dc=bar" \
                "${p}_RUN_BIND=cn=admin,dc=foo,dc=bar" "${p}_RUN_PW=12345" \
                "${p}_LABEL=FreeDSx/$STORAGE/$runner" "${p}_SETUP=none" "${p}_SORT_RULE=" "${p}_LDAPS_PORT=10389" ;;
        openldap)
            # slapd declares no ordering rule for sn and refuses to sort by it unless the request names one.
            declare -g "${p}_SVC=openldap" "${p}_CONT=freedsx-profile-openldap" "${p}_PORT=389" \
                "${p}_BIND=cn=admin,dc=example,dc=com" "${p}_PW=P@ssword12345" "${p}_BASE=dc=example,dc=com" \
                "${p}_RUN_BIND=cn=bench-admin,dc=example,dc=com" "${p}_RUN_PW=$BENCH_RUN_PW" \
                "${p}_LABEL=OpenLDAP" "${p}_SETUP=openldap" "${p}_SORT_RULE=caseIgnoreOrderingMatch" "${p}_LDAPS_PORT=636" ;;
        opendj)
            declare -g "${p}_SVC=opendj" "${p}_CONT=freedsx-profile-opendj" "${p}_PORT=1389" \
                "${p}_BIND=cn=Directory Manager" "${p}_PW=P@ssword12345" "${p}_BASE=dc=example,dc=com" \
                "${p}_RUN_BIND=cn=bench-admin,dc=example,dc=com" "${p}_RUN_PW=$BENCH_RUN_PW" \
                "${p}_LABEL=OpenDJ" "${p}_SETUP=opendj" "${p}_SORT_RULE=" "${p}_LDAPS_PORT=1636" ;;
        389ds)
            # 389DS answers VLV with operationsError once two entries carry sn if the sort names an ordering rule.
            declare -g "${p}_SVC=389ds" "${p}_CONT=freedsx-profile-389ds" "${p}_PORT=3389" \
                "${p}_BIND=cn=Directory Manager" "${p}_PW=P@ssword12345" "${p}_BASE=dc=example,dc=com" \
                "${p}_RUN_BIND=cn=bench-admin,dc=example,dc=com" "${p}_RUN_PW=$BENCH_RUN_PW" \
                "${p}_LABEL=389DS" "${p}_SETUP=389ds" "${p}_SORT_RULE=" "${p}_LDAPS_PORT=3636" ;;
        *) echo "unknown service: $key (expected freedsx, openldap, opendj, or 389ds)" >&2; exit 2 ;;
    esac

    # The driver hashes FreeDSx's side with FreeDSx's own code, since its seeding identity may not read userPassword.
    local source=ssha
    if [[ "$PASSWORD_HASH" == "strong" && "$key" == "freedsx" ]]; then
        source=argon2
    elif [[ "$PASSWORD_HASH" == "strong" ]]; then
        source=server
    fi
    declare -g "${p}_PASSWORD_SOURCE=$source"

    # The driver reaches a production side over LDAPS, while setup still talks plain LDAP inside its container.
    if [[ "$FEATURES" == "production" ]]; then
        local ldaps_port="${p}_LDAPS_PORT"
        declare -g "${p}_PORT=${!ldaps_port}"
    fi
}

# The bench administrator and its group, its password and limits replaced on every replay of a reused container.
bench_identity_ldif() {
    local base="$1"
    cat <<EOF
dn: cn=bench-admin,$base
changetype: add
objectClass: inetOrgPerson
cn: bench-admin
sn: Bench
userPassword: $BENCH_RUN_PW_HASH

dn: cn=bench-admins,$base
changetype: add
objectClass: groupOfNames
cn: bench-admins
member: cn=bench-admin,$base

dn: cn=bench-admin,$base
changetype: modify
replace: userPassword
userPassword: $BENCH_RUN_PW_HASH
EOF
}

# Root bound without the size, lookthrough and time limits a plain identity gets, and FreeDSx runs without them too.
bench_unlimited_ldif() {
    local base="$1" flavor="$2"
    echo ""
    echo "dn: cn=bench-admin,$base"
    echo "changetype: modify"

    case "$flavor" in
        389ds)
            printf 'replace: %s\n%s: -1\n-\n' nsSizeLimit nsSizeLimit nsLookThroughLimit nsLookThroughLimit \
                nsPagedSizeLimit nsPagedSizeLimit nsTimeLimit nsTimeLimit ;;
        opendj)
            printf 'replace: %s\n%s: 0\n-\n' ds-rlim-size-limit ds-rlim-size-limit \
                ds-rlim-lookthrough-limit ds-rlim-lookthrough-limit ds-rlim-time-limit ds-rlim-time-limit
            printf 'replace: ds-privilege-name\nds-privilege-name: unindexed-search\n-\n' ;;
    esac
}

# Full access through the group and userPassword withheld from everyone.
bench_aci_ldif() {
    local base="$1"
    cat <<EOF

dn: $base
changetype: modify
add: aci
aci: (targetattr="userPassword")(version 3.0; acl "freedsx-bench password reads"; deny (read,search,compare) userdn="ldap:///anyone";)
aci: (targetattr="*")(version 3.0; acl "freedsx-bench administrators"; allow (all) groupdn="ldap:///cn=bench-admins,$base";)
EOF
}

# Logs every loader message, since entries and values that already exist are expected errors on a reused container.
load_ldif() {
    local label="$1"
    shift
    echo "--- $label" >>"$SETUP_LOG"
    "$@" >>"$SETUP_LOG" 2>&1 || true
}

# The bootstrap config already grants the group write and lifts its limits, while withholding userPassword.
setup_openldap() {
    local bind="$1" pw="$2" base="$3"
    echo "==> adding the bench administrator to openldap"
    bench_identity_ldif "$base" \
        | load_ldif openldap docker exec -i freedsx-profile-openldap ldapmodify -x -c -H ldap://localhost -D "$bind" -w "$pw"
}

if [[ "$SOURCE" == "$TARGET" && "$SOURCE" != "freedsx" ]]; then
    echo "--source and --target must differ (got '$SOURCE' for both)" >&2
    exit 2
fi

if [[ "$SOURCE" == "$TARGET" && -z "$TARGET_RUNNER" ]]; then
    echo "comparing freedsx with itself needs --target-runner" >&2
    exit 2
fi

if [[ "$SOURCE" != "$TARGET" && ( -n "$TARGET_RUNNER" || "$TARGET_WORKERS" != "0" ) ]]; then
    echo "--target-runner and --target-swoole-workers need freedsx on both sides" >&2
    exit 2
fi

resolve_svc "$SOURCE" SRC
resolve_svc "$TARGET" TGT

# The 'default' mix passes none, leaving the driver on the --features level's mix.
MIX_ARG=""
if [[ "$MIX" != "default" ]]; then
    MIX_ARG="--mix=$MIX"
fi

# No search value passes none, leaving the driver to pick one that matches about a thousand seeded entries.
SEARCH_ARG=""
if [[ -n "$SEARCHVAL" ]]; then
    SEARCH_ARG="--search-value=$SEARCHVAL"
fi

# OpenDJ does not create the base entry and defaults are noisy/entry-limited for a benchmark: create the base entry,
# silence the per-op access log, and raise objectClass's index-entry-limit so search-list (which matches every entry
# via objectClass) stays indexed past the default 4000. search-sub stays selective through the search value.
setup_opendj() {
    local bind="$1" pw="$2" base="$3"
    if ! docker exec freedsx-profile-opendj /opt/opendj/bin/ldapsearch \
        -h localhost -p 1389 -D "$bind" -w "$pw" -b "$base" -s base "(objectClass=*)" 1.1 >/dev/null 2>&1; then
        echo "==> creating base entry $base in opendj"
        local dc="${base#dc=}"; dc="${dc%%,*}"
        printf 'dn: %s\nobjectClass: top\nobjectClass: domain\ndc: %s\n' "$base" "$dc" \
            | docker exec -i freedsx-profile-opendj /opt/opendj/bin/ldapmodify -a \
                -h localhost -p 1389 -D "$bind" -w "$pw"
    fi

    echo "==> tuning opendj (disable access log; raise objectClass index-entry-limit)"
    docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-log-publisher-prop \
        --publisher-name "Json File-Based Access Logger" --set enabled:false \
        -h localhost -p 4444 -D "$bind" -w "$pw" -X -n >/dev/null 2>&1 \
    || docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-log-publisher-prop \
        --publisher-name "File-Based Access Logger" --set enabled:false \
        -h localhost -p 4444 -D "$bind" -w "$pw" -X -n >/dev/null 2>&1 \
    || echo "   (access-log tweak skipped)"
    docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-backend-index-prop \
        --backend-name userRoot --index-name objectClass --set index-entry-limit:200000 \
        -h localhost -p 4444 -D "$bind" -w "$pw" -X -n >/dev/null 2>&1 \
    || echo "   (index-limit tweak skipped)"

    # The seeded people carry {SSHA} values, which the default policy refuses as pre-encoded.
    docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-password-policy-prop \
        --policy-name "Default Password Policy" --set allow-pre-encoded-passwords:true \
        -h localhost -p 4444 -D "$bind" -w "$pw" -X -n >/dev/null 2>&1 \
    || echo "   (pre-encoded password tweak skipped)"

    if [[ "$PASSWORD_HASH" == "strong" ]]; then
        echo "==> hashing opendj passwords with PBKDF2-HMAC-SHA512 at $PBKDF2_ROUNDS_OPENDJ rounds"
        docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-password-storage-scheme-prop \
            --scheme-name PBKDF2-HMAC-SHA512 --set "pbkdf2-iterations:$PBKDF2_ROUNDS_OPENDJ" \
            -h localhost -p 4444 -D "$bind" -w "$pw" -X -n
        docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-password-policy-prop \
            --policy-name "Default Password Policy" --set default-password-storage-scheme:PBKDF2-HMAC-SHA512 \
            -h localhost -p 4444 -D "$bind" -w "$pw" -X -n
    fi

    set_opendj_features "$bind" "$pw"

    echo "==> adding the bench administrator and its ACIs to opendj"
    { bench_identity_ldif "$base"; bench_unlimited_ldif "$base" opendj; bench_aci_ldif "$base"; } \
        | load_ldif opendj docker exec -i freedsx-profile-opendj /opt/opendj/bin/ldapmodify -c \
            -h localhost -p 1389 -D "$bind" -w "$pw"
}

# A failure count no run reaches records every failed bind without locking anyone out.
set_opendj_features() {
    local bind="$1" pw="$2"
    local policy=(--set lockout-failure-count:0 --reset last-login-time-attribute --reset last-login-time-format)
    local audit=false

    if [[ "$FEATURES" == "production" ]]; then
        echo "==> recording opendj bind outcomes and auditing its writes"
        policy=(--set lockout-failure-count:2147483647 --set last-login-time-attribute:ds-pwp-last-login-time
            --set "last-login-time-format:yyyyMMddHHmmss.SSS'Z'")
        audit=true
    fi

    docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-password-policy-prop \
        --policy-name "Default Password Policy" "${policy[@]}" -h localhost -p 4444 -D "$bind" -w "$pw" -X -n
    docker exec freedsx-profile-opendj /opt/opendj/bin/dsconfig set-log-publisher-prop \
        --publisher-name "File-Based Audit Logger" --set "enabled:$audit" -h localhost -p 4444 -D "$bind" -w "$pw" -X -n
}

# 389DS reads its PBKDF2 rounds as the scheme's plugin starts, and a server restart would empty its in-memory database.
set_389ds_pbkdf2_rounds() {
    local bind="$1" pw="$2" uri="$3"
    local scheme="cn=PBKDF2-SHA512,cn=Password Storage Schemes,cn=plugins,cn=config"
    echo "==> hashing 389ds passwords with PBKDF2-SHA512 at $PBKDF2_ROUNDS_389DS rounds"
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
        config replace nsslapd-dynamic-plugins=on passwordStorageScheme=PBKDF2-SHA512 >/dev/null
    cat <<EOF | docker exec -i freedsx-profile-389ds ldapmodify -x -H "$uri" -D "$bind" -w "$pw" >/dev/null
dn: $scheme
changetype: modify
replace: nsslapd-pwdPBKDF2NumIterations
nsslapd-pwdPBKDF2NumIterations: $PBKDF2_ROUNDS_389DS

dn: $scheme
changetype: modify
replace: nsslapd-pluginEnabled
nsslapd-pluginEnabled: off

dn: $scheme
changetype: modify
replace: nsslapd-pluginEnabled
nsslapd-pluginEnabled: on
EOF
}

# 389DS loads a certificate only as it starts, and the restart that loads the test one empties the in-memory database.
ensure_389ds_ldaps() {
    local bind="$1" pw="$2" base="$3" uri="$4"
    if docker exec freedsx-profile-389ds bash -c \
        'echo | openssl s_client -connect 127.0.0.1:3636 2>/dev/null | openssl x509 -noout -subject' 2>/dev/null \
        | grep -qx "subject=CN=localhost"; then
        return
    fi

    echo "==> serving the test certificate over 389ds LDAPS (restarts it)"
    docker exec freedsx-profile-389ds dsctl localhost tls import-server-key-cert /certs/server.crt /certs/server.key
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" config replace nsslapd-security=on >/dev/null
    docker restart freedsx-profile-389ds >/dev/null
    wait_for_389ds "$bind" "$pw" "$uri"

    # The base entry comes back as the container first created it, with its one default access rule.
    local dc="${base#dc=}"; dc="${dc%%,*}"
    cat <<EOF | load_ldif 389ds docker exec -i freedsx-profile-389ds ldapmodify -x -c -H "$uri" -D "$bind" -w "$pw"
dn: $base
changetype: add
objectClass: top
objectClass: domain
dc: $dc
aci: (targetattr="dc || description || objectClass")(targetfilter="(objectClass=domain)")(version 3.0; acl "Enable anyone domain read"; allow (read, search, compare)(userdn="ldap:///anyone");)
EOF
}

wait_for_389ds() {
    local bind="$1" pw="$2" uri="$3"
    for _ in $(seq 1 60); do
        if docker exec freedsx-profile-389ds bash -c '</dev/tcp/127.0.0.1/3636' 2>/dev/null \
            && docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" backend suffix list >/dev/null 2>&1; then
            return
        fi
        sleep 2
    done

    echo "389ds did not answer on LDAPS within two minutes of its restart" >&2
    exit 1
}

# The highest failure count 389DS accepts records every failed bind without locking anyone out in any run.
set_389ds_features() {
    local bind="$1" pw="$2" uri="$3"
    local lockout=off account_policy=disable audit=off

    if [[ "$FEATURES" == "production" ]]; then
        echo "==> recording 389ds bind outcomes and auditing its writes"
        lockout=on account_policy=enable audit=on
    fi

    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
        pwpolicy set --pwdlockout "$lockout" --pwdmaxfailures 32767 >/dev/null
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
        config replace nsslapd-dynamic-plugins=on "nsslapd-auditlog-logging-enabled=$audit" >/dev/null
    if [[ "$account_policy" == "disable" ]]; then
        docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
            plugin account-policy disable >/dev/null 2>&1 || true
        return
    fi

    # The Account Policy plugin stamps every successful bind.
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" plugin account-policy enable >/dev/null
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" plugin account-policy config-entry set \
        "cn=config,cn=Account Policy Plugin,cn=plugins,cn=config" --always-record-login yes \
        --state-attr lastLoginTime >/dev/null
}

# Silences the per-op access log and raises the scan limits past the 4000 default for an indexed search-list.
setup_389ds() {
    local bind="$1" pw="$2" base="$3" uri="ldap://localhost:3389"
    if [[ "$FEATURES" == "production" ]]; then
        ensure_389ds_ldaps "$bind" "$pw" "$base" "$uri"
    fi

    if ! docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" plugin memberof show 2>/dev/null \
        | grep -qi "nsslapd-pluginEnabled: on"; then
        echo "==> enabling the 389ds memberOf plugin"
        docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
            config replace nsslapd-dynamic-plugins=on >/dev/null
        docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" plugin memberof enable
    fi

    echo "==> tuning 389ds (disable access log; raise ID list + lookthrough limits)"
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
        config replace nsslapd-accesslog-logging-enabled=off >/dev/null 2>&1 \
    || echo "   (access-log tweak skipped)"
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" backend config set \
        --idlistscanlimit 200000 --lookthroughlimit 200000 >/dev/null 2>&1 \
    || echo "   (scan-limit tweak skipped)"
    # A bind otherwise rewrites the bench administrator's {SSHA} as PBKDF2, which every later bind then pays for.
    docker exec freedsx-profile-389ds dsconf -D "$bind" -w "$pw" "$uri" \
        config replace nsslapd-enable-upgrade-hash=off >/dev/null 2>&1 \
    || echo "   (hash-upgrade tweak skipped)"

    if [[ "$PASSWORD_HASH" == "strong" ]]; then
        set_389ds_pbkdf2_rounds "$bind" "$pw" "$uri"
    fi
    set_389ds_features "$bind" "$pw" "$uri"

    echo "==> adding the bench administrator and its ACIs to 389ds"
    { bench_identity_ldif "$base"; bench_unlimited_ldif "$base" 389ds; bench_aci_ldif "$base"; } \
        | load_ldif 389ds docker exec -i freedsx-profile-389ds ldapmodify -x -c -H "$uri" -D "$bind" -w "$pw"
}

run_setup() {
    case "$1" in
        openldap) setup_openldap "${@:2}" ;;
        opendj)   setup_opendj "${@:2}" ;;
        389ds)    setup_389ds "${@:2}" ;;
    esac
}

# The OpenLDAP image bakes in its bootstrap, whose access rules a stale image would not have.
if [[ "$SOURCE" == "openldap" || "$TARGET" == "openldap" ]]; then
    docker compose "${COMPOSE[@]}" build openldap
fi

# The 389DS image is built locally from Fedora packages, so a first run has to build it.
if [[ "$SOURCE" == "389ds" || "$TARGET" == "389ds" ]]; then
    docker compose "${COMPOSE[@]}" build 389ds
fi

# Two FreeDSx servers share an image, which both would build at once on a first run.
if [[ "$SOURCE" == "$TARGET" ]]; then
    docker compose "${COMPOSE[@]}" build freedsx-server
fi

# The second FreeDSx server has a database of its own, which a volume kept from an earlier run may lack.
if [[ "$SOURCE" == "$TARGET" && "$STORAGE" == "mysql" ]]; then
    docker compose "${COMPOSE[@]}" up -d --wait mysql
    docker exec freedsx-profile-mysql mysql --wait -h127.0.0.1 -uroot -proot \
        -e 'CREATE DATABASE IF NOT EXISTS freedsx_target'
fi

# FreeDSx's run identity is its own administrator, whose password is rehashed as the server starts.
FREEDSX_BENCH_ARGS=""
if [[ "$PASSWORD_HASH" == "strong" ]]; then
    FREEDSX_BENCH_ARGS="--hash-seeded-passwords"
fi
if [[ "$FEATURES" == "production" ]]; then
    FREEDSX_BENCH_ARGS="$FREEDSX_BENCH_ARGS --tls=ldaps --journal=audit --password-policy=lockout"
fi

# OpenDJ takes its certificate only from a key store, built here from the test certificate the other sides serve.
if [[ "$FEATURES" == "production" && ( "$SOURCE" == "opendj" || "$TARGET" == "opendj" ) ]]; then
    mkdir -p tests/profile/out
    docker run --rm -v "$PWD":/app -w /app --entrypoint php freedsx-profile:latest -r '
        $certificate = file_get_contents("tests/resources/cert/test-cases/server.crt");
        $key = file_get_contents("tests/resources/cert/test-cases/server.key");
        openssl_pkcs12_export_to_file($certificate, "tests/profile/out/opendj-keystore.p12", $key, "freedsx-bench", ["friendly_name" => "server-cert"]) || exit(1);'
fi

echo "==> up $SRC_LABEL ($SRC_SVC) + $TGT_LABEL ($TGT_SVC) (cpuset=$SERVER_CPUSET each, driver on $DRIVER_CPUSET, seed=$SEED, passwords=$PASSWORD_HASH, features=$FEATURES)"
# Sharing cores with the driver can reverse which server looks faster, so each side is pinned to its own.
PROFILE_CPUS="$CPUS" FREEDSX_STORAGE="$STORAGE" FREEDSX_RUNNER="$RUNNER" SEED_ENTRIES=0 \
SERVER_CPUSET="$SERVER_CPUSET" SWOOLE_WORKERS="$WORKERS" FREEDSX_JIT="$JIT" FREEDSX_BENCH_ARGS="$FREEDSX_BENCH_ARGS" \
FREEDSX_TARGET_RUNNER="$TARGET_RUNNER" SWOOLE_TARGET_WORKERS="$TARGET_WORKERS" \
OPENLDAP_FEATURES="$FEATURES" \
    docker compose "${COMPOSE[@]}" up -d --wait "$SRC_SVC" "$TGT_SVC"

mkdir -p "$(dirname "$SETUP_LOG")"
: >"$SETUP_LOG"
run_setup "$SRC_SETUP" "$SRC_BIND" "$SRC_PW" "$SRC_BASE"
run_setup "$TGT_SETUP" "$TGT_BIND" "$TGT_PW" "$TGT_BASE"
echo "==> setup loader output is in $SETUP_LOG"

NET=$(docker inspect -f '{{range $k,$_ := .NetworkSettings.Networks}}{{$k}}{{end}}' "$SRC_CONT")

echo "==> running comparison (driver container on '$NET')"
# An invalid or failed comparison still tears the stack down, then exits with the driver's status.
STATUS=0
docker run --rm --network "$NET" --cpuset-cpus="$DRIVER_CPUSET" -v "$PWD":/app -w /app --entrypoint php \
    freedsx-profile:latest -d xdebug.mode=off -d opcache.enable_cli=1 -d opcache.jit_buffer_size=128M -d opcache.jit=function \
    tests/bin/ldap-bench-compare.php \
    --source-host="$SRC_SVC" --source-port="$SRC_PORT" --source-bind-dn="$SRC_BIND" --source-bind-password="$SRC_PW" --source-base-dn="$SRC_BASE" --source-label="$SRC_LABEL" \
    --source-run-bind-dn="$SRC_RUN_BIND" --source-run-bind-password="$SRC_RUN_PW" \
    --source-sort-ordering-rule="$SRC_SORT_RULE" --source-password-hash="$SRC_PASSWORD_SOURCE" \
    --target-host="$TGT_SVC" --target-port="$TGT_PORT" --target-bind-dn="$TGT_BIND" --target-bind-password="$TGT_PW" --target-base-dn="$TGT_BASE" --target-label="$TGT_LABEL" \
    --target-run-bind-dn="$TGT_RUN_BIND" --target-run-bind-password="$TGT_RUN_PW" \
    --target-sort-ordering-rule="$TGT_SORT_RULE" --target-password-hash="$TGT_PASSWORD_SOURCE" \
    --seed-entries="$SEED" --seed-groups="$SEED_GROUPS" --seed-group-size="$SEED_GROUP_SIZE" \
    ${MIX_ARG:+"$MIX_ARG"} ${SEARCH_ARG:+"$SEARCH_ARG"} --duration="$DURATION" --warmup="$WARMUP" \
    --clients="$CLIENTS" --driver-processes="$DRIVER_PROCS" --features="$FEATURES" \
|| STATUS=$?

if [[ "$KEEP_UP" -eq 0 ]]; then
    echo "==> tearing down (pass --keep-up to skip)"
    docker compose "${COMPOSE[@]}" --profile runners down
fi

exit "$STATUS"
