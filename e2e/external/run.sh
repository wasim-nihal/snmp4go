#!/bin/sh
# External interop: net-snmp and SNMP4J managers against the snmp4go
# agent, and the snmp4go manager against net-snmp's snmpd.
#
# Requirements: net-snmp tools (snmpget/snmpwalk/snmpbulkget/snmpset/
# snmpd), a JDK, and curl (to fetch the SNMP4J jar if SNMP4J_JAR is
# not set). Missing tools are skipped unless REQUIRE_EXTERNAL=1.
# UDP checks run when REQUIRE_UDP=1 (some sandboxes block UDP).
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
AGENT_PORT=${AGENT_PORT:-11611}
SNMPD_PORT=${SNMPD_PORT:-11612}
TMP=$(mktemp -d)
FAIL=0
PIDS=""

cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null; done
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

ok()   { echo "ok   $1"; }
fail() { echo "FAIL $1"; FAIL=1; }
skip() {
    if [ "${REQUIRE_EXTERNAL:-0}" = "1" ]; then fail "$1 (required but missing)";
    else echo "skip $1"; fi
}
check_grep() { # name pattern command...
    name=$1; pattern=$2; shift 2
    out=$("$@" 2>&1) && echo "$out" | grep -q "$pattern" \
        && ok "$name" || { fail "$name"; echo "$out" | head -5; }
}

# --- build fixtures -------------------------------------------------------
go build -o "$TMP/agent" ./e2e/external/agent || exit 1
go build -o "$TMP/manager" ./e2e/external/manager || exit 1

"$TMP/agent" -port "$AGENT_PORT" >"$TMP/agent.log" 2>&1 &
PIDS="$PIDS $!"
sleep 1
TCP="tcp:127.0.0.1:$AGENT_PORT"
UDP="udp:127.0.0.1:$AGENT_PORT"
TEMP=1.3.6.1.4.1.99999.1.1.0
MODE=1.3.6.1.4.1.99999.1.2.0

# --- net-snmp manager -> snmp4go agent ------------------------------------
if command -v snmpget >/dev/null 2>&1; then
    export MIBS=""
    check_grep "net-snmp v1 GET" "INTEGER: 42" \
        snmpget -v1 -c public -t 3 -r 1 "$TCP" $TEMP
    check_grep "net-snmp v2c GET" "INTEGER: 42" \
        snmpget -v2c -c public -t 3 -r 1 "$TCP" $TEMP
    check_grep "net-snmp v2c walk system" "snmp4go interop agent" \
        snmpwalk -v2c -c public -t 3 -r 1 "$TCP" 1.3.6.1.2.1.1
    check_grep "net-snmp v2c bulk walk" "99999" \
        snmpbulkwalk -v2c -c public -t 3 -r 1 "$TCP" 1.3.6.1.4.1.99999
    check_grep "net-snmp v2c SET mode" "INTEGER: 2" \
        snmpset -v2c -c private -t 3 -r 1 "$TCP" $MODE i 2
    check_grep "net-snmp v3 SHA256/AES GET" "INTEGER: 42" \
        snmpget -v3 -u alice -l authPriv -a SHA-256 -A auth-password \
            -x AES -X priv-password -t 3 -r 1 "$TCP" $TEMP
    check_grep "net-snmp v3 MD5/DES GET" "INTEGER: 42" \
        snmpget -v3 -u bob -l authPriv -a MD5 -A auth-password \
            -x DES -X priv-password -t 3 -r 1 "$TCP" $TEMP
    check_grep "net-snmp v3 SHA/AES walk VACM" "16.1" \
        snmpwalk -v3 -u carol -l authPriv -a SHA -A auth-password \
            -x AES -X priv-password -t 3 -r 1 "$TCP" 1.3.6.1.6.3.16.1.2
    if [ "${REQUIRE_UDP:-0}" = "1" ]; then
        check_grep "net-snmp v2c UDP GET" "INTEGER: 42" \
            snmpget -v2c -c public -t 3 -r 1 "$UDP" $TEMP
    fi
else
    skip "net-snmp manager checks (snmpget not found)"
fi

# --- SNMP4J manager -> snmp4go agent --------------------------------------
if [ "${SKIP_SNMP4J:-0}" = "1" ]; then
    echo "skip SNMP4J manager checks (SKIP_SNMP4J=1)"
elif command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
    JAR=${SNMP4J_JAR:-$TMP/snmp4j.jar}
    if [ ! -f "$JAR" ]; then
        curl -sL -o "$JAR" \
            https://repo1.maven.org/maven2/org/snmp4j/snmp4j/3.13.2/snmp4j-3.13.2.jar
    fi
    if javac -cp "$JAR" -d "$TMP" e2e/external/Snmp4jManager.java 2>"$TMP/javac.log"; then
        if java -cp "$JAR:$TMP" Snmp4jManager "$AGENT_PORT" tcp; then
            ok "SNMP4J manager suite (tcp)"
        else
            fail "SNMP4J manager suite (tcp)"
        fi
        if [ "${REQUIRE_UDP:-0}" = "1" ]; then
            if java -cp "$JAR:$TMP" Snmp4jManager "$AGENT_PORT" udp; then
                ok "SNMP4J manager suite (udp)"
            else
                fail "SNMP4J manager suite (udp)"
            fi
        fi
    else
        fail "SNMP4J manager compile"; cat "$TMP/javac.log"
    fi
else
    skip "SNMP4J manager checks (JDK not found)"
fi

# --- snmp4go manager -> net-snmp snmpd ------------------------------------
if command -v snmpd >/dev/null 2>&1; then
    mkdir -p "$TMP/persist"
    cat >"$TMP/snmpd.conf" <<EOF
agentaddress tcp:127.0.0.1:$SNMPD_PORT,udp:127.0.0.1:$SNMPD_PORT
rocommunity public
rwcommunity private
createUser alice SHA-256 auth-password AES priv-password
rwuser alice priv
EOF
    snmpd -f -C -c "$TMP/snmpd.conf" --persistentDir="$TMP/persist" \
        -Lo >"$TMP/snmpd.log" 2>&1 &
    PIDS="$PIDS $!"
    sleep 2
    if "$TMP/manager" -addr "127.0.0.1:$SNMPD_PORT" -network tcp; then
        ok "snmp4go manager vs snmpd (tcp)"
    else
        fail "snmp4go manager vs snmpd (tcp)"; tail -5 "$TMP/snmpd.log"
    fi
    if [ "${REQUIRE_UDP:-0}" = "1" ]; then
        if "$TMP/manager" -addr "127.0.0.1:$SNMPD_PORT" -network udp; then
            ok "snmp4go manager vs snmpd (udp)"
        else
            fail "snmp4go manager vs snmpd (udp)"
        fi
    fi
else
    skip "snmp4go manager vs snmpd (snmpd not found)"
fi

if [ "$FAIL" = "1" ]; then
    echo "external interop FAILED"
    exit 1
fi
echo "external interop passed"
