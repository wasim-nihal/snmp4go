#!/bin/sh
# SNMP4J manager benchmark against the snmp4go agent fixture,
# mirroring e2e/interop/bench (snmp4go vs gosnmp) so the three
# managers can be compared on identical measurements.
# Requires a JDK; fetches the SNMP4J jar unless SNMP4J_JAR is set.
set -eu
cd "$(dirname "$0")/../.."
PORT=${AGENT_PORT:-11611}
TMP=$(mktemp -d)
trap 'kill $AGENT_PID 2>/dev/null; rm -rf "$TMP"' EXIT INT TERM

go build -o "$TMP/agent" ./e2e/external/agent
"$TMP/agent" -port "$PORT" -rows 500 >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!
sleep 1

JAR=${SNMP4J_JAR:-$TMP/snmp4j.jar}
if [ ! -f "$JAR" ]; then
    curl -sL -o "$JAR" \
        https://repo1.maven.org/maven2/org/snmp4j/snmp4j/3.13.2/snmp4j-3.13.2.jar
fi
javac -cp "$JAR" -d "$TMP" e2e/external/Snmp4jBench.java
java -cp "$JAR:$TMP" Snmp4jBench "$PORT" tcp
if [ "${REQUIRE_UDP:-0}" = "1" ]; then
    java -cp "$JAR:$TMP" Snmp4jBench "$PORT" udp
fi
