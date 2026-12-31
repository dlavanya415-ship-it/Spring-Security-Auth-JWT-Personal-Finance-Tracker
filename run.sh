#!/usr/bin/env bash
set -euo pipefail

# One-command test, build, and run script for Personal Finance Tracker (Level 28 Spring Security JWT)
# Usage:
#   ./run.sh          -> test, package, and run server
#   ./run.sh test     -> run JUnit 5 + MockMvc tests only
#   ./run.sh build    -> run tests and package JAR without starting server

MODE="${1:-all}"

if ! command -v java >/dev/null 2>&1 || ! command -v mvn >/dev/null 2>&1; then
  echo "Error: Java 21 (java) and Apache Maven (mvn) are required on PATH." >&2
  exit 1
fi

export APP_SECURITY_JWT_EPHEMERAL_FALLBACK="${APP_SECURITY_JWT_EPHEMERAL_FALLBACK:-true}"
export APP_SECURITY_JWT_DEMO_TOKEN_ENDPOINT_ENABLED="${APP_SECURITY_JWT_DEMO_TOKEN_ENDPOINT_ENABLED:-true}"

echo "[1/3] Running JUnit 5 + MockMvc security and 80,000-record timing tests..."
mvn -B -ntp test

if [[ "$MODE" == "test" ]]; then
  echo "Tests completed successfully."
  exit 0
fi

echo "[2/3] Packaging Spring Boot executable JAR..."
mvn -B -ntp -DskipTests package

if [[ "$MODE" == "build" ]]; then
  echo "Build completed successfully."
  exit 0
fi

JAR_PATH="$(ls -1 target/ledger-jwt-security-*.jar | head -n 1)"
if [[ -z "${JWT_SECRET_KEY:-}" ]]; then
  echo "Notice: JWT_SECRET_KEY is unset; starting with ephemeral in-memory 256-bit key (demo/local only)."
fi

echo "[3/3] Starting Personal Finance Tracker JWT API on port ${PORT:-8080}..."
exec java -Xmx512m -jar "$JAR_PATH" --spring.config.additional-location=optional:file:./config/application.properties
