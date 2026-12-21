#!/usr/bin/env bash
# Throw-away PostgreSQL with TLS for testing `otpforge sync` end to end.
#
# Starts a private cluster (TLS 1.2+, SCRAM password auth, plain connections rejected),
# creates the role and database, then runs the PostgreSQL integration tests against it
# with sslmode=verify-full and a private CA. Everything is deleted on exit.
#
# Requires initdb, pg_ctl, psql and openssl on PATH. Must not run as root.
#
#   scripts/test-postgres-tls.sh                     # runs: cargo test --test postgres
#   scripts/test-postgres-tls.sh -- <command> [args] # runs your command with the env set
set -euo pipefail

if [[ "$(id -u)" == "0" ]]; then
  echo "run this as a normal user: PostgreSQL refuses to start as root" >&2
  exit 1
fi
for tool in initdb pg_ctl psql openssl; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done

work="$(mktemp -d)"
port="${OTPFORGE_TEST_PG_PORT:-55432}"
password="test-$(openssl rand -hex 8)"
cleanup() {
  pg_ctl -D "$work/data" -m immediate stop >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

certs="$work/certs"
mkdir -p "$certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$certs/ca.key" -out "$certs/ca.pem" \
  -days 2 -subj "/CN=otpforge-test-ca" 2>/dev/null
cat >"$certs/san.cnf" <<'CNF'
[req]
distinguished_name=dn
req_extensions=v3
[dn]
[v3]
subjectAltName=DNS:localhost,IP:127.0.0.1
CNF
openssl req -newkey rsa:2048 -nodes -keyout "$certs/server.key" -out "$certs/server.csr" \
  -subj "/CN=localhost" -config "$certs/san.cnf" 2>/dev/null
openssl x509 -req -in "$certs/server.csr" -CA "$certs/ca.pem" -CAkey "$certs/ca.key" \
  -CAcreateserial -out "$certs/server.pem" -days 2 -extfile "$certs/san.cnf" -extensions v3 2>/dev/null
chmod 600 "$certs/server.key"

initdb -D "$work/data" -A trust -U postgres >/dev/null
cat >>"$work/data/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $port
unix_socket_directories = '$work'
ssl = on
ssl_cert_file = '$certs/server.pem'
ssl_key_file = '$certs/server.key'
CONF
cat >"$work/data/pg_hba.conf" <<'HBA'
local   all  all                       trust
hostssl otpforge otp 127.0.0.1/32      scram-sha-256
hostnossl all all    127.0.0.1/32      reject
HBA
pg_ctl -D "$work/data" -l "$work/pg.log" -w start >/dev/null
psql -h "$work" -p "$port" -U postgres -qc "CREATE ROLE otp LOGIN PASSWORD '$password'" \
  -c "CREATE DATABASE otpforge OWNER otp"

export OTPFORGE_TEST_PG_HOST=localhost
export OTPFORGE_TEST_PG_PORT="$port"
export OTPFORGE_TEST_PG_USER=otp
export OTPFORGE_TEST_PG_DB=otpforge
export OTPFORGE_TEST_PG_SSLMODE=verify-full
export OTPFORGE_TEST_PG_CA="$certs/ca.pem"
export OTPFORGE_REMOTE_PASSWORD="$password"

if [[ "${1:-}" == "--" ]]; then
  shift
  "$@"
else
  cargo test --test postgres -- --nocapture
fi
