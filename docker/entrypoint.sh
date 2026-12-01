#!/bin/sh
set -eu

role="${ROLE:?ROLE must be one of: server, relay, client}"
case "$role" in
  server) exec python -m dhcpy.server_main ;;
  relay)  exec python -m dhcpy.relay_main ;;
  client) exec python -m dhcpy.client_main ;;
  demo)   exec python -m dhcpy.lab_demo --host 0.0.0.0 ;;
  *) echo "unknown ROLE: $role" >&2; exit 2 ;;
esac
