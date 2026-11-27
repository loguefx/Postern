#!/bin/sh
# Generate the secrets compose.yaml expects. Existing files are left alone.
set -eu
cd "$(dirname "$0")/.."
mkdir -p secrets && chmod 700 secrets
for f in lldap_admin lldap_jwt lldap_key_seed; do
  [ -f "secrets/$f" ] || { head -c 32 /dev/urandom | base64 | tr -d '/+=\n' > "secrets/$f"; chmod 600 "secrets/$f"; echo "created secrets/$f"; }
done
