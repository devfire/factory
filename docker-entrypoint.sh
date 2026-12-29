#!/bin/sh
# First-run setup for the all-in-one image:
#  - Generates the HPKE keypair used to encrypt LLM-provider secrets at
#    rest, once, and persists it on the /data volume so enrolled providers
#    keep working across restarts. Operator-supplied keys win.
#  - The local admin account itself is provisioned by `factory` on startup
#    (see FACTORY_LOCAL_LOGIN): it prints a generated password to stderr
#    exactly once; watch `docker compose logs factory`.
set -eu

if [ -z "${FACTORY_SECRET_DECRYPTION_KEYS:-}" ] && [ -z "${FACTORY_SECRET_ENCRYPTION_PUBKEY:-}" ]; then
    keys_file=/data/secret-keys.env
    if [ ! -s "$keys_file" ]; then
        # Remove an empty file left by a failed attempt: `>` would keep its
        # mode. The subshell keeps the umask away from the server itself.
        rm -f "$keys_file"
        (umask 077 && /usr/local/bin/factory secret-keygen > "$keys_file")
    fi
    set -a
    # shellcheck disable=SC1090
    . "$keys_file"
    set +a
fi

exec /usr/local/bin/factory "$@"
