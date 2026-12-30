#!/bin/sh
# First-run setup for the all-in-one image:
#  - Generates the HPKE keypair used to encrypt LLM-provider secrets at
#    rest, once, and persists it on the /data volume so enrolled providers
#    keep working across restarts. Operator-supplied keys win, with a
#    warning if they would orphan the generated one.
#  - Places task scratch directories (TMPDIR=/data/tmp) on the same /data
#    volume as FACTORY_GIT_MIRROR_DIR so local clones hard-link objects from
#    the mirror instead of copying them, and prunes leftovers older than one
#    day (e.g. from a killed container).
#  - The local admin account itself is provisioned by `factory` on startup
#    (see FACTORY_LOCAL_LOGIN): it prints a generated password to stderr
#    exactly once; watch `docker compose logs factory`.
set -eu

keys_file=/data/secret-keys.env

# Stored credentials record only a key id, so a different key under the same
# id surfaces much later as a decryption failure. Operator keys keep the
# generated one usable only if they carry its exact `key_id=key` ring entry
# (or, with no ring here, the same public key). Never prints key material.
warn_on_key_mismatch() {
    [ -s "$keys_file" ] || return 0
    (
        ring=$(printf '%s' "${FACTORY_SECRET_DECRYPTION_KEYS:-}" | tr -d '[:space:]')
        pubkey=$(printf '%s' "${FACTORY_SECRET_ENCRYPTION_PUBKEY:-}" | tr -d '[:space:]')
        unset FACTORY_SECRET_DECRYPTION_KEYS FACTORY_SECRET_ENCRYPTION_PUBKEY
        # shellcheck disable=SC1090
        . "$keys_file"
        if [ -n "$ring" ]; then
            case ",$ring," in
                *",${FACTORY_SECRET_DECRYPTION_KEYS:-},"*) exit 0 ;;
            esac
        elif [ "$pubkey" = "${FACTORY_SECRET_ENCRYPTION_PUBKEY:-}" ]; then
            exit 0
        fi
        echo "WARNING: the FACTORY_SECRET_* keys in the environment differ from the generated keys in $keys_file." \
            "Credentials saved under the generated keys cannot be decrypted with the environment keys." \
            "To keep using them, unset FACTORY_SECRET_ENCRYPTION_PUBKEY, FACTORY_SECRET_ENCRYPTION_KEY_ID" \
            "and FACTORY_SECRET_DECRYPTION_KEYS; otherwise reconnect them." >&2
    ) || echo "WARNING: could not compare the environment keys with $keys_file." >&2
}

if [ -z "${FACTORY_SECRET_DECRYPTION_KEYS:-}" ] && [ -z "${FACTORY_SECRET_ENCRYPTION_PUBKEY:-}" ]; then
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
else
    warn_on_key_mismatch
fi

# Keep task scratch dirs on the same filesystem as FACTORY_GIT_MIRROR_DIR so
# git clones hard-link objects instead of copying them. Prune entries left
# behind by a killed container that are older than one day.
tmp_dir=/data/tmp
mkdir -p "$tmp_dir"
find "$tmp_dir" -mindepth 1 -maxdepth 1 -mmin +1440 -exec sh -c '
    for entry do
        if [ ! -L "$entry" ] && [ -d "$entry" ]; then
            chmod -R u+rwX -- "$entry" 2>/dev/null || true
        fi
        rm -rf -- "$entry"
    done
' sh {} + || echo "WARNING: could not prune stale entries in $tmp_dir." >&2
export TMPDIR="${TMPDIR:-$tmp_dir}"

exec /usr/local/bin/factory "$@"
