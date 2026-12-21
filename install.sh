#!/usr/bin/env bash
# Install from an interactive root shell on the entry host.
set -euo pipefail

main() {
    if (( EUID != 0 )); then
        printf '%s\n' 'Run from a root shell on the entry server.' >&2
        return 1
    fi
    if [[ -e /etc/tcp-pilot || -e /etc/systemd/system/tcp-pilot.service ]]; then
        printf '%s\n' 'TCP Pilot files already exist. Leaving them unchanged.' \
            'Check: python3 -I /etc/tcp-pilot/relay.py status' >&2
        return 1
    fi
    local tool
    for tool in curl python3 sha256sum mktemp; do
        if ! command -v "$tool" >/dev/null; then
            printf 'Missing command: %s\n' "$tool" >&2
            return 1
        fi
    done
    umask 077
    tmpdir=$(mktemp -d)
    trap 'rm -f -- "$tmpdir/tcp-pilot.py"; rmdir -- "$tmpdir"' EXIT
    local script="$tmpdir/tcp-pilot.py"
    local sha=e003447288a29cdb712b72c606442ab8b4d1a8042f6c7c316226f1eb9e24476d
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 12 --max-time 60 \
        https://raw.githubusercontent.com/Raraman010070/tcp-pilot/main/tcp-pilot.py -o "$script"
    if ! printf '%s  %s\n' "$sha" "$script" | sha256sum --check --status; then
        printf '%s\n' 'SHA-256 mismatch. Installation stopped.' >&2
        return 1
    fi
    printf '%s\n' 'TCP Pilot verified. Installation will enable startup after reboot.'
    python3 -I "$script" install --enable "$@" </dev/tty
}

main "$@"
