#!/usr/bin/env bash
# TCP Pilot 2. Run on the entry host. Local copies can install offline.
set -euo pipefail

main() {
    if (( EUID != 0 )); then
        printf '%s\n' 'Run from a root shell on the entry server.' >&2
        return 1
    fi
    if [[ -e /etc/tcp-pilot || -e /etc/systemd/system/tcp-pilot.service ]]; then
        printf '%s\n' 'TCP Pilot already exists. Installation left unchanged.' \
            'Check: python3 -I /etc/tcp-pilot/relay.py status' >&2
        if [[ -f /etc/tcp-pilot/owner ]] && grep -qx 'tcp-pilot-v2' /etc/tcp-pilot/owner; then
            printf '%s\n' 'Add ports: python3 -I /etc/tcp-pilot/relay.py add' \
                'Remove ports: python3 -I /etc/tcp-pilot/relay.py remove-ports' >&2
        fi
        return 1
    fi

    local tool
    for tool in python3 sha256sum mktemp; do
        if ! command -v "$tool" >/dev/null; then
            printf 'Missing command: %s\n' "$tool" >&2
            return 1
        fi
    done
    umask 077
    tmpdir=$(mktemp -d)
    trap 'rm -f -- "$tmpdir/tcp-pilot.py"; rmdir -- "$tmpdir"' EXIT
    local script="$tmpdir/tcp-pilot.py"
    local sha=9d255fa713899ea3ed1ad824c1c1bb9559877a2d0351fd08d7244f6d538c7209
    if [[ -f "${BASH_SOURCE[0]}" && "${BASH_SOURCE[0]}" != /dev/* ]]; then
        local here
        here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
        if [[ ! -f "$here/tcp-pilot.py" ]]; then
            printf '%s\n' 'Offline installation requires tcp-pilot.py beside install.sh.' >&2
            return 1
        fi
        cp -- "$here/tcp-pilot.py" "$script"
    else
        curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 12 --max-time 60 \
            'https://raw.githubusercontent.com/Raraman010070/tcp-pilot/main/tcp-pilot.py?v=2' -o "$script"
    fi
    if ! printf '%s  %s\n' "$sha" "$script" | sha256sum --check --status; then
        printf '%s\n' 'SHA-256 mismatch. Installation stopped before Python ran.' >&2
        return 1
    fi
    printf '%s\n' 'TCP Pilot 2 verified. User port numbers are identical on both hosts.' \
        'Startup after reboot will be enabled on both servers.'
    python3 -I "$script" install --enable "$@" </dev/tty
}
main "$@"
