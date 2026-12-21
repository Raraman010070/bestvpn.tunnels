#!/usr/bin/env bash
# TCP Pilot 2.1. Run on the entry host. Local copies can install offline.
set -euo pipefail

main() {
    if (( EUID != 0 )); then
        printf '%s\n' 'Run from a root shell on the entry server.' >&2
        return 1
    fi
    local action=install
    if [[ ${1:-} == upgrade ]]; then
        action=upgrade
        shift
        if [[ ! -f /etc/tcp-pilot/owner ]] || ! grep -qx 'tcp-pilot-v2' /etc/tcp-pilot/owner; then
            echo 'Upgrade requires a TCP Pilot 2 installation on the entry server.' >&2
            return 1
        fi
    elif [[ -e /etc/tcp-pilot || -e /etc/systemd/system/tcp-pilot.service ]]; then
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
    local sha=cf330458ba348f05ad334bfb8bc0d30d3985556ff7e5d3dfbfd6369bb28df4e5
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
            'https://raw.githubusercontent.com/Raraman010070/tcp-pilot/main/tcp-pilot.py?v=21' -o "$script"
    fi
    if ! printf '%s  %s\n' "$sha" "$script" | sha256sum --check --status; then
        printf '%s\n' 'SHA-256 mismatch. Installation stopped before Python ran.' >&2
        return 1
    fi
    echo 'TCP Pilot 2.1 verified. User port numbers are identical on both hosts.'
    if [[ $action == upgrade ]]; then
        python3 -I "$script" upgrade "$@" </dev/tty
    else
        echo 'Startup after reboot will be enabled on both servers.'
        python3 -I "$script" install --enable "$@" </dev/tty
    fi
}
main "$@"
