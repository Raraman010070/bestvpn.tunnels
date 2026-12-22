#!/usr/bin/env bash
# bestvpn.tunnels | install the management command on the entry host.
set -euo pipefail

main() {
    if (( EUID != 0 )); then
        echo 'Run as root on the entry host.' >&2
        return 1
    fi
    local name=bestvpn.tunnels
    local base='https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main'
    local script_hash=41669f3c7be28078cab967cb7e36da470ba0a542c632c60cd0684f3e3a1f3069
    local pilot_hash=cf330458ba348f05ad334bfb8bc0d30d3985556ff7e5d3dfbfd6369bb28df4e5
    local prefix=/usr/local
    local bin="$prefix/bin/$name" lib="$prefix/lib/$name"
    local here='' f tool
    for tool in sha256sum mktemp install; do
        command -v "$tool" >/dev/null || { echo "Missing command: $tool" >&2; return 1; }
    done
    /usr/bin/python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else "Python 3.10+ required")'
    if [[ -L $bin || -L $lib ]] || { [[ -e $bin ]] && ! head -n 2 "$bin" | grep -Fxq '# bestvpn.tunnels | managed entry menu'; }; then
        echo "Unrecognized path. Check $bin and $lib. No changes." >&2
        return 1
    fi
    if [[ -f ${BASH_SOURCE[0]} && ${BASH_SOURCE[0]} != /dev/* ]]; then
        here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    fi
    umask 077
    tmp=$(mktemp -d)
    stage=''
    trap 'rm -f -- "$tmp/bestvpn.tunnels" "$tmp/tcp-pilot.py"; rmdir -- "$tmp"; if [[ -n $stage ]]; then rm -f -- "$stage"; fi' EXIT
    for f in "$name" tcp-pilot.py; do
        if [[ -n $here ]]; then
            cp -- "$here/$f" "$tmp/$f"
        else
            curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 \
                --max-time 60 --retry 2 "$base/$f?v=menu1" -o "$tmp/$f"
        fi
    done
    (cd "$tmp" && printf '%s  %s\n' "$pilot_hash" tcp-pilot.py "$script_hash" "$name" | sha256sum --check)
    if [[ ! -d $prefix/bin ]]; then install -d -m 755 "$prefix/bin"; fi
    if [[ ! -d $lib ]]; then install -d -m 755 "$lib"; fi
    if [[ ! -O $lib || ! -d $lib || -n $(find "$lib" -maxdepth 0 -perm /022 -print) ]]; then
        echo "Check ownership and permissions of $lib." >&2
        return 1
    fi
    stage=$(mktemp "$lib/.pilot.XXXXXX")
    install -m 644 "$tmp/tcp-pilot.py" "$stage"
    mv -fT -- "$stage" "$lib/$pilot_hash.py"
    stage=$(mktemp "$prefix/bin/.bestvpn.XXXXXX")
    install -m 755 "$tmp/$name" "$stage"
    mv -fT -- "$stage" "$bin"
    stage=''
    echo "Menu installed. Run: $name"
    case "${1:-}" in
        --no-menu) return 0 ;;
        '') "$bin" </dev/tty ;;
        upgrade) /usr/bin/python3 -I "$lib/$pilot_hash.py" "$@" </dev/tty ;;
        --*) /usr/bin/python3 -I "$lib/$pilot_hash.py" install --enable "$@" </dev/tty ;;
        *) echo "Use $name to manage installed tunnels." >&2; return 1 ;;
    esac
}
main "$@"
