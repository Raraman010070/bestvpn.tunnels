#!/usr/bin/env bash
# bestvpn.tunnels | install the management command on the entry host.
set -euo pipefail

main() {
    if (( EUID != 0 )) && [[ "${1:-}" != verify ]]; then
        echo 'Run as root on the entry host.' >&2
        return 1
    fi
    local name=bestvpn.tunnels
    local base='https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main'
    local script_hash=8ce1da08b4a5d6ad0fc38cd894b4a77fa9869c7b92a33e3e088285f4771f2467
    local pilot_hash=86f17ff28777978d57b8054808254f9fa21938dc8de815d888b70cecce88af18
    local tw_hash=6533e5a013116f629ae9cb8a514fe7bd210e90fed6333ad8d860615c0263d92b
    local package_hash=4e2886c6a30530a958290d00b13f18abf8fc8af977a65d3a341bae79a56ae7fc
    local bundle=tlswrapper-v4.1.1.bundle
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
    trap 'rm -f -- "$tmp/bestvpn.tunnels" "$tmp/tcp-pilot.py" "$tmp/tlswrapper.py" "$tmp/tlswrapper-v4.1.1.bundle"; rmdir -- "$tmp"; if [[ -n $stage ]]; then rm -f -- "$stage"; fi' EXIT
    for f in "$name" tcp-pilot.py tlswrapper.py "$bundle"; do
        if [[ -n $here && -f $here/tcp-pilot.py ]]; then
            cp -- "$here/$f" "$tmp/$f"
        else
            curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 \
                --max-time 240 --retry 2 "$base/$f?v=${script_hash:0:16}" -o "$tmp/$f"
        fi
    done
    (cd "$tmp" && printf '%s  %s\n' "$pilot_hash" tcp-pilot.py "$script_hash" "$name" "$tw_hash" tlswrapper.py "$package_hash" "$bundle" | sha256sum --check)
    if [[ "${1:-}" == verify ]]; then
        /usr/bin/python3 -I "$tmp/tlswrapper.py" verify
        return 0
    fi
    if [[ ! -d $prefix/bin ]]; then install -d -m 755 "$prefix/bin"; fi
    if [[ ! -d $lib ]]; then install -d -m 755 "$lib"; fi
    if [[ ! -O $lib || ! -d $lib || -n $(find "$lib" -maxdepth 0 -perm /022 -print) ]]; then
        echo "Check ownership and permissions of $lib." >&2
        return 1
    fi
    stage=$(mktemp "$lib/.pilot.XXXXXX")
    install -m 644 "$tmp/tcp-pilot.py" "$stage"
    mv -fT -- "$stage" "$lib/$pilot_hash.py"
    stage=$(mktemp "$lib/.tw.XXXXXX")
    install -m 644 "$tmp/tlswrapper.py" "$stage"
    mv -fT -- "$stage" "$lib/$tw_hash.py"
    stage=$(mktemp "$lib/.bundle.XXXXXX")
    install -m 644 "$tmp/$bundle" "$stage"
    mv -fT -- "$stage" "$lib/$package_hash.bundle"
    stage=$(mktemp "$prefix/bin/.bestvpn.XXXXXX")
    install -m 755 "$tmp/$name" "$stage"
    mv -fT -- "$stage" "$bin"
    stage=''
    echo "bestvpn.tunnels v3.0 installed. Open with: $name"
    echo "Services only change after selecting an operation." 
    case "${1:-}" in
        --no-menu) return 0 ;;
        '') "$bin" </dev/tty ;;
        upgrade) /usr/bin/python3 -I "$lib/$pilot_hash.py" "$@" </dev/tty ;;
        --*) /usr/bin/python3 -I "$lib/$pilot_hash.py" install --enable "$@" </dev/tty ;;
        *) echo "Use $name to manage installed tunnels." >&2; return 1 ;;
    esac
}
main "$@"
