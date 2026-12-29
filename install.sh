#!/usr/bin/env bash
# bestvpn.tunnels | install the management command on the entry host.
set -euo pipefail

main() {
    if (( EUID != 0 )) && [[ "${1:-}" != verify ]]; then
        echo 'Run as root on the entry host.' >&2
        return 1
    fi
    local name=bestvpn.tunnels
    local sstp_hash=b522e8c3beabefea6d181e8fce74acadb5fabf14abeb4208f0c07f2aa512091a
    local fou_hash=46a5de64717611a8d572866fc5fb677fda2548cd8928e50317a4e8c0548ff6ca
    local tap_hash=e12fa522e1fd32723942e1eb1c2711c3e8ae83561d7ac9b8a838873264beca9d
    local reverse_hash=ae96b2142328d3c48f7e9689317e5aea560558ac71130d4e9d6224488514f42b
    local script_hash=143f28e430e8e18effa404d214d7c5213d9bd5c392fce3108db9dfd288d58c43
    local pilot_hash=90084870fdb80716815b94e97a8d28db533c61a159e534507d8f1f9464f9e7d4
    local tw_hash=43a760564bef136376a726b4cc9cc79938b129cee1f3c08ced459784979ed48c
    local package_hash=4e2886c6a30530a958290d00b13f18abf8fc8af977a65d3a341bae79a56ae7fc
    local bundle=tlswrapper-v4.1.1.bundle
    local atlax_bundle=atlax-multi.bundle
    local atlax_hash=d98849c448ce8e361c941af034e491ef4c35c0158f9df2aec28b83b4525fc1da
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
    trap 'rm -f -- "$tmp/bestvpn.tunnels" "$tmp/tcp-pilot.py" "$tmp/tlswrapper.py" "$tmp/tlswrapper-v4.1.1.bundle" "$tmp/atlax-multi.bundle" "$tmp/reverse.py" "$tmp/tap.py" "$tmp/fou.py" "$tmp/sstp.py"; rmdir -- "$tmp"; if [[ -n $stage ]]; then rm -f -- "$stage"; fi' EXIT
    for f in "$name" tcp-pilot.py tlswrapper.py "$bundle" "$atlax_bundle" reverse.py tap.py fou.py sstp.py; do
        if [[ -n $here && -f $here/tcp-pilot.py ]]; then
            cp -- "$here/$f" "$tmp/$f"
        else
            command -v curl >/dev/null || { echo 'Missing curl; use the offline ZIP.' >&2; return 1; }
            curl --proto '=https' --tlsv1.2 -fsSL --retry 2 "https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main/$f" -o "$tmp/$f"
        fi
    done
    (cd "$tmp" && printf '%s  %s\n' "$pilot_hash" tcp-pilot.py "$script_hash" "$name" "$tw_hash" tlswrapper.py "$package_hash" "$bundle" "$atlax_hash" "$atlax_bundle" "$reverse_hash" reverse.py "$tap_hash" tap.py "$fou_hash" fou.py "$sstp_hash" sstp.py | sha256sum --check)
    if [[ "${1:-}" == verify ]]; then
        /usr/bin/python3 -I "$tmp/tlswrapper.py" verify
        /usr/bin/python3 -I "$tmp/$atlax_bundle" verify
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
    stage=$(mktemp "$lib/.atlax.XXXXXX")
    install -m 644 "$tmp/$atlax_bundle" "$stage"
    mv -fT -- "$stage" "$lib/$atlax_hash.atlax.zip"
    install -m 644 "$tmp/sstp.py" "$lib/$sstp_hash.py"
    install -m 644 "$tmp/fou.py" "$lib/$fou_hash.py"
    install -m 644 "$tmp/tap.py" "$lib/$tap_hash.py"
    install -m 644 "$tmp/reverse.py" "$lib/$reverse_hash.py"
    if [[ -n $here && -f $here/archives/SHA256SUMS ]]; then
        install -d -m 755 "$lib/archives"
        install -m 644 "$here"/archives/* "$lib/archives/"
    fi
    stage=$(mktemp "$prefix/bin/.bestvpn.XXXXXX")
    install -m 755 "$tmp/$name" "$stage"
    mv -fT -- "$stage" "$bin"
    stage=''
    echo "bestvpn.tunnels v4.4.0 beta installed. Open with: $name"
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
