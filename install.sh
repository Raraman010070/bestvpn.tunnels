#!/usr/bin/env bash
# bestvpn.tunnels | install the management command on the entry host.
set -euo pipefail

main() {
    if (( EUID != 0 )) && [[ "${1:-}" != verify ]]; then
        echo 'Run as root on the entry host.' >&2
        return 1
    fi
    local name=bestvpn.tunnels
    local steady_hash=d035e3df94c9500af243a8feff2ca111e768701ca1183263cc443938ff9a8785
    local xhttp_hash=cc6802f9c968a3c91acc1e81f4247032a5af83ce96c19d374fac5a455920cf7a
    local orbien_hash=30bc2c889e1dd019e683c847f960a2f580b859fee51d477aefc115b713ab4aa5
    local nps_hash=4fe5a9ada4e42542de8457298b0f026f8f1478f4ff5f94810786ab3eb447bc7c
    local realm_hash=ea88c960cd85b2b891d268841af5f322b33448a782eacf1fa695f870b29708d7
    local sstp_hash=3cc3c6732b7197bcba74046a8b44b55de68eb9e6b4c3c7b6b4317830c9886112
    local fou_hash=6580a606648095d216a3683fc85a76c9b8944ee30ddfcd53095546ce19736cc8
    local tap_hash=dae154207e7694bb91d5559779ccd242afb1c5fe06fc75364d702aacde17c6fb
    local reverse_hash=7e2b4078a99c22d5e93fc1563f7a0d362ea2a75d3279806920e82e83ea1abf33
    local script_hash=b99dcfd9219ea30f3b65d13d68c2244b2de8d4a9e5bf019ad3fa0a226fe58cb7
    local pilot_hash=301fb426ea185e00260f0c65708c22636a4ed823b3ca6b341957d81e04004256
    local tw_hash=e93df260caf8af7506110cc5b17917b3943e7aaeeb8c2bc630a0d53eee220df3
    local package_hash=4e2886c6a30530a958290d00b13f18abf8fc8af977a65d3a341bae79a56ae7fc
    local bundle=tlswrapper-v4.1.1.bundle
    local atlax_bundle=atlax-multi.bundle
    local atlax_hash=c6559e6cf13ee30b08628c5593c891d4b566cd3a6aa4facc278a171944dbe2db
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
    trap 'rm -f -- "$tmp/chunk" "$tmp/bestvpn.tunnels" "$tmp/tcp-pilot.py" "$tmp/tlswrapper.py" "$tmp/tlswrapper-v4.1.1.bundle" "$tmp/atlax-multi.bundle" "$tmp/reverse.py" "$tmp/tap.py" "$tmp/fou.py" "$tmp/sstp.py" "$tmp/realm.py" "$tmp/steady.py" "$tmp/steady.bin" "$tmp/steady-LICENSE" "$tmp/xhttp.py" "$tmp/xhttp.bin" "$tmp/xhttp-LICENSE" "$tmp/orbien.py" "$tmp/orbien.bin" "$tmp/orbien-LICENSE" "$tmp/nps.py" "$tmp/nps.bin" "$tmp/nps-LICENSE"; rmdir -- "$tmp"; if [[ -n $stage ]]; then rm -f -- "$stage"; fi' EXIT
    for f in "$name" tcp-pilot.py tlswrapper.py "$bundle" "$atlax_bundle" reverse.py tap.py fou.py sstp.py realm.py steady.py steady.bin steady-LICENSE xhttp.py xhttp.bin xhttp-LICENSE orbien.py orbien.bin orbien-LICENSE nps.py nps.bin nps-LICENSE; do
        if [[ $f == nps.bin || $f == xhttp.bin ]] && [[ -z $here || ! -f $here/$f ]]; then
            local part last=3
            [[ $f != nps.bin ]] || last=6
            : > "$tmp/$f"
            for ((part=0; part<=last; part++)); do
                if [[ -n $here && -f $here/tcp-pilot.py ]]; then
                    cat "$here/$f.part0$part" >> "$tmp/$f"
                else
                    curl --proto '=https' --tlsv1.2 -fsSL --retry 2 "https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main/$f.part0$part" -o "$tmp/chunk"
                    cat "$tmp/chunk" >> "$tmp/$f"
                    rm -f "$tmp/chunk"
                fi
            done
        elif [[ -n $here && -f $here/tcp-pilot.py ]]; then
            cp -- "$here/$f" "$tmp/$f"
        else
            command -v curl >/dev/null || { echo 'Missing curl; use the offline ZIP.' >&2; return 1; }
            curl --proto '=https' --tlsv1.2 -fsSL --retry 2 "https://raw.githubusercontent.com/Raraman010070/bestvpn.tunnels/main/$f" -o "$tmp/$f"
        fi
    done
    (cd "$tmp" && printf '%s  %s\n' "$pilot_hash" tcp-pilot.py "$script_hash" "$name" "$tw_hash" tlswrapper.py "$package_hash" "$bundle" "$atlax_hash" "$atlax_bundle" "$reverse_hash" reverse.py "$tap_hash" tap.py "$fou_hash" fou.py "$sstp_hash" sstp.py "$realm_hash" realm.py "$steady_hash" steady.py d5ce15e003aa22612ff1222976e5ab3644a18a5ce70213aa5b43b91f06278a3c steady.bin af33e043bb5cf80e473568457a443d898c6a4dea6eb2e6db54e938e087aea8b0 steady-LICENSE "$xhttp_hash" xhttp.py 332abe2c1bc0dabdc982aca61924b194bd7ee3c3f025b1a9b6d934cdf48adf15 xhttp.bin 1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5 xhttp-LICENSE "$orbien_hash" orbien.py 2bcab1afffadf108f755b42af18fd83c3524478e1090c0ec3e1f04c4442d7c50 orbien.bin cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 orbien-LICENSE "$nps_hash" nps.py 8b04460cf6e6b706b1a23a6b301ce260b20be7428741926fae8bfa0005b356ef nps.bin c33d3a10a28be02007508ee6e3f966227dc9349670c4365dbc6476df98d2aa17 nps-LICENSE | sha256sum --check)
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
    install -m 644 "$tmp/steady.py" "$lib/$steady_hash.py"
    install -d -m 755 "$lib/archives"
    install -m 644 "$tmp/steady.bin" "$tmp/steady-LICENSE" "$lib/archives/"
    install -m 644 "$tmp/xhttp.py" "$lib/$xhttp_hash.py"
    install -m 644 "$tmp/xhttp.bin" "$tmp/xhttp-LICENSE" "$lib/archives/"
    install -m 644 "$tmp/orbien.py" "$lib/$orbien_hash.py"
    install -m 644 "$tmp/orbien.bin" "$tmp/orbien-LICENSE" "$lib/archives/"
    install -m 644 "$tmp/nps.py" "$lib/$nps_hash.py"
    install -m 644 "$tmp/nps.bin" "$tmp/nps-LICENSE" "$lib/archives/"
    install -m 644 "$tmp/realm.py" "$lib/$realm_hash.py"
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
    echo "bestvpn.tunnels v4.10.1 beta installed. Open with: $name"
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
