#!/bin/sh
# In-distro setup for the real-WSL driver (tools/real-wsl/run.ps1). Runs in
# the throwaway Alpine distros as root.
#
#   inside.sh install <dir>      copy the selftest binaries from <dir>
#   inside.sh wslconf <variant>  write /etc/wsl.conf: none, interop-off or
#                                automount (root /win/, no Windows PATH);
#                                takes effect after `wsl --terminate`
#   inside.sh sync               flush the distro's file system
set -eu

case "${1:-}" in
install)
    dir=${2:?usage: inside.sh install <dir>}
    for f in dpapi-store-test-helper real_wsl inside.sh; do
        cp "$dir/$f" "/usr/local/bin/$f"
        chmod 0755 "/usr/local/bin/$f"
    done
    ;;
wslconf)
    case "${2:-}" in
    none)
        rm -f /etc/wsl.conf
        ;;
    interop-off)
        printf '[interop]\nenabled=false\n' >/etc/wsl.conf
        ;;
    automount)
        printf '[automount]\nroot=/win/\n\n[interop]\nappendWindowsPath=false\n' >/etc/wsl.conf
        ;;
    *)
        echo "usage: inside.sh wslconf none|interop-off|automount" >&2
        exit 2
        ;;
    esac
    ;;
sync)
    sync
    ;;
*)
    echo "usage: inside.sh install <dir> | wslconf <variant> | sync" >&2
    exit 2
    ;;
esac
