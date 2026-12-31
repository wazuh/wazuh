#!/usr/bin/env bash
# Makes the agent installed in $1 self-contained: adds the musl loader and points the binaries to it
set -euo pipefail

loader=lib/ld-musl-x86_64.so.1
install -m 750 "/${loader}" "$1/${loader}"
for file in "$1"/bin/* "$1"/active-response/bin/* "$1"/lib/*.so; do
    if readelf -h "${file}" >/dev/null 2>&1; then
        strip --strip-unneeded "${file}"
        [[ ${file} == */lib/* ]] || patchelf --set-interpreter "/var/ossec/${loader}" "${file}"
    fi
done
