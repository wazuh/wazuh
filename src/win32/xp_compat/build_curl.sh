#!/bin/bash
# Builds the libcurl.a of the NT 5.x proof of concept and puts it in place of the precompiled one.
# Usage, after "make deps TARGET=winagent":  src/win32/xp_compat/build_curl.sh <curl-8.20.0.tar.gz> <new build dir>
set -e
here=$(cd "$(dirname "$0")" && pwd)
ext=$(cd "$here/../../external" && pwd)
tarball=$(realpath "$1")
mkdir "$2" && cd "$2"
tar -xzf "$tarball" --strip-components=1
patch -p1 < "$here/curl-8.20.0-nt5.patch"
host=i686-w64-mingw32
zstd=$(dirname "$(find "$ext/zstd" -name libzstd.a | head -1)")
PKG_CONFIG=false ./configure --host=$host --enable-static=yes --disable-shared --with-openssl="$ext/openssl" \
    --disable-ldap --without-libidn2 --without-libpsl --without-brotli --with-zstd \
    --disable-threaded-resolver --disable-alt-svc --disable-hsts --disable-cookies --disable-file --disable-netrc \
    --disable-mime --disable-form-api \
    CC=$host-gcc-posix CFLAGS="-fPIC -D_WIN32_WINNT=0x0600" CPPFLAGS="-I$ext/zstd/lib" \
    LDFLAGS="-L$ext/openssl -L$zstd" LIBS="-lcrypt32 -lws2_32"
make -C lib -j"${JOBS:-4}"
cp lib/.libs/libcurl.a "$ext/curl/lib/.libs/libcurl.a"
