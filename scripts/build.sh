#!/bin/sh
# Build static musl argo-c. Needs a musl cross gcc (or zig cc wrapper) in
# $CC, e.g. CC="zig cc -target x86_64-linux-musl" ./scripts/build.sh
set -eu
CC=${CC:-x86_64-linux-musl-gcc}
AR=${AR:-ar}
RANLIB=${RANLIB:-ranlib}
HOST=${HOST:-x86_64-linux-musl}
OUT=${OUT:-argo-c}
DEPS=${DEPS:-/tmp/argo-c-deps}
MBED_VER=3.6.2
MBED_SHA=8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca
NG_VER=1.64.0
NG_SHA=20e73f3cf9db3f05988996ac8b3a99ed529f4565ca91a49eb0550498e10621e8
mkdir -p "$DEPS"
cd "$DEPS"
[ -f mbedtls.tar.bz2 ] || curl -fsSL -o mbedtls.tar.bz2 \
  https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$MBED_VER/mbedtls-$MBED_VER.tar.bz2
[ -f nghttp2.tar.gz ] || curl -fsSL -o nghttp2.tar.gz \
  https://github.com/nghttp2/nghttp2/releases/download/v$NG_VER/nghttp2-$NG_VER.tar.gz
echo "$MBED_SHA  mbedtls.tar.bz2" | sha256sum -c -
echo "$NG_SHA  nghttp2.tar.gz" | sha256sum -c -
[ -d mbedtls-$MBED_VER ] || tar xf mbedtls.tar.bz2
[ -d nghttp2-$NG_VER ] || tar xf nghttp2.tar.gz
export CFLAGS="-Os -ffunction-sections -fdata-sections"
(cd mbedtls-$MBED_VER && make -j4 lib CC="$CC" AR="$AR" RANLIB="$RANLIB")
(cd nghttp2-$NG_VER && [ -f Makefile ] || CC="$CC" AR="$AR" RANLIB="$RANLIB" \
  ./configure --host="$HOST" --enable-lib-only --disable-shared \
  --enable-static --without-libxml2 --without-jansson >/dev/null; make -j4)
cd "$(dirname "$0")/.."
$CC -std=c11 -Wall -Wextra -Os -ffunction-sections -fdata-sections \
  -I"$DEPS/mbedtls-$MBED_VER/include" \
  -I"$DEPS/nghttp2-$NG_VER/lib/includes" \
  -o "$OUT" main.c token.c capnp.c rpc.c dns.c sha1.c vless.c xhttp.c \
  "$DEPS/nghttp2-$NG_VER/lib/.libs/libnghttp2.a" \
  "$DEPS/mbedtls-$MBED_VER/library/libmbedtls.a" \
  "$DEPS/mbedtls-$MBED_VER/library/libmbedx509.a" \
  "$DEPS/mbedtls-$MBED_VER/library/libmbedcrypto.a" \
  -Wl,--gc-sections -static -s
ls -la "$OUT"
