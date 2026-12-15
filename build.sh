#!/bin/sh
# Build on an arm64 host (Termux: pkg install clang). Directory name has parens, so quote it.
set -e
cd "$(dirname "$0")"
CC=${CC:-cc}
mkdir -p out
$CC -O2 -Wall -Wextra -I 'b(a)s(e)d/include' -o out/bsed 'b(a)s(e)d/core/'*.c 'b(a)s(e)d/mods/'*.c
$CC -O2 -o out/mkhello tests/mkhello.c
./out/mkhello out/hello.macho
$CC -O2 -o out/mktls tests/mktls.c
./out/mktls out/tls.macho
$CC -O2 -o out/dscfind tools/dscfind.c
echo "built. try: BSED_TRACE=1 ./out/bsed out/hello.macho ; ./out/bsed out/tls.macho; echo exit=$?"
