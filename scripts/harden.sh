#!/bin/bash
# Signs a build of Trapline ad hoc with the hardened runtime, and checks that
# no other code can be loaded into it. The daemon trusts processes with its
# own code hash, so without this anyone could borrow that trust with
# DYLD_INSERT_LIBRARIES.
set -euo pipefail

bin=$1
codesign --force --sign - --options runtime --identifier trapline "$bin"
codesign --verify --strict "$bin"
signature=$(codesign -dv "$bin" 2>&1)
if ! grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([a-z,-]*runtime' <<<"$signature"; then
  echo "harden.sh: $bin isn't signed for the hardened runtime" >&2
  exit 1
fi

# With System Integrity Protection off, as on GitHub's runners, macOS lets
# libraries into hardened programs too, so there is nothing to try.
sip=$(csrutil status)
if [[ $sip != *"status: enabled."* ]]; then
  echo "$bin: signed for the hardened runtime. NOT TRIED whether other code can be loaded into it: SIP isn't enabled here"
  exit 0
fi

# These stay in bin/: macOS's syspolicyd crashes if a program's file goes away
# just after it was started (#131).
dir=bin/harden
if [ ! -x "$dir/plain" ]; then
  mkdir -p "$dir"
  cat >"$dir/other.c" <<'C'
#include <stdio.h>
__attribute__((constructor)) static void run(void) { puts("OTHER CODE RAN"); fflush(stdout); }
C
  printf 'int main(void) { return 0; }\n' >"$dir/plain.c"
  cc -arch arm64 -arch x86_64 -dynamiclib -o "$dir/other.dylib" "$dir/other.c"
  cc -o "$dir/plain" "$dir/plain.c"
fi
runs_other_code() {
  local out
  out=$(DYLD_INSERT_LIBRARIES="$dir/other.dylib" "$@")
  [[ $out == *"OTHER CODE RAN"* ]]
}
# The library must work, or the check would prove nothing.
if ! runs_other_code "$dir/plain"; then
  echo "harden.sh: the check itself doesn't work" >&2
  exit 1
fi
if runs_other_code "$bin" version; then
  echo "harden.sh: other code can run inside $bin" >&2
  exit 1
fi
echo "$bin: hardened; no other code can be loaded into it"
