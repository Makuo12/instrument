#!/bin/sh
# Fuzzbiosis: bundle a target and its runtime into one archive for afl-fuzz.
#
# usage: fuzzbiosis-archive.sh -o libtarget.a [inputs...]
#   inputs: .o files, .a archives (all members), .bc/.ll bitcode (compiled
#           with $FUZZBIOSIS_CC, default clang), and -Wl,--wrap=SYMBOL flags
#
# 1. ld -r combines everything into one object. All code goes into one
#    section, fuzzbiosis_text, so the final link marks its bounds with
#    __start_fuzzbiosis_text / __stop_fuzzbiosis_text: the trap runtime makes
#    exactly that range writable for patching probes, never afl-fuzz's code.
# 2. objcopy hides every symbol except the entry points, so the target's
#    names cannot clash with afl-fuzz's (a target main() is fine too).
#    Keep more symbols global with FUZZBIOSIS_KEEP_SYMS="sym1 sym2".
# 3. ar packs the result as the archive afl-fuzz links in whole.
# Paths with spaces are not supported.
set -eu

out=""
objs=""
wraps=""
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cc_ir="${FUZZBIOSIS_CC:-clang}"
n=0

while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -Wl,--wrap=*) wraps="$wraps --wrap=${1#-Wl,--wrap=}"; shift ;;
    -Wl,--wrap,*) wraps="$wraps --wrap=${1#-Wl,--wrap,}"; shift ;;
    *.bc|*.ll)
      n=$((n + 1))
      "$cc_ir" -c -O3 "$1" -o "$tmp/ir$n.o"
      objs="$objs $tmp/ir$n.o"; shift ;;
    *.a) objs="$objs --whole-archive $1 --no-whole-archive"; shift ;;
    *.o) objs="$objs $1"; shift ;;
    *) echo "fuzzbiosis-archive.sh: ignoring '$1'" >&2; shift ;;
  esac
done

[ -n "$out" ] || { echo "usage: $0 -o libtarget.a inputs..." >&2; exit 1; }
[ -n "$objs" ] || { echo "fuzzbiosis-archive.sh: no inputs" >&2; exit 1; }

printf '%s\n' 'SECTIONS { fuzzbiosis_text : { *(.text .text.*) } }' > "$tmp/text.ld"

# shellcheck disable=SC2086
ld -r -T "$tmp/text.ld" $wraps $objs -o "$tmp/target.o"

keep="--keep-global-symbol=LLVMFuzzerTestOneInput"
keep="$keep --keep-global-symbol=LLVMFuzzerInitialize"
keep="$keep --keep-global-symbol=fuzzbiosis_runtime_init"
for s in ${FUZZBIOSIS_KEEP_SYMS:-}; do keep="$keep --keep-global-symbol=$s"; done
# shellcheck disable=SC2086
objcopy $keep "$tmp/target.o" "$tmp/target_hidden.o"

rm -f "$out"
ar rcs "$out" "$tmp/target_hidden.o"