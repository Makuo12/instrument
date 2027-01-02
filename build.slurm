#!/bin/bash
#SBATCH --job-name=harness
#SBATCH --partition=normal_q
#SBATCH --account=fuzzing
#SBATCH --constraint=amd
#SBATCH --time=01:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem-per-cpu=4G
#SBATCH --output=./logs/build-%j.log
#SBATCH --error=./logs/build-%j.log

# Builds the targets for the nine fuzzer variants, all from one
# whole-program bitcode ($TARGET_BC, default pdftotext). Coverage levels of
# the trap probes (src/Instrumentation.cc, "edge -c <level>"):
#   block   basic blocks
#   edge    blocks + edges
#   all     blocks + edges + hit counts (loop buckets)
#
#   Variant                                        Built here           afl-fuzz
#   1  CGT blocks, fork server                     ipc_forkserver_block  fuzzer
#   2  CGT blocks w/ de-instr, fork server         ipc_forkserver_block  fuzzer
#   3  CGT blocks+edges, fork server               ipc_forkserver_edge   fuzzer
#   4  CGT blocks+edges w/ de-instr, fork server   ipc_forkserver_edge   fuzzer
#   5  CGT blocks+edges+hits, fork server          ipc_forkserver_all    fuzzer
#   6  CGT blocks+edges+hits w/ de-instr, fsrv     ipc_forkserver_all    fuzzer
#   7  re-entrant (persistent fork server, IPC)    ipc_persisent         fuzzer
#   8  re-entrant in a single process              (in afl-fuzz)         fuzzbiosis
#   9  Fuzzbiosis                                  (in afl-fuzz)         fuzzbiosis
#
# With and without de-instrumentation use the SAME binary: de-instrumentation
# is switched on at run time by the settings in <target>.deinstr.env (the
# run script sources it, or leaves it out). Likewise 8 and 9 are the same
# afl-fuzz; 8 runs it without the de-instrumentation settings.
#
#   1-6  bitcode --[fuzzbiosis-rename]--> --[edge -c LEVEL]--> + shared.bc
#                + forkserver.bc --> ipc_forkserver_LEVEL.elf
#        Fresh process per input: only main is renamed, no state reset.
#   7    bitcode --[fuzzbiosis-redirect]--> --[edge -c REENTRANT_COV]-->
#                + shared.bc + persistent.bc + track.o --> ipc_persisent.elf
#   8,9  bitcode --[fuzzbiosis-redirect]--> --[edge -c REENTRANT_COV]-->
#                fuzzbiosis_target.o + fuzzbiosis.o + track.o --> libtarget.a
#                --[make in patched AFL++]--> afl-fuzz with the target in it
#   7-9 keep the state tracking (heap, C++ heap, mappings, files, globals,
#   exit) and share one redirected, instrumented IR, so they differ only in
#   IPC (7 vs 8) and de-instrumentation (8 vs 9). 1-7 use the fork-based trap
#   runtime (wrapper/shared.c), 8-9 the in-process one
#   (wrapper/fuzzbiosis_shared.c).
#
# Two different afl-fuzz binaries, from two branches of the patched AFL++:
#   $AFLPP      branch $FB_BRANCH (fuzzbiosis): afl-fuzz with the target
#               linked in, for (3). Default $wrap/../AFLplusplus (the run
#               scripts expect it there).
#   $AFLPP_IPC  branch $IPC_BRANCH (fuzzer): a plain afl-fuzz that drives
#               (1) and (2) over the fork-server pipes. Default
#               $wrap/../AFLplusplus-fuzzer, created as a git worktree of
#               $AFLPP if missing (or point it at a separate clone).
# Separate directories, not one checkout switched between branches: the
# Fuzzbiosis afl-fuzz relinks itself during fuzzing from $AFLPP/src/fb-*.o,
# so $AFLPP must stay on $FB_BRANCH, with its objects, while campaigns run.
#
# $wrap is the instrumentation dir (passes, wrapper/, src/, targets/,
# fuzzbiosis-archive.sh).
# The run scripts copy $wrap/output: de-instrumentation rebuilds from it.
#
# Usage: sbatch build.slurm arc      (local: ./build.slurm, from $wrap)
#   TARGET_BC=...    whole-program bitcode of the target, from extract-bc
#                    (default: pdftotext's, in targets/xpdf-4.06_2)
#   SUT=rerun        also rebuild xpdf and extract its bitcode first
#                    (pdftotext only: not together with TARGET_BC)
#   TARGET_LIBS=...  libraries the target needs (default -lstdc++)
#   AFLPP=, AFLPP_IPC=, FB_BRANCH=, IPC_BRANCH=   see above
#   FSRV_COVS="block edge all"   coverage levels for the fork-server targets
#   REENTRANT_COV=all            coverage level for 7, 8 and 9

# -o pipefail: a failing command in a pipe (e.g. cmake ... | cat) fails the script.
# Not using -u because Lmod's `module load` references unset variables.
set -eo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Unsupported OS: $(uname -s) (Linux only)" >&2
    exit 1
fi

if [ "${1:-}" = "arc" ]; then
    module load LLVM/20.1.8-GCCcore-14.3.0
    module load CMake/3.31.8-GCCcore-14.3.0
    module load GCCcore/14.3.0
    pip install --user wllvm
    export PATH="$HOME/.local/bin:$PATH"
    wrap="$HOME/instrument"
    LLVM_CONFIG=llvm-config
else
    # Local: pin everything to LLVM 20 so the pass plugin, opt and clang agree.
    export LLVM_CC_NAME=clang-20
    export LLVM_CXX_NAME=clang++-20
    wrap=$(pwd)                           # run from the instrumentation dir
    if command -v llvm-config-20 >/dev/null 2>&1; then
        LLVM_CONFIG=llvm-config-20
    else
        LLVM_CONFIG=llvm-config
    fi
fi

chmod +x $wrap/fuzzbiosis-archive.sh

# ------------------------------------------------------------------ #
# The two AFL++ checkouts, each on its branch. Done first, so a wrong #
# branch or a dirty tree fails the job before the long build steps.  #
# ------------------------------------------------------------------ #
: "${FB_BRANCH:=fuzzbiosis}"
: "${IPC_BRANCH:=fuzzer}"

AFLPP="${AFLPP:-$wrap/../AFLplusplus}"
AFLPP="$(cd "$AFLPP" 2>/dev/null && pwd)" \
    || { echo "ERROR: patched AFL++ checkout not found (set AFLPP)" >&2; exit 1; }
AFLPP_IPC="${AFLPP_IPC:-$(dirname "$AFLPP")/AFLplusplus-fuzzer}"

# Put checkout $1 on branch $2. Refuses if tracked files are modified:
# git checkout would otherwise carry the edits over to the other branch
# without a word. Untracked build outputs (*.o, afl-fuzz) do not count.
checkout_branch() {
    local dir=$1 branch=$2
    if [ -n "$(git -C "$dir" status --porcelain --untracked-files=no)" ]; then
        echo "ERROR: $dir has uncommitted changes; commit or stash them before" \
             "switching to $branch" >&2
        git -C "$dir" status --short --untracked-files=no >&2
        exit 1
    fi
    git -C "$dir" checkout --quiet "$branch" \
        || { echo "ERROR: cannot check out branch $branch in $dir" >&2; exit 1; }
    [ "$(git -C "$dir" rev-parse --abbrev-ref HEAD)" = "$branch" ] \
        || { echo "ERROR: $dir is not on $branch after checkout" >&2; exit 1; }
    echo "$dir: $branch @ $(git -C "$dir" rev-parse --short HEAD)"
}

checkout_branch "$AFLPP" "$FB_BRANCH"

if [ ! -e "$AFLPP_IPC" ]; then
    echo "Creating $AFLPP_IPC as a worktree of $AFLPP ($IPC_BRANCH)"
    git -C "$AFLPP" worktree add "$AFLPP_IPC" "$IPC_BRANCH" \
        || { echo "ERROR: cannot create a worktree for $IPC_BRANCH (set AFLPP_IPC)" >&2; exit 1; }
fi
AFLPP_IPC="$(cd "$AFLPP_IPC" && pwd)"
[ "$AFLPP_IPC" != "$AFLPP" ] \
    || { echo "ERROR: AFLPP and AFLPP_IPC must be different directories" >&2; exit 1; }
checkout_branch "$AFLPP_IPC" "$IPC_BRANCH"

for f in GNUmakefile src/afl-inproc.c src/afl-fuzz-restart.c; do
    [ -e "$AFLPP/$f" ] || { echo "ERROR: $AFLPP/$f missing (is $FB_BRANCH the Fuzzbiosis branch?)" >&2; exit 1; }
done
[ -e "$AFLPP_IPC/GNUmakefile" ] \
    || { echo "ERROR: $AFLPP_IPC/GNUmakefile missing" >&2; exit 1; }
# The archive tool lives in the instrumentation dir.
[ -x "$wrap/fuzzbiosis-archive.sh" ] \
    || { echo "ERROR: $wrap/fuzzbiosis-archive.sh missing or not executable" >&2; exit 1; }

# Image base for the non-PIE link. The trap handler aborts on addresses
# below 0x400000, so this must be at least that.
: "${BASE_ADDRESS:=0x400000}"

# Libraries the target needs at the afl-fuzz link. extract-bc gives
# pdftotext's own code, not the libraries CMake linked it with: copy any
# -l... from $BUILD/xpdf/CMakeFiles/pdftotext.dir/link.txt into this
# (e.g. TARGET_LIBS="-lstdc++ -lpthread -lz").
: "${TARGET_LIBS:=-lstdc++}"

# Coverage levels (see the header).
: "${FSRV_COVS:=block edge all}"
: "${REENTRANT_COV:=all}"
for lvl in $FSRV_COVS $REENTRANT_COV; do
    case "$lvl" in
        block|edge|all) ;;
        *) echo "ERROR: unknown coverage level '$lvl' (block, edge or all)" >&2; exit 1 ;;
    esac
done

PERF_FLAGS="-O3 -funroll-loops -DNDEBUG -fno-stack-protector -fomit-frame-pointer -fno-semantic-interposition -fvisibility=hidden"

LIB_PATH="$($LLVM_CONFIG --libdir)"
BIN_PATH="$($LLVM_CONFIG --bindir)"
export LLVM_COMPILER=clang

OUT="$wrap/output"

# The target: any whole-program bitcode, or pdftotext's by default.
if [ -n "${TARGET_BC:-}" ]; then
    # SUT=rerun writes pdftotext's bitcode to $TARGET_BC: it would overwrite
    # the given target.
    if [ "${SUT:-}" = "rerun" ]; then
        echo "ERROR: SUT=rerun rebuilds pdftotext; do not combine it with TARGET_BC" >&2
        exit 1
    fi
    [ -f "$TARGET_BC" ] \
        || { echo "ERROR: TARGET_BC=$TARGET_BC not found" >&2; exit 1; }
    TARGET_BC="$(cd "$(dirname "$TARGET_BC")" && pwd)/$(basename "$TARGET_BC")"
    # First bytes of LLVM bitcode: raw, or with the wrapper header. Catches
    # passing the program itself instead of the .bc extract-bc made from it.
    case "$(head -c 4 "$TARGET_BC" | od -An -tx1 | tr -d ' \n')" in
        4243c0de|dec0170b) ;;
        *) echo "ERROR: $TARGET_BC is not LLVM bitcode (pass extract-bc's .bc output)" >&2; exit 1 ;;
    esac
    # $OUT is wiped below, before the bitcode is copied into it.
    case "$TARGET_BC" in
        "$OUT"/*) echo "ERROR: TARGET_BC must not be inside $OUT (it is wiped)" >&2; exit 1 ;;
    esac
else
    TARGET_BC="$wrap/targets/xpdf-4.06_2/build/xpdf/whole_program.bc"
fi
echo "Target bitcode: $TARGET_BC"

# # ------------------------------------------------------------------ #
# # Optional: rebuild the target and extract its whole-program bitcode  #
# # ------------------------------------------------------------------ #
# if [[ "${SUT:-}" = "rerun" ]]; then
#     echo "Building xpdf with custom coverage tracer..."
#     SRC="$wrap/targets/xpdf-4.06_2"
#     BUILD="$SRC/build"

#     rm -rf "$BUILD"

#     # -fno-common: every global gets a real definition, so the redirect pass
#     # can place it in __cls_glob and the state reset restores it.
#     COVERAGE_FLAGS="-I $wrap/include -fno-pie -fno-common"

#     cmake -S "$SRC" -B "$BUILD" \
#         -DCMAKE_BUILD_TYPE=Release \
#         -DCMAKE_C_COMPILER=wllvm \
#         -DCMAKE_CXX_COMPILER=wllvm++ \
#         -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
#         -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" \
#         -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
#         -DCMAKE_EXE_LINKER_FLAGS="-no-pie" \
#         -DCMAKE_SHARED_LINKER_FLAGS="-no-pie"

#     cmake --build "$BUILD" -j"$(nproc)"

#     echo "Extract whole-program bitcode from the final binary"
#     extract-bc "$BUILD/xpdf/pdftotext" -o "$TARGET_BC"
# fi

if [ ! -f "$TARGET_BC" ]; then
    echo "ERROR: $TARGET_BC not found; run with SUT=rerun to build the target" >&2
    exit 1
fi

# ------------------------------------------------------------------ #
# Fresh output dir (the only place output/ is wiped)                  #
# ------------------------------------------------------------------ #
rm -rf "$wrap/build" "$OUT"
mkdir -p "$OUT"
cp "$TARGET_BC" "$OUT/whole_program.bc"

# ------------------------------------------------------------------ #
# LLVM pass plugin (fuzzbiosis-redirect)                              #
# ------------------------------------------------------------------ #
echo "Building llvm passes in instrument"
cmake -B "$wrap/build" -S "$wrap" \
    -DLLVM_DIR="$LIB_PATH/cmake/llvm" \
    -DCMAKE_BUILD_TYPE=Release 2>&1 | cat
cmake --build "$wrap/build" -j"$(nproc)"

# ------------------------------------------------------------------ #
# Instrumentation and de-instrumentation tools                        #
# ------------------------------------------------------------------ #
echo "Building edge-only binary"
"$BIN_PATH/clang++" "$wrap/src/EdgeCount.cc" "$wrap/src/EdgeHandler.cc" \
    "$wrap/src/Instrumentation.cc" \
    -I "$wrap/include" -o "$OUT/edge" \
    $($LLVM_CONFIG --cxxflags --ldflags --libs core irreader analysis) \
    $($LLVM_CONFIG --system-libs) $PERF_FLAGS

echo "Building de-instrumentation tool"
"$BIN_PATH/clang++" "$wrap/src/DeIntrumentation.cc" \
    -I "$wrap/include" -o "$OUT/remove_edge" \
    $($LLVM_CONFIG --cxxflags --ldflags --libs core irreader analysis) \
    $($LLVM_CONFIG --system-libs) $PERF_FLAGS

# ------------------------------------------------------------------ #
# IR passes. fuzzbiosis-rename only renames main -> target_main.     #
# fuzzbiosis-redirect renames main -> target_main, gathers            #
# the target's globals into __cls_glob, and redirects libc/C++ calls  #
# (malloc, fopen, exit, signal, ...) to the closure runtime.          #
# Applied to the stored IR: the codegen below (and every rebuild)     #
# uses -disable-llvm-passes, which also skips pass plugins.           #
# ------------------------------------------------------------------ #
# 1-6 fork server: rename main only (one IR, instrumented per level below).
# 7-9 re-entrant: the full redirect; they need the same IR, so run it once
# and copy.
"$BIN_PATH/opt" \
    -load-pass-plugin="$wrap/build/Fuzzbiosis.so" \
    -passes="fuzzbiosis-redirect" \
    "$OUT/whole_program.bc" -o "$OUT/fuzzbiosis.bc"
cp "$OUT/fuzzbiosis.bc" "$OUT/ipc_persisent.bc"
"$BIN_PATH/opt" \
    -load-pass-plugin="$wrap/build/Fuzzbiosis.so" \
    -passes="fuzzbiosis-rename" \
    "$OUT/whole_program.bc" -o "$OUT/ipc_forkserver.bc"

echo "Disassembling bitcode to LLVM IR"
"$BIN_PATH/llvm-dis" "$OUT/fuzzbiosis.bc" -o "$OUT/fuzzbiosis.ll"
"$BIN_PATH/llvm-dis" "$OUT/ipc_persisent.bc" -o "$OUT/ipc_persisent.ll"
"$BIN_PATH/llvm-dis" "$OUT/ipc_forkserver.bc" -o "$OUT/ipc_forkserver.ll"

# The redirect must have caught every call: a leftover declaration of one of
# these means the target would bypass the reset (or, for exit, end the
# process: in-process that is afl-fuzz itself; or, for signal, replace
# afl-fuzz's handlers).
if grep -E '^declare .*@(malloc|calloc|realloc|free|exit|_exit|_Exit|fopen|_Znwm|_ZdlPv|mmap|sigaction|signal|__sysv_signal)\(' \
        "$OUT/fuzzbiosis.ll"; then
    echo "ERROR: fuzzbiosis.ll still declares the libc functions above (redirect pass not applied?)" >&2
    exit 1
fi
grep -q '^define .*@target_main(' "$OUT/ipc_forkserver.ll" \
    || { echo "ERROR: ipc_forkserver.ll has no target_main (rename pass not applied?)" >&2; exit 1; }

# ------------------------------------------------------------------ #
# Closure runtime -> track.o. Built WITHOUT the redirect pass, with   #
# optimization (the codegen of the target uses -disable-llvm-passes). #
# The objects stay in output/: rebuilds bundle them (DE_LINK_EXTRA).  #
# ------------------------------------------------------------------ #
echo "Building closure runtime"
for f in global filer mem_track mmap signal log; do
    if [[ $f = "mem_track" ]]; then
        "$BIN_PATH/clang++" -O2 -funroll-loops -I "$wrap/include" \
            -c "$wrap/track/fuzzbiosis_$f.cpp" -o "$OUT/fuzzbiosis_cpp_$f.o"
    fi
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" \
        -c "$wrap/track/fuzzbiosis_$f.c" -o "$OUT/fuzzbiosis_$f.o"
done

RUNTIME=("$OUT/fuzzbiosis_global.o" "$OUT/fuzzbiosis_filer.o" "$OUT/fuzzbiosis_log.o" "$OUT/fuzzbiosis_mem_track.o" "$OUT/fuzzbiosis_mmap.o" "$OUT/fuzzbiosis_signal.o" "$OUT/fuzzbiosis_cpp_mem_track.o")
"$BIN_PATH/clang" -r -o "$OUT/track.o" "${RUNTIME[@]}"

# ------------------------------------------------------------------ #
# Insert traps (after the redirect pass, so no probe state is swept   #
# into the __cls_glob snapshot region)                                #
# ------------------------------------------------------------------ #
echo "Instrumenting (7-9: $REENTRANT_COV; fork server: $FSRV_COVS)"
instrument() { # level in.ll out.ll   (edge.log: the probe counts, read below)
    "$OUT/edge" -c "$1" "$2" "$3" 2>&1 | tee -a "$OUT/edge.log"
}
: > "$OUT/edge.log"
instrument "$REENTRANT_COV" "$OUT/fuzzbiosis.ll" "$OUT/fuzzbiosis.ll"
instrument "$REENTRANT_COV" "$OUT/ipc_persisent.ll" "$OUT/ipc_persisent.ll"
for lvl in $FSRV_COVS; do
    instrument "$lvl" "$OUT/ipc_forkserver.ll" "$OUT/ipc_forkserver_$lvl.ll"
done
# Only the instrumented copies are used from here on; keeping the
# uninstrumented one around would invite linking it by mistake.
rm -f "$OUT/ipc_forkserver.ll"

# ------------------------------------------------------------------ #
# Trap map size: one u32 per probe id (0 .. count-1). 1 << 16, or the #
# next power of two that holds this target's largest probe count. The #
# harness and both afl-fuzz builds below are compiled with the same   #
# value, so it overrides the default in their config.h.               #
# ------------------------------------------------------------------ #
PROBES="$(awk '/^meta_id count /{ if ($3 + 0 > max) max = $3 + 0 } END { print max + 0 }' "$OUT/edge.log")"
[ "$PROBES" -gt 0 ] \
    || { echo "ERROR: no probe count in $OUT/edge.log (nothing instrumented?)" >&2; exit 1; }
TRAP_WORDS=65536   # 1 << 16
while [ "$TRAP_WORDS" -lt "$PROBES" ]; do TRAP_WORDS=$((TRAP_WORDS * 2)); done
TRAP_DEF="-DTRAP_VIRGIN_WORDS=$TRAP_WORDS"
echo "Trap map: $TRAP_WORDS entries for $PROBES probes"

# AFL_MAP_SIZE for the run scripts (variants 8-9). afl-fuzz stops when its
# coverage count passes it. That count adds up loop buckets too, so it can
# be higher than the number of probes: leave room.
if [ "$TRAP_WORDS" -gt 65536 ]; then
    echo $((TRAP_WORDS * 4)) > "$OUT/afl_map_size"
else
    echo "$TRAP_WORDS" > "$OUT/afl_map_size"
fi

# ------------------------------------------------------------------ #
# Harness + trap runtime -> fuzzbiosis.o. Built WITHOUT the redirect  #
# pass. $wrap/include provides config.h (SHM_ID, ...), which must     #
# match AFL++'s. Built after the instrumentation, with its map size.  #
# ------------------------------------------------------------------ #
echo "Building harness and trap runtime"
for f in fuzzbiosis_shared fuzzbiosis_harness; do
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" "$TRAP_DEF" \
        -c "$wrap/wrapper/$f.c" -o "$OUT/$f.o"
done

echo "Building harness bitcode for normal fuzzers that are not fuzzbiosis"
for f in shared forkserver persistent; do
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" "$TRAP_DEF" \
        -c -emit-llvm "$wrap/wrapper/$f.c" -o "$OUT/$f.bc"
done

"$BIN_PATH/clang++" -r -o "$OUT/fuzzbiosis.o" "$OUT/fuzzbiosis_harness.o" "$OUT/fuzzbiosis_shared.o"

# ------------------------------------------------------------------ #
# Target object: code generation only. Must match stage 2 of the      #
# de-instrumentation rebuild (afl-fuzz-deinstr.c), which uses exactly #
# PERF_FLAGS + -Xclang -disable-llvm-passes.                          #
# ------------------------------------------------------------------ #
echo "Compiling the instrumented IR"
"$BIN_PATH/clang++" $PERF_FLAGS -Xclang -disable-llvm-passes \
    -c "$OUT/fuzzbiosis.ll" -o "$OUT/fuzzbiosis_target.o"

# ------------------------------------------------------------------ #
# Archive: target + harness/trap runtime + closure runtime, one       #
# object, every symbol hidden except the entry points.                #
# ------------------------------------------------------------------ #
echo "Building libtarget.a"
"$wrap/fuzzbiosis-archive.sh" -o "$OUT/libtarget.a" \
    "$OUT/fuzzbiosis_target.o" "$OUT/fuzzbiosis.o" "$OUT/track.o"


# ------------------------------------------------------------------ #
# afl-fuzz with the target linked in. The non-PIE / image-base flags  #
# belong to afl-fuzz's link now (the target lives inside it); make    #
# also writes them into afl-fuzz-relink.sh for every rebuild.         #
#                                                                     #
# Clean first: -flto object files only link with the same GCC that    #
# created them (GCC 11 objects + GCC 14 link = error), and make would #
# keep an old afl-fuzz when only the link flags changed.              #
#                                                                     #
# CC is a full path: afl-fuzz-relink.sh records it, so every          #
# de-instrumentation relink during fuzzing uses this exact GCC,       #
# whatever the fuzzing job's PATH is.                                 #
#                                                                     #
# Do not rebuild in $AFLPP while campaigns run: their relinks use the #
# objects in $AFLPP/src/fb-*.o.                                       #
# ------------------------------------------------------------------ #
LINK_FLAGS=(-no-pie)
if [[ "${1:-}" = arc ]]; then
    LINK_FLAGS+=(-fuse-ld=bfd "-Wl,--image-base=$BASE_ADDRESS" -Wl,-z,noseparate-code)
fi

echo "Building afl-fuzz (Fuzzbiosis: target linked in) in $AFLPP"
rm -f "$AFLPP"/src/*.o "$AFLPP/afl-fuzz" "$AFLPP/afl-fuzz-relink.sh"
CFLAGS="${CFLAGS:--O2} $TRAP_DEF" make -C "$AFLPP" afl-fuzz NO_PYTHON=1 NO_NYX=1 \
    CC="$(command -v gcc)" \
    TARGET_LIB="$OUT/libtarget.a" \
    FUZZBIOSIS_LDFLAGS="${LINK_FLAGS[*]}" \
    FUZZBIOSIS_LIBS="$TARGET_LIBS"

# Quick sanity check: the target is in, and the relink script exists.
# (grep reads all of nm's output: with -q it would stop early, nm would get
# SIGPIPE, and pipefail would turn that into a false failure.)
nm "$AFLPP/afl-fuzz" | grep " T LLVMFuzzerTestOneInput$" >/dev/null \
    || { echo "ERROR: LLVMFuzzerTestOneInput not linked into afl-fuzz" >&2; exit 1; }
[ -x "$AFLPP/afl-fuzz-relink.sh" ] \
    || { echo "ERROR: $AFLPP/afl-fuzz-relink.sh was not generated" >&2; exit 1; }

# ------------------------------------------------------------------ #
# afl-fuzz for (1) and (2): plain build of the $IPC_BRANCH branch.    #
# Clean first for the same reasons as above. Its config.h must agree  #
# with $wrap/include/config.h (SHM_ID, ...) like $AFLPP's does.       #
# ------------------------------------------------------------------ #
echo "Building afl-fuzz (fork server, $IPC_BRANCH) in $AFLPP_IPC"
rm -f "$AFLPP_IPC"/src/*.o "$AFLPP_IPC/afl-fuzz"
CFLAGS="${CFLAGS:--O2} $TRAP_DEF" make -C "$AFLPP_IPC" afl-fuzz NO_PYTHON=1 NO_NYX=1 CC="$(command -v gcc)"

[ -x "$AFLPP_IPC/afl-fuzz" ] \
    || { echo "ERROR: $AFLPP_IPC/afl-fuzz was not built" >&2; exit 1; }
if nm "$AFLPP_IPC/afl-fuzz" | grep " T LLVMFuzzerTestOneInput$" >/dev/null; then
    echo "ERROR: $AFLPP_IPC/afl-fuzz has a target linked in: wrong branch?" >&2
    exit 1
fi

# ------------------------------------------------------------------ #
# (7) Persistent fork server: redirected target + persistent harness  #
# + closure runtime (track.o resets heap, files, mappings, globals    #
# between the inputs a child runs). No --wrap: the redirect pass      #
# already sent the target's calls, exit() included, to the runtime.   #
# ------------------------------------------------------------------ #
echo "Building ipc_persisent"
# shellcheck disable=SC2086
"$BIN_PATH/clang++" $PERF_FLAGS -Xclang -disable-llvm-passes \
    "$OUT/ipc_persisent.ll" "$OUT/shared.bc" "$OUT/persistent.bc" "$OUT/track.o" \
    "${LINK_FLAGS[@]}" $TARGET_LIBS \
    -o "$OUT/ipc_persisent.elf"

# ------------------------------------------------------------------ #
# (1-6) Fork server, one per coverage level: rename-only target +     #
# fork-server harness. A fresh process per input, so no closure       #
# runtime: the target calls the real malloc/fopen/exit.               #
# ------------------------------------------------------------------ #
for lvl in $FSRV_COVS; do
    echo "Building ipc_forkserver_$lvl"
    # shellcheck disable=SC2086
    "$BIN_PATH/clang++" $PERF_FLAGS -Xclang -disable-llvm-passes \
        "$OUT/ipc_forkserver_$lvl.ll" "$OUT/shared.bc" "$OUT/forkserver.bc" \
        "${LINK_FLAGS[@]}" $TARGET_LIBS \
        -o "$OUT/ipc_forkserver_$lvl.elf"
done

# ------------------------------------------------------------------ #
# De-instrumentation settings for (1) and (2). afl-fuzz (fuzzer       #
# branch, afl-fuzz-deinstr.c) relinks the target during fuzzing with  #
# DE_CLANGXX + PERF_FLAGS + -disable-llvm-passes + DE_IR_FILE +       #
# DE_LINK_EXTRA + -no-pie [+ arc flags]: the same link as above, so   #
# write it down here instead of repeating it in the run scripts.      #
# $OUTPUT_HOME stays literal: the run script sets it to the           #
# campaign's own copy of output/ and then sources the file.           #
# ------------------------------------------------------------------ #
write_deinstr_env() { # name harness-files...
    local name=$1; shift
    local extra="" f
    for f in "$@"; do extra="$extra \$OUTPUT_HOME/$f"; done
    {
        echo "# Generated by build.slurm: de-instrumentation for $name.elf"
        echo "# Usage: export OUTPUT_HOME=<campaign copy of output>; source this"
        echo "export DE_IR_FILE='$name.ll'"
        echo "export DE_CLANGXX='$BIN_PATH/clang++'"
        echo "export DE_LINK_EXTRA=\"${extra# } $TARGET_LIBS\""
        if [[ "$BUILD_MODE" = arc ]]; then
            echo "export DE_EDGE_ARC=1"
            echo "export BASE_ADDRESS='$BASE_ADDRESS'"
        else
            echo "unset DE_EDGE_ARC"
        fi
    } > "$OUT/$name.deinstr.env"
}
BUILD_MODE="${1:-local}"
# 2, 4, 6: one settings file per fork-server level. 7 runs without
# de-instrumentation, so it gets none.
for lvl in $FSRV_COVS; do
    write_deinstr_env "ipc_forkserver_$lvl" shared.bc forkserver.bc
done

# (3) Fuzzbiosis (fuzzbiosis branch): a rebuild compiles the IR, re-runs
# the archive tool on it + DE_LINK_EXTRA (same inputs as libtarget.a
# above), then runs afl-fuzz-relink.sh, which carries the link flags and
# TARGET_LIBS, and re-executes afl-fuzz. The archive tool is copied into
# output/ so each campaign copy has it.
cp "$wrap/fuzzbiosis-archive.sh" "$OUT/fuzzbiosis-archive.sh"
{
    echo "# Generated by build.slurm: de-instrumentation for the Fuzzbiosis afl-fuzz"
    echo "# Usage: export OUTPUT_HOME=<campaign copy of output>; source this"
    echo "export DE_IR_FILE='fuzzbiosis.ll'"
    echo "export DE_CLANGXX='$BIN_PATH/clang++'"
    echo "export DE_LINK_EXTRA=\"\$OUTPUT_HOME/fuzzbiosis.o \$OUTPUT_HOME/track.o\""
    echo "export FUZZBIOSIS_ARCHIVE=\"\$OUTPUT_HOME/fuzzbiosis-archive.sh\""
    echo "export FUZZBIOSIS_RELINK='$AFLPP/afl-fuzz-relink.sh'"
    echo "export FUZZBIOSIS_CC='$BIN_PATH/clang'"
} > "$OUT/fuzzbiosis.deinstr.env"

# ------------------------------------------------------------------ #
# Sanity checks: fail the build now rather than at fuzzing time       #
# ------------------------------------------------------------------ #
# (objdump/grep -a read everything first: see the nm note above.)
for bin in "$OUT/ipc_persisent.elf" "$AFLPP/afl-fuzz"; do
    objdump -h "$bin" | grep "__cls_glob" >/dev/null \
        || { echo "ERROR: no __cls_glob section in $bin (globals pass did not run)" >&2; exit 1; }
done
grep -a "##SIG_AFL_PERSISTENT##" "$OUT/ipc_persisent.elf" >/dev/null \
    || { echo "ERROR: persistent-mode marker missing in ipc_persisent.elf" >&2; exit 1; }
for lvl in $FSRV_COVS; do
    elf="$OUT/ipc_forkserver_$lvl.elf"
    if objdump -h "$elf" | grep "__cls_glob" >/dev/null; then
        echo "ERROR: $elf has __cls_glob: it was built from redirected IR" >&2
        exit 1
    fi
    if grep -a "##SIG_AFL_PERSISTENT##" "$elf" >/dev/null; then
        echo "ERROR: $elf carries the persistent-mode marker" >&2
        exit 1
    fi
    # The trap table must not be empty: a level that instruments nothing
    # would fuzz blind (afl-fuzz reports "No instrumentation detected").
    objdump -h "$elf" | grep " __traps " >/dev/null \
        || { echo "ERROR: $elf has no __traps section (no probes inserted?)" >&2; exit 1; }
done

echo "Done (fork-server afl-fuzz: $AFLPP_IPC/afl-fuzz; Fuzzbiosis afl-fuzz: $AFLPP/afl-fuzz):"
n=1
for lvl in $FSRV_COVS; do
    echo "  ($n) $lvl, fork server:            $OUT/ipc_forkserver_$lvl.elf @@"
    echo "  ($((n + 1))) $lvl, fork server + de-instr: same, + source $OUT/ipc_forkserver_$lvl.deinstr.env"
    n=$((n + 2))
done
echo "  (7) re-entrant, IPC ($REENTRANT_COV):           $OUT/ipc_persisent.elf @@"
echo "  (8) re-entrant, single process:  $AFLPP/afl-fuzz, no de-instrumentation settings"
echo "  (9) Fuzzbiosis:                  $AFLPP/afl-fuzz + source $OUT/fuzzbiosis.deinstr.env"
