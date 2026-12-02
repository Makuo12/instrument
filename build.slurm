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

# Fuzzbiosis build: the target (pdftotext) linked into afl-fuzz.
#
#   whole-program bitcode --[fuzzbiosis-redirect]--> fuzzbiosis.ll
#       (rename main, gather globals into __cls_glob, redirect libc calls)
#   fuzzbiosis.ll --[edge]--> fuzzbiosis.ll with traps
#   --[codegen only]--> fuzzbiosis_target.o
#   fuzzbiosis_target.o + fuzzbiosis.o (harness, trap runtime)
#                       + track.o (closure runtime) --> libtarget.a
#   libtarget.a --[make afl-fuzz in the patched AFL++]--> afl-fuzz
#
# $wrap is the instrumentation dir (passes, wrapper/, src/, targets/,
# fuzzbiosis-archive.sh); $AFLPP is the patched AFL++ checkout, by default the sibling
# $wrap/../AFLplusplus (the run scripts expect it there too).
# The run scripts copy $wrap/output: de-instrumentation rebuilds from it.
#
# Usage: sbatch build.slurm arc      (local: ./build.slurm, from $wrap)
#   SUT=rerun        also rebuild xpdf and extract its bitcode first
#   TARGET_LIBS=...  libraries pdftotext needs (default -lstdc++)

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

# The patched AFL++ checkout: afl-fuzz and its GNUmakefile.
AFLPP="${AFLPP:-$wrap/../AFLplusplus}"
AFLPP="$(cd "$AFLPP" 2>/dev/null && pwd)" \
    || { echo "ERROR: patched AFL++ checkout not found (set AFLPP)" >&2; exit 1; }
for f in GNUmakefile src/afl-inproc.c src/afl-fuzz-restart.c; do
    [ -e "$AFLPP/$f" ] || { echo "ERROR: $AFLPP/$f missing" >&2; exit 1; }
done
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

PERF_FLAGS="-O3 -funroll-loops -DNDEBUG -fno-stack-protector -fomit-frame-pointer -fno-semantic-interposition -fvisibility=hidden"

LIB_PATH="$($LLVM_CONFIG --libdir)"
BIN_PATH="$($LLVM_CONFIG --bindir)"
export LLVM_COMPILER=clang

OUT="$wrap/output"
TARGET_BC="$wrap/targets/xpdf-4.06_2/build/xpdf/whole_program.bc"

# ------------------------------------------------------------------ #
# Optional: rebuild the target and extract its whole-program bitcode  #
# ------------------------------------------------------------------ #
if [[ "${SUT:-}" = "rerun" ]]; then
    echo "Building xpdf with custom coverage tracer..."
    SRC="$wrap/targets/xpdf-4.06_2"
    BUILD="$SRC/build"

    rm -rf "$BUILD"

    # -fno-common: every global gets a real definition, so the redirect pass
    # can place it in __cls_glob and the state reset restores it.
    COVERAGE_FLAGS="-I $wrap/include -fno-pie -fno-common"

    cmake -S "$SRC" -B "$BUILD" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER=wllvm \
        -DCMAKE_CXX_COMPILER=wllvm++ \
        -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
        -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" \
        -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
        -DCMAKE_EXE_LINKER_FLAGS="-no-pie" \
        -DCMAKE_SHARED_LINKER_FLAGS="-no-pie"

    cmake --build "$BUILD" -j"$(nproc)"

    echo "Extract whole-program bitcode from the final binary"
    extract-bc "$BUILD/xpdf/pdftotext" -o "$TARGET_BC"
fi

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
# Harness + trap runtime -> fuzzbiosis.o. Built WITHOUT the redirect  #
# pass. $wrap/include provides config.h (TRAP_VIRGIN_WORDS, SHM_ID,   #
# ...), which must match AFL++'s so the maps agree.                   #
# ------------------------------------------------------------------ #
echo "Building harness and trap runtime"
for f in fuzzbiosis_shared fuzzbiosis_harness; do
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" \
        -c "$wrap/wrapper/$f.c" -o "$OUT/$f.o"
done

"$BIN_PATH/clang++" -r -o "$OUT/fuzzbiosis.o" "$OUT/fuzzbiosis_harness.o" "$OUT/fuzzbiosis_shared.o"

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
# IR pass: fuzzbiosis-redirect renames main -> target_main, gathers   #
# the target's globals into __cls_glob, and redirects libc/C++ calls  #
# (malloc, fopen, exit, operator new, ...) to the closure runtime.    #
# Applied to the stored IR: the codegen below (and every rebuild)     #
# uses -disable-llvm-passes, which also skips pass plugins.           #
# ------------------------------------------------------------------ #
"$BIN_PATH/opt" \
    -load-pass-plugin="$wrap/build/Fuzzbiosis.so" \
    -passes="fuzzbiosis-redirect" \
    "$OUT/whole_program.bc" -o "$OUT/fuzzbiosis.bc"

echo "Disassembling bitcode to LLVM IR"
"$BIN_PATH/llvm-dis" "$OUT/fuzzbiosis.bc" -o "$OUT/fuzzbiosis.ll"

# ------------------------------------------------------------------ #
# Closure runtime -> track.o. Built WITHOUT the redirect pass, with   #
# optimization (the codegen of the target uses -disable-llvm-passes). #
# The objects stay in output/: rebuilds bundle them (DE_LINK_EXTRA).  #
# ------------------------------------------------------------------ #
echo "Building closure runtime"
for f in global filer mem_track mmap log; do
    if [[ $f = "mem_track" ]]; then
        "$BIN_PATH/clang++" -O2 -funroll-loops -I "$wrap/include" \
            -c "$wrap/track/fuzzbiosis_$f.cpp" -o "$OUT/fuzzbiosis_cpp_$f.o"
    fi
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" \
        -c "$wrap/track/fuzzbiosis_$f.c" -o "$OUT/fuzzbiosis_$f.o"
done

RUNTIME=("$OUT/fuzzbiosis_global.o" "$OUT/fuzzbiosis_filer.o" "$OUT/fuzzbiosis_log.o" "$OUT/fuzzbiosis_mem_track.o" "$OUT/fuzzbiosis_mmap.o" "$OUT/fuzzbiosis_cpp_mem_track.o")
"$BIN_PATH/clang" -r -o "$OUT/track.o" "${RUNTIME[@]}"

# ------------------------------------------------------------------ #
# Insert traps (after the redirect pass, so no probe state is swept   #
# into the __cls_glob snapshot region)                                #
# ------------------------------------------------------------------ #
echo "Instrumenting"
"$OUT/edge" "$OUT/fuzzbiosis.ll" "$OUT/fuzzbiosis.ll"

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
make -C "$AFLPP" afl-fuzz NO_PYTHON=1 NO_NYX=1 \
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

echo "Done: $AFLPP/afl-fuzz with the target linked in; rebuild inputs in $OUT"
