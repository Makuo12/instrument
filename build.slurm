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

# Trap-mode AFL++ with de-instrumentation.
# Builds two oracles from the same whole-program bitcode:
#   forkserver.oracle  - rename pass only, fork-server harness
#   persistent.oracle  - rename + global (__cls_glob) passes, persistent harness
#                        with the closure runtime (global/filer/mem_track)
# $wrap is the patched AFL++ checkout; the run script copies $wrap/output.

# -o pipefail: a failing command in a pipe (e.g. cmake ... | cat) fails the script.
# Not using -u because Lmod's `module load` references unset variables.
set -eo pipefail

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
    wrap=$(pwd)                           # run from the AFL++ checkout
    if command -v llvm-config-20 >/dev/null 2>&1; then
        LLVM_CONFIG=llvm-config-20
    else
        LLVM_CONFIG=llvm-config
    fi
fi

# Image base for the non-PIE link. The trap handler aborts on addresses
# below 0x400000, so this must be at least that.
: "${BASE_ADDRESS:=0x400000}"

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

    COVERAGE_FLAGS="-I $wrap/include -fno-pie"
    EXTRA_ARGS=()

    case "$(uname -s)" in
    Darwin) ;;
    Linux)  EXTRA_ARGS=(-DCMAKE_EXE_LINKER_FLAGS="-no-pie"
                        -DCMAKE_SHARED_LINKER_FLAGS="-no-pie") ;;
    *) echo "Unknown OS: $(uname -s)"; exit 1 ;;
    esac

    cmake -S "$SRC" -B "$BUILD" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER=wllvm \
        -DCMAKE_CXX_COMPILER=wllvm++ \
        -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
        -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" \
        -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" \
        "${EXTRA_ARGS[@]}"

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
# LLVM pass plugin                                                    #
# ------------------------------------------------------------------ #
echo "Building llvm passes in instrument"
cmake -B "$wrap/build" -S "$wrap" \
    -DLLVM_DIR="$LIB_PATH/cmake/llvm" \
    -DCMAKE_BUILD_TYPE=Release 2>&1 | cat
cmake --build "$wrap/build" -j"$(nproc)"

# ------------------------------------------------------------------ #
# Harness bitcode. The de-instrumentation relink needs shared.bc plus #
# the matching harness .bc (forkserver.bc or persistent.bc).          #
# $wrap/include provides config.h (TRAP_VIRGIN_WORDS, SHM_ID, ...)    #
# so the harness agrees with afl-fuzz.                                #
# ------------------------------------------------------------------ #
echo "Building harness bitcode"
for f in shared forkserver persistent; do
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" \
        -c -emit-llvm "$wrap/wrapper/$f.c" -o "$OUT/$f.bc"
done

# ------------------------------------------------------------------ #
# Instrumentation and de-instrumentation tools                        #
# ------------------------------------------------------------------ #
echo "Building edge-only binary"
"$BIN_PATH/clang++" "$wrap/src/EdgeCount.cc" "$wrap/src/EdgeHandler.cc" \
    "$wrap/src/PCTable.cc" "$wrap/src/Instrumentation.cc" \
    -I "$wrap/include" -o "$OUT/edge" \
    $($LLVM_CONFIG --cxxflags --ldflags --libs core irreader analysis) \
    $($LLVM_CONFIG --system-libs) $PERF_FLAGS

echo "Building de-instrumentation tool"
"$BIN_PATH/clang++" "$wrap/src/DeIntrumentation.cc" \
    -I "$wrap/include" -o "$OUT/remove_edge" \
    $($LLVM_CONFIG --cxxflags --ldflags --libs core irreader analysis) \
    $($LLVM_CONFIG --system-libs) $PERF_FLAGS

# ------------------------------------------------------------------ #
# IR passes                                                           #
# ------------------------------------------------------------------ #
# "rename": RenameMainPass (main -> target_main). Used by both oracles.
"$BIN_PATH/opt" \
    -load-pass-plugin="$wrap/build/Untracer.so" \
    -passes="rename" \
    "$OUT/whole_program.bc" -o "$OUT/rename.bc"

# "global": CloneGlobalsPass (globals -> __cls_glob). Persistent mode only.
"$BIN_PATH/opt" \
    -load-pass-plugin="$wrap/build/Untracer.so" \
    -passes="global" \
    "$OUT/rename.bc" -o "$OUT/global.bc"

echo "Disassembling bitcode to LLVM IR"
"$BIN_PATH/llvm-dis" "$OUT/rename.bc" -o "$OUT/rename.ll"   # fork server
"$BIN_PATH/llvm-dis" "$OUT/global.bc" -o "$OUT/global.ll"   # persistent

# ------------------------------------------------------------------ #
# Closure runtime (persistent mode only). Compiled with optimization  #
# because the final link uses -disable-llvm-passes. The objects stay  #
# in output/: de-instrumentation relinks with them (DE_LINK_EXTRA).   #
# ------------------------------------------------------------------ #
echo "Building closure runtime"
for f in global filer mem_track; do
    "$BIN_PATH/clang" -O2 -funroll-loops -I "$wrap/include" \
        -c "$wrap/wrapper/$f.c" -o "$OUT/$f.o"
done
RUNTIME=("$OUT/global.o" "$OUT/filer.o" "$OUT/mem_track.o")

# ------------------------------------------------------------------ #
# Insert traps                                                        #
# ------------------------------------------------------------------ #
echo "Instrumenting"
"$OUT/edge" "$OUT/rename.ll" "$OUT/main.forkserver.ll"
"$OUT/edge" "$OUT/global.ll" "$OUT/main.persistent.ll"

# Must be identical to DE_LINK_EXTRA's flags in the run script.
WRAP_FLAGS=(
    -Wl,--wrap=fopen -Wl,--wrap=fopen64 -Wl,--wrap=freopen -Wl,--wrap=fdopen
    -Wl,--wrap=tmpfile -Wl,--wrap=popen -Wl,--wrap=fclose -Wl,--wrap=pclose
    -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free
    -Wl,--wrap=reallocarray -Wl,--wrap=memalign -Wl,--wrap=aligned_alloc
    -Wl,--wrap=posix_memalign -Wl,--wrap=valloc -Wl,--wrap=pvalloc
    -Wl,--wrap=strdup -Wl,--wrap=strndup -Wl,--wrap=getline -Wl,--wrap=getdelim
    -Wl,--wrap=exit -Wl,--wrap=_exit -Wl,--wrap=_Exit
)

# ------------------------------------------------------------------ #
# Final link. -disable-llvm-passes: only generate code from the       #
# already-instrumented IR. The de-instrumentation relink must use the #
# same flags.                                                         #
# ------------------------------------------------------------------ #
if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Unsupported OS: $(uname -s) (Linux only)"
    exit 1
fi

LINK_FLAGS=(-no-pie)
if [[ "${1:-}" = arc ]]; then
    LINK_FLAGS+=(-fuse-ld=bfd "-Wl,--image-base=$BASE_ADDRESS" -Wl,-z,noseparate-code)
fi

echo "Building forkserver.oracle"
# No closure runtime or --wrap: the fork server gets a fresh process per input.
"$BIN_PATH/clang++" $PERF_FLAGS -Xclang -disable-llvm-passes -I "$wrap/include" \
    "$OUT/main.forkserver.ll" "$OUT/shared.bc" "$OUT/forkserver.bc" \
    "${LINK_FLAGS[@]}" \
    -o "$OUT/forkserver.oracle"

echo "Building persistent.oracle"
"$BIN_PATH/clang++" $PERF_FLAGS -Xclang -disable-llvm-passes -I "$wrap/include" \
    "$OUT/main.persistent.ll" "$OUT/shared.bc" "$OUT/persistent.bc" "${RUNTIME[@]}" \
    "${WRAP_FLAGS[@]}" \
    "${LINK_FLAGS[@]}" \
    -o "$OUT/persistent.oracle"

# ------------------------------------------------------------------ #
# Sanity checks: fail the build now rather than at fuzzing time       #
# ------------------------------------------------------------------ #
if ! objdump -h "$OUT/persistent.oracle" | grep -q "__cls_glob"; then
    echo "ERROR: no __cls_glob section in persistent.oracle (globals pass did not run)" >&2
    exit 1
fi
if ! grep -qa "##SIG_AFL_PERSISTENT##" "$OUT/persistent.oracle"; then
    # Warning, not error: the current wrapper/persistent.c is still a fork
    # server. Turn this into an error once the persistent loop is written.
    echo "WARNING: persistent-mode marker missing in persistent.oracle" >&2
fi
for f in remove_edge forkserver.oracle persistent.oracle \
         main.forkserver.ll main.persistent.ll \
         shared.bc forkserver.bc persistent.bc \
         global.o filer.o mem_track.o; do
    [ -f "$OUT/$f" ] || { echo "ERROR: output/$f missing (needed for rebuilds)" >&2; exit 1; }
done

echo "Done with build"