#!/bin/bash
# Run the fuzzers locally (no Slurm): the same fuzzers as fuzz_owl.slurm, plus
# two extra stock AFL++ variants.
#
#   Stock AFL++ (afl-clang-fast builds, $AFL_ROOT):
#     aflpp             pdftotext.stable (fork per input, trimming on)
#     aflpp_no          pdftotext.stable, trimming off (AFL_DISABLE_TRIM=1)
#     aflpp_persist     pdftotext.persist (persistent, __AFL_LOOP)
#   Trap targets, fork server ("fuzzer" branch, $AFLPP_IPC):
#     cgt_block         1  coverage-guided tracing, blocks
#     cgt_block_de      2  ... with de-instrumentation
#     cgt_edge          3  blocks+edges
#     cgt_edge_de       4  ... with de-instrumentation
#     cgt_all           5  blocks+edges+hit counts
#     cgt_all_de        6  ... with de-instrumentation
#     reentrant_ipc     7  persistent fork server + state reset (IPC)
#   Trap targets linked into afl-fuzz ("fuzzbiosis" branch, $AFLPP):
#     reentrant_inproc  8  single process, state reset, no de-instrumentation
#     fuzzbiosis        9  8 + de-instrumentation
#
# Usage: ./run_fuzz.sh [options] <fuzzer|group>...
#   groups: all, stock (3 stock), cgt (1-6), trap (1-9), inproc (8-9)
#   -r RUNS     runs of each selected fuzzer          (default 1)
#   -t SECONDS  fuzzing time per run                  (default 3600)
#   -c CORE     pin runs to cores CORE, CORE+STEP, ... (default: no pinning)
#   -s STEP     core step between runs                (default 1; use 4 for one run per L3 on EPYC)
#   -j ID       job id used in directory names        (default: date+time)
#   -n          dry run: print what would run, start nothing
#   -l          list the fuzzers and exit
#   -h          help
#
# Examples:
#   ./run_fuzz.sh fuzzbiosis                   # one Fuzzbiosis run, 1 hour
#   ./run_fuzz.sh -r 2 -t 900 aflpp cgt_edge_de fuzzbiosis
#   ./run_fuzz.sh -t 900 cgt                   # the six cgt variants
#   ./run_fuzz.sh -r 2 -c 1 -s 2 all           # 24 runs on cores 1,3,5,...
#
# Environment overrides:
#   WRAP      build dir with output/ from build.slurm/build.sh (default: current dir)
#   AFLPP     AFL++ checkout, "fuzzbiosis" branch        (default $WRAP/../AFLplusplus)
#   AFLPP_IPC AFL++ worktree, "fuzzer" branch            (default $WRAP/../AFLplusplus-fuzzer)
#   AFL_ROOT  stock AFL++ install (bin/, lib/afl)        (default $HOME/afl++)
#   STOCK     dir with pdftotext.stable/.persist         (default $WRAP/../afl_build)
#   FUZZBIOSIS_TARGET_ARGS  the target's arguments, @@ = input (default "@@ /dev/null")
#   SEEDS     seed directory                             (default $WRAP/testcases/pdf)
#   RESULTS   results root                               (default $WRAP/results)
#   TMPDIR    fuzzer output and per-run dirs             (default /tmp)
#   TMPFS     trap-handler record files                  (default /tmp)
#
# De-instrumentation settings come from output/<target>.deinstr.env (written
# by build.slurm), as on the cluster. For fuzzbiosis only, if that file is
# missing, the settings build.sh used are set here instead.

set -uo pipefail

# The target's arguments, the same for every fuzzer: @@ = the input file.
# Default: pdftotext's. Others: FUZZBIOSIS_TARGET_ARGS="@@" (jhead), ". @@" (jq).
# Read here, because run_one clears the variable along with the other settings.
TARGET_ARGS="${FUZZBIOSIS_TARGET_ARGS:-@@ /dev/null}"
read -r -a TARGET_ARGV <<<"$TARGET_ARGS"

STOCK_FUZZERS=(aflpp aflpp_no aflpp_persist)
CGT_FUZZERS=(cgt_block cgt_block_de cgt_edge cgt_edge_de cgt_all cgt_all_de)
IPC_FUZZERS=("${CGT_FUZZERS[@]}" reentrant_ipc)
INPROC_FUZZERS=(reentrant_inproc fuzzbiosis)
ALL_FUZZERS=("${STOCK_FUZZERS[@]}" "${IPC_FUZZERS[@]}" "${INPROC_FUZZERS[@]}")
PROGRAM="pdftotext"

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; }

RUNS=1
FUZZ_SECONDS=3600
FIRST_CORE=""
STEP=1
JOB="$(date +%Y%m%d_%H%M%S)"
DRY=0

while getopts "r:t:c:s:j:nlh" opt; do
    case "$opt" in
    r) RUNS="$OPTARG" ;;
    t) FUZZ_SECONDS="$OPTARG" ;;
    c) FIRST_CORE="$OPTARG" ;;
    s) STEP="$OPTARG" ;;
    j) JOB="$OPTARG" ;;
    n) DRY=1 ;;
    l) printf '%s\n' "${ALL_FUZZERS[@]}"; exit 0 ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
    esac
done
shift $(( OPTIND - 1 ))

for v in RUNS FUZZ_SECONDS STEP; do
    [[ "${!v}" =~ ^[1-9][0-9]*$ ]] || { echo "-${v,,}: must be a positive integer" >&2; exit 2; }
done
[ -z "$FIRST_CORE" ] || [[ "$FIRST_CORE" =~ ^[0-9]+$ ]] \
    || { echo "-c: must be a core number" >&2; exit 2; }

# ------------------------------------------------------------------ #
# Fuzzer kinds                                                       #
# ------------------------------------------------------------------ #
is_stock()  { case "$1" in aflpp|aflpp_no|aflpp_persist) return 0 ;; esac; return 1; }
is_ipc()    { case "$1" in cgt_*|reentrant_ipc) return 0 ;; esac; return 1; }
is_inproc() { case "$1" in reentrant_inproc|fuzzbiosis) return 0 ;; esac; return 1; }
is_de()     { case "$1" in *_de|fuzzbiosis) return 0 ;; esac; return 1; }

# Target name in output/ of a fork-server trap fuzzer (as in fuzz_owl.slurm).
ipc_elf() {
    local lvl
    case "$1" in
    reentrant_ipc) echo "ipc_persisent" ;;
    *_de)          lvl="${1#cgt_}"; echo "ipc_forkserver_${lvl%_de}" ;;
    cgt_*)         echo "ipc_forkserver_${1#cgt_}" ;;
    esac
}

# Files a trap run needs from output/ (copied into its private run dir).
run_files() {
    local f="$1" elf
    if is_ipc "$f"; then
        elf="$(ipc_elf "$f")"
        echo "$elf.elf"
        is_de "$f" && echo "$elf.ll $elf.deinstr.env remove_edge shared.bc forkserver.bc"
    elif [ "$f" = fuzzbiosis ]; then
        echo "fuzzbiosis.ll remove_edge fuzzbiosis.o track.o"
    fi
    return 0
}

# ------------------------------------------------------------------ #
# Which fuzzers                                                      #
# ------------------------------------------------------------------ #
if [ $# -eq 0 ]; then
    echo "No fuzzer selected. Pick one or more of: ${ALL_FUZZERS[*]}" >&2
    echo "or a group: all stock cgt trap inproc" >&2
    exit 2
fi
SELECTED=()
add_fuzzer() {
    case " ${SELECTED[*]:-} " in *" $1 "*) return ;; esac   # skip duplicates
    SELECTED+=("$1")
}
for a in "$@"; do
    case "$a" in
    all)    for f in "${ALL_FUZZERS[@]}"; do add_fuzzer "$f"; done ;;
    stock)  for f in "${STOCK_FUZZERS[@]}"; do add_fuzzer "$f"; done ;;
    cgt)    for f in "${CGT_FUZZERS[@]}"; do add_fuzzer "$f"; done ;;
    trap)   for f in "${IPC_FUZZERS[@]}" "${INPROC_FUZZERS[@]}"; do add_fuzzer "$f"; done ;;
    inproc) for f in "${INPROC_FUZZERS[@]}"; do add_fuzzer "$f"; done ;;
    *)
        case " ${ALL_FUZZERS[*]} " in
        *" $a "*) add_fuzzer "$a" ;;
        *) echo "Unknown fuzzer '$a'. Choose from: ${ALL_FUZZERS[*]}" >&2
           echo "or a group: all stock cgt trap inproc" >&2; exit 2 ;;
        esac ;;
    esac
done

NEEDS_STOCK=0; NEEDS_STABLE=0; NEEDS_PERSIST=0
NEEDS_IPC=0; NEEDS_INPROC=0
for f in "${SELECTED[@]}"; do
    case "$f" in
    aflpp|aflpp_no) NEEDS_STOCK=1; NEEDS_STABLE=1 ;;
    aflpp_persist)  NEEDS_STOCK=1; NEEDS_PERSIST=1 ;;
    esac
    is_ipc "$f"    && NEEDS_IPC=1
    is_inproc "$f" && NEEDS_INPROC=1
done

# ------------------------------------------------------------------ #
# Paths and pre-flight checks (fail now, not after hours)            #
# ------------------------------------------------------------------ #
WRAP="${WRAP:-$(pwd)}"
BUILD_OUT="$WRAP/output"
AFLPP="${AFLPP:-$WRAP/../AFLplusplus}"
AFLPP_IPC="${AFLPP_IPC:-$WRAP/../AFLplusplus-fuzzer}"
AFL_ROOT="${AFL_ROOT:-$HOME/afl++}"
STOCK="${STOCK:-$WRAP/../afl_build}"
SEEDS="${SEEDS:-$WRAP/testcases/pdf}"
RESULTS="${RESULTS:-$WRAP/results}"
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
LOG_DIR="$(pwd)/logs"

[ -d "$SEEDS" ] && [ -n "$(ls -A "$SEEDS")" ] || { echo "Empty or missing seed dir: $SEEDS" >&2; exit 1; }

# Build outputs every selected trap fuzzer needs.
if [ "$NEEDS_IPC" = 1 ] || [ "$NEEDS_INPROC" = 1 ]; then
    [ -d "$BUILD_OUT" ] || { echo "No build output: $BUILD_OUT (run build.slurm / build.sh first)" >&2; exit 1; }
    for f in "${SELECTED[@]}"; do
        for x in $(run_files "$f"); do
            [ -e "$BUILD_OUT/$x" ] || { echo "$f: missing $BUILD_OUT/$x (run build.slurm)" >&2; exit 1; }
        done
    done
fi

if [ "$NEEDS_IPC" = 1 ]; then
    d="$(cd "$AFLPP_IPC" 2>/dev/null && pwd)" \
        || { echo "Missing AFL++ worktree (fuzzer branch): $AFLPP_IPC" >&2; exit 1; }
    AFLPP_IPC="$d"
    [ -x "$AFLPP_IPC/afl-fuzz" ] || { echo "Missing $AFLPP_IPC/afl-fuzz (run build.slurm)" >&2; exit 1; }
fi

# fuzzbiosis: the archive tool (output/ first, then $WRAP), and, when there
# is no fuzzbiosis.deinstr.env, a clang++ that matches the build.
FB_ARCHIVE=""
FB_HAS_ENV=0
DE_CLANGXX_PATH=""
if [ "$NEEDS_INPROC" = 1 ]; then
    d="$(cd "$AFLPP" 2>/dev/null && pwd)" || { echo "Missing AFL++ checkout (fuzzbiosis branch): $AFLPP" >&2; exit 1; }
    AFLPP="$d"
    [ -x "$AFLPP/afl-fuzz" ] || { echo "Missing $AFLPP/afl-fuzz (run build.slurm)" >&2; exit 1; }
    case " ${SELECTED[*]} " in
    *" fuzzbiosis "*)
        [ -x "$AFLPP/afl-fuzz-relink.sh" ] || { echo "Missing $AFLPP/afl-fuzz-relink.sh" >&2; exit 1; }
        for c in "$BUILD_OUT/fuzzbiosis-archive.sh" "$WRAP/fuzzbiosis-archive.sh"; do
            [ -x "$c" ] && { FB_ARCHIVE="$c"; break; }
        done
        [ -n "$FB_ARCHIVE" ] || { echo "Missing fuzzbiosis-archive.sh (in $BUILD_OUT or $WRAP)" >&2; exit 1; }
        if [ -f "$BUILD_OUT/fuzzbiosis.deinstr.env" ]; then
            FB_HAS_ENV=1
        else
            command -v llvm-config >/dev/null \
                || { echo "No fuzzbiosis.deinstr.env and no llvm-config (needed for de-instrumentation rebuilds)" >&2; exit 1; }
            DE_CLANGXX_PATH="$(llvm-config --bindir)/clang++"
        fi
        ;;
    esac
fi

STOCK_FUZZ_BIN=""
if [ "$NEEDS_STOCK" = 1 ]; then
    d="$(cd "$AFL_ROOT" 2>/dev/null && pwd)" || { echo "Missing stock AFL++ install: $AFL_ROOT" >&2; exit 1; }
    AFL_ROOT="$d"
    STOCK_FUZZ_BIN="$AFL_ROOT/bin/afl-fuzz"
    [ -x "$STOCK_FUZZ_BIN" ] || { echo "Missing stock afl-fuzz: $STOCK_FUZZ_BIN" >&2; exit 1; }
    [ "$NEEDS_STABLE" = 0 ] || [ -f "$STOCK/$PROGRAM.stable" ] \
        || { echo "Missing stock binary: $STOCK/$PROGRAM.stable" >&2; exit 1; }
    [ "$NEEDS_PERSIST" = 0 ] || [ -f "$STOCK/$PROGRAM.persist" ] \
        || { echo "Missing stock binary: $STOCK/$PROGRAM.persist" >&2; exit 1; }
fi

# Pinning: check the requested cores exist.
TOTAL=$(( RUNS * ${#SELECTED[@]} ))
if [ -n "$FIRST_CORE" ]; then
    LAST_CORE=$(( FIRST_CORE + (TOTAL - 1) * STEP ))
    if [ "$LAST_CORE" -ge "$(nproc)" ]; then
        echo "$TOTAL runs from core $FIRST_CORE step $STEP need core $LAST_CORE; machine has $(nproc)" >&2
        exit 1
    fi
    command -v taskset >/dev/null || { echo "taskset not found (needed for -c)" >&2; exit 1; }
fi

mkdir -p "$LOG_DIR"

# ------------------------------------------------------------------ #
# One run                                                            #
# ------------------------------------------------------------------ #
# Copy files from the build output into a run's private directory $1.
# De-instrumentation rewrites the IR, the target and the meta files, so runs
# must never share them.
copy_run_files() {
    local dst=$1 f; shift
    mkdir -p "$dst/bin"
    for f in "$@"; do
        cp "$BUILD_OUT/$f" "$dst/" || { echo "Missing $BUILD_OUT/$f" >&2; return 1; }
    done
}

# run_one <fuzzer> <run number> <core or "">   (background subshell: settings stay private)
run_one() {
    local FUZZER="$1" N="$2" CORE="$3"

    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    export AFL_SKIP_CPUFREQ=1
    export AFL_NO_UI=1
    export AFL_FAST_CAL=1 AFL_NO_SYNC=1
    if [ -n "$CORE" ]; then
        export AFL_NO_AFFINITY=1               # pinning is done by taskset below
    fi

    # Start clean: nothing from the calling shell may switch modes on.
    unset AFL_TRAP_MODE AFL_DISABLE_TRIM AFL_MAP_SIZE AFL_NO_FASTRESUME OUTPUT_HOME \
          META_DATA_FILE LOOP_THRESHOLD_FILE \
          ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE FOR_DE_INSTRUMENT \
          DE_EDGE_MAX DE_EDGE_ARC DE_CLANGXX DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS \
          LOG_FILE TRAP_PERSIST_CNT FUZZBIOSIS_RESET_LOG \
          FUZZBIOSIS_TARGET_ARGS FUZZBIOSIS_ARCHIVE FUZZBIOSIS_RELINK FUZZBIOSIS_CC \
          FUZZBIOSIS_TRAP_STATE FUZZBIOSIS_DE_ON FUZZBIOSIS_DE_EDGE_MAX \
          FUZZBIOSIS_DE_START FUZZBIOSIS_HANG_CHAIN FUZZBIOSIS_STUCK_TMOUTS

    # Results live outside any per-run copy, so cleaning never touches them.
    local RESULTS_DIR="$RESULTS/$FUZZER"
    local FULL_ID FUZZ_BIN RUN_DIR FASTROOT="" RUNDIR="" DEINSTR=0
    local tmp_input OUTROOT
    local TARGET=()                            # what follows "--" on the command line
    is_de "$FUZZER" && DEINSTR=1

    # Trap runs: record files for the harness, and (with de-instrumentation)
    # the rebuild settings. $1 = target name of its .deinstr.env in output/.
    trap_records() {
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"     # trap-handler record files
        rm -rf "$FASTROOT"; mkdir -p "$FASTROOT"
        if [ "$DEINSTR" = 1 ]; then
            export AFL_NO_FASTRESUME=1
            export FOR_DE_INSTRUMENT=1
            export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
            export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
            : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
            export OUTPUT_HOME="$RUNDIR"           # private copy: rebuilds stay private
            if [ -f "$RUNDIR/$1.deinstr.env" ]; then
                # shellcheck disable=SC1090
                source "$RUNDIR/$1.deinstr.env"
            else
                # fuzzbiosis built by build.sh (no .deinstr.env): its settings.
                export DE_IR_FILE="fuzzbiosis.ll"  # relative to OUTPUT_HOME
                export DE_CLANGXX="$DE_CLANGXX_PATH"
                export DE_LINK_EXTRA="$RUNDIR/fuzzbiosis.o $RUNDIR/track.o"
            fi
            export DE_EDGE_MAX=4000
        else
            # No de-instrumentation: the harness still needs its record files
            # (oracle mode: probe addresses). OUTPUT_HOME / DE_IR_FILE stay
            # unset, so afl-fuzz leaves de-instrumentation off.
            export ORACLE_META_DATA_FILE="$FASTROOT/oracle_meta_data.txt"
            export ORACLE_LOOP_THRESHOLD_FILE="$FASTROOT/oracle_loop_threshold.txt"
            : > "$ORACLE_META_DATA_FILE"; : > "$ORACLE_LOOP_THRESHOLD_FILE"
        fi
    }

    if is_stock "$FUZZER"; then
        # -------- Stock AFL++ (afl-clang-fast builds) ---------------- #
        local VARIANT TAG
        case "$FUZZER" in
        aflpp_no)      VARIANT="stable";  TAG="stable_no_trim"
                       export AFL_DISABLE_TRIM=1 ;;
        aflpp)         VARIANT="stable";  TAG="stable" ;;
        aflpp_persist) VARIANT="persist"; TAG="persist" ;;
        esac
        FULL_ID="${PROGRAM}_${TAG}_${JOB}_${N}"
        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        local BIN_DIR="$tmp_base/bin_${FULL_ID}"
        RUN_DIR="$tmp_base/work_${FULL_ID}"
        rm -rf "$tmp_input" "$OUTROOT" "$BIN_DIR" "$RUN_DIR"
        mkdir -p "$tmp_input" "$OUTROOT" "$BIN_DIR" "$RUN_DIR" "$RESULTS_DIR"

        export PATH="$AFL_ROOT/bin:$PATH"
        export AFL_PATH="$AFL_ROOT/lib/afl"

        local SUT="$BIN_DIR/$PROGRAM.$VARIANT"
        cp "$STOCK/$PROGRAM.$VARIANT" "$SUT"; chmod +x "$SUT"
        [ -x "$SUT" ] || { echo "Missing binary: $SUT" >&2; return 1; }
        FUZZ_BIN="$STOCK_FUZZ_BIN"
        TARGET=("$SUT" "${TARGET_ARGV[@]}")

    elif is_ipc "$FUZZER"; then
        # -------- 1-7: separate trap target, fork-server afl-fuzz ------ #
        local ELF; ELF="$(ipc_elf "$FUZZER")"
        FULL_ID="${FUZZER}_${JOB}_${N}"
        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RUNDIR="$tmp_base/run_${FULL_ID}"
        rm -rf "$tmp_input" "$OUTROOT" "$RUNDIR"
        # shellcheck disable=SC2046
        copy_run_files "$RUNDIR" $(run_files "$FUZZER") || return 1
        cp "$AFLPP_IPC/afl-fuzz" "$RUNDIR/bin/"
        FUZZ_BIN="$RUNDIR/bin/afl-fuzz"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR"

        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball
        export AFL_TRAP_MODE=1
        export AFL_TRAP_DET="${AFL_TRAP_DET:-critical}"   # deterministic style
        export AFL_MAP_SIZE=65536
        trap_records "$ELF"

        # The harness takes the input path and builds the target's arguments
        # from FUZZBIOSIS_TARGET_ARGS. De-instrumentation replaces this file:
        # the private copy.
        export FUZZBIOSIS_TARGET_ARGS="$TARGET_ARGS"
        TARGET=("$RUNDIR/$ELF.elf" @@)
        RUN_DIR="$RUNDIR"

    else
        # -------- 8-9: target linked into afl-fuzz --------------------- #
        FULL_ID="${FUZZER}_${JOB}_${N}"
        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RUNDIR="$tmp_base/run_${FULL_ID}"
        rm -rf "$tmp_input" "$OUTROOT" "$RUNDIR"
        # shellcheck disable=SC2046
        copy_run_files "$RUNDIR" $(run_files "$FUZZER") || return 1

        # Private afl-fuzz: de-instrumentation relinks afl-fuzz over its own
        # file and re-executes it, and a hang restarts it from that file.
        cp "$AFLPP/afl-fuzz" "$RUNDIR/bin/"
        FUZZ_BIN="$RUNDIR/bin/afl-fuzz"
        if [ "$FUZZER" = fuzzbiosis ]; then
            # The two scripts a rebuild runs: looked up next to afl-fuzz
            # unless the .deinstr.env names them (FUZZBIOSIS_ARCHIVE/RELINK).
            cp "$AFLPP/afl-fuzz-relink.sh" "$FB_ARCHIVE" "$RUNDIR/bin/"
            cp "$FB_ARCHIVE" "$RUNDIR/"
            [ "$FB_HAS_ENV" = 1 ] && cp "$BUILD_OUT/fuzzbiosis.deinstr.env" "$RUNDIR/"
        fi
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR"

        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball
        export AFL_TRAP_MODE=1
        export AFL_TRAP_DET="${AFL_TRAP_DET:-critical}"   # deterministic style
        # Written by build.slurm: larger for targets with many probes.
        AFL_MAP_SIZE="$(cat "$BUILD_OUT/afl_map_size" 2>/dev/null || echo 65536)"
        export AFL_MAP_SIZE
        export FUZZBIOSIS_TARGET_ARGS="$TARGET_ARGS"   # @@ = the in-memory input
        trap_records fuzzbiosis
        export FUZZBIOSIS_RESET_LOG="$FASTROOT/fuzzer_reset_log.txt"

        TARGET=(/proc/self/exe)                    # the target lives inside afl-fuzz
        RUN_DIR="$RUNDIR"
    fi

    cp -rf "$SEEDS/." "$tmp_input/"
    [ -x "$FUZZ_BIN" ] || { echo "Missing afl-fuzz: $FUZZ_BIN" >&2; return 1; }

    cd "$RUN_DIR" || return 1
    echo "run=$FULL_ID core=${CORE:-any} afl-fuzz=$FUZZ_BIN target=${TARGET[*]}"

    local PIN=()
    [ -n "$CORE" ] && PIN=(taskset -c "$CORE")

    # Line-buffered output, so the log keeps the real order of events.
    local LINEBUF=()
    command -v stdbuf >/dev/null && LINEBUF=(stdbuf -oL -eL)

    local FUZZ_PID="" rc=0
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # No -z: deterministic stages on. In trap mode AFL_TRAP_DET picks the
    # style (critical unless the caller sets another).
    # SIGINT makes afl-fuzz write final stats.
    "${PIN[@]}" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "${LINEBUF[@]}" "$FUZZ_BIN" -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
        "${TARGET[@]}" &
    FUZZ_PID=$!
    wait "$FUZZ_PID" || rc=$?
    wait "$FUZZ_PID" 2>/dev/null || true
    trap - TERM INT
    echo "afl-fuzz exited with code $rc (124 = reached time limit)"

    local stats="$OUTROOT/default/fuzzer_stats" plot="$OUTROOT/default/plot_data"
    [ -f "$stats" ] && cp "$stats" "$RESULTS_DIR/fuzzer_stats_$FULL_ID"
    [ -f "$plot" ]  && cp "$plot"  "$RESULTS_DIR/plot_data_$FULL_ID"

    # Trap-handler records live outside OUTROOT: copy them in before archiving.
    if [ -n "$FASTROOT" ] && [ -d "$FASTROOT" ]; then
        cp -r "$FASTROOT" "$OUTROOT/trap_records" 2>/dev/null || true
    fi
    tar -C "$(dirname "$OUTROOT")" -czf "$RESULTS_DIR/$FULL_ID.out.tar.gz" "$FULL_ID" || true
    echo "results: $RESULTS_DIR"
}

# ------------------------------------------------------------------ #
# Launch                                                             #
# ------------------------------------------------------------------ #
echo "fuzzers=${SELECTED[*]} runs=$RUNS seconds=$FUZZ_SECONDS job=$JOB"
[ "$NEEDS_STOCK" = 1 ]  && echo "stock:  binaries=$STOCK afl-fuzz=$STOCK_FUZZ_BIN"
[ "$NEEDS_IPC" = 1 ]    && echo "ipc:    afl-fuzz=$AFLPP_IPC/afl-fuzz (copied per run)"
[ "$NEEDS_INPROC" = 1 ] && echo "inproc: afl-fuzz=$AFLPP/afl-fuzz (copied per run)"
echo "build=$BUILD_OUT seeds=$SEEDS results=$RESULTS"

PIDS=()
k=0
for r in $(seq 1 "$RUNS"); do
    for f in "${SELECTED[@]}"; do
        core=""
        [ -n "$FIRST_CORE" ] && core=$(( FIRST_CORE + k * STEP ))
        log="$LOG_DIR/${f}_${JOB}_run${r}.log"
        if [ "$DRY" = 1 ]; then
            extra=""
            is_ipc "$f" || is_inproc "$f" && extra=" files=[$(run_files "$f" | tr '\n' ' ' | sed 's/ $//')]"
            echo "[dry run] $f run $r core=${core:-any} log=$log$extra"
        else
            run_one "$f" "$r" "$core" > "$log" 2>&1 &
            PIDS+=($!)
            echo "started $f run $r (pid $!, core ${core:-any}) -> $log"
        fi
        k=$(( k + 1 ))
    done
done
[ "$DRY" = 1 ] && exit 0

# Ctrl-C / kill: ask every run to stop cleanly (afl-fuzz writes final stats).
trap 'echo "stopping..."; kill -TERM "${PIDS[@]}" 2>/dev/null || true' TERM INT
for p in "${PIDS[@]}"; do wait "$p" || true; done
echo "All runs finished. Results in $RESULTS/<fuzzer>/"