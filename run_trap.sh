#!/bin/bash
# Run the fuzzers locally (no Slurm): stock AFL++ and Fuzzbiosis.
#
#   aflpp_no       stock AFL++ on pdftotext.stable, trimming disabled (AFL_DISABLE_TRIM=1)
#   aflpp          stock AFL++ on pdftotext.stable  (fork per input, with trimming)
#   aflpp_persist  stock AFL++ on pdftotext.persist (persistent, __AFL_LOOP)
#   fuzzbiosis     Fuzzbiosis: trap probes + de-instrumentation, state reset,
#                  target linked into afl-fuzz (single process)
#
# Usage: ./run_fuzz.sh [options] <fuzzer>... | all
#   -r RUNS     runs of each selected fuzzer          (default 1)
#   -t SECONDS  fuzzing time per run                  (default 3600)
#   -c CORE     pin runs to cores CORE, CORE+STEP, ... (default: no pinning)
#   -s STEP     core step between runs                (default 1; use 4 for one run per L3 on EPYC)
#   -j ID       job id used in directory names        (default: date+time)
#   -n          dry run: print what would run, start nothing
#   -h          help
#
# Examples:
#   ./run_fuzz.sh fuzzbiosis                   # one Fuzzbiosis run, 1 hour
#   ./run_fuzz.sh -r 2 -t 900 aflpp fuzzbiosis
#   ./run_fuzz.sh -r 4 -c 4 -s 4 all           # 16 runs, one per L3 cluster
#
# Environment overrides:
#   WRAP      Fuzzbiosis build dir with output/ from build.sh (default: current dir)
#   AFLPP     patched AFL++ checkout with the Fuzzbiosis afl-fuzz (default $WRAP/../AFLplusplus)
#   AFL_ROOT  stock AFL++ install (bin/, lib/afl)        (default $HOME/afl++)
#   STOCK     dir with pdftotext.stable/.persist         (default $WRAP/../afl_build)
#   SEEDS     seed directory                             (default $WRAP/testcases/pdf)
#   RESULTS   results root                               (default $WRAP/results)
#   TMPDIR    fuzzer output dirs                         (default /tmp)
#   TMPFS     trap-handler record files                  (default /tmp)

set -uo pipefail

STOCK_FUZZERS=(aflpp_no aflpp aflpp_persist)
ALL_FUZZERS=("${STOCK_FUZZERS[@]}" fuzzbiosis)
PROGRAM="pdftotext"

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; }

RUNS=1
FUZZ_SECONDS=3600
FIRST_CORE=""
STEP=1
JOB="$(date +%Y%m%d_%H%M%S)"
DRY=0

while getopts "r:t:c:s:j:nh" opt; do
    case "$opt" in
    r) RUNS="$OPTARG" ;;
    t) FUZZ_SECONDS="$OPTARG" ;;
    c) FIRST_CORE="$OPTARG" ;;
    s) STEP="$OPTARG" ;;
    j) JOB="$OPTARG" ;;
    n) DRY=1 ;;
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
# Which fuzzers                                                      #
# ------------------------------------------------------------------ #
if [ $# -eq 0 ]; then
    echo "No fuzzer selected. Pick one or more of: ${ALL_FUZZERS[*]} (or 'all')" >&2
    exit 2
fi
SELECTED=()
for a in "$@"; do
    if [ "$a" = all ]; then
        SELECTED=("${ALL_FUZZERS[@]}")
        break
    fi
    case " ${ALL_FUZZERS[*]} " in
    *" $a "*) ;;
    *) echo "Unknown fuzzer '$a'. Choose from: ${ALL_FUZZERS[*]} (or 'all')" >&2; exit 2 ;;
    esac
    # skip duplicates
    case " ${SELECTED[*]:-} " in *" $a "*) continue ;; esac
    SELECTED+=("$a")
done

is_stock() { case "$1" in aflpp_no|aflpp|aflpp_persist) return 0 ;; esac; return 1; }

NEEDS_STOCK=0; NEEDS_FB=0
NEEDS_STABLE=0; NEEDS_PERSIST=0
for f in "${SELECTED[@]}"; do
    case "$f" in
    aflpp_no|aflpp) NEEDS_STOCK=1; NEEDS_STABLE=1 ;;
    aflpp_persist)  NEEDS_STOCK=1; NEEDS_PERSIST=1 ;;
    fuzzbiosis)     NEEDS_FB=1 ;;
    esac
done

# ------------------------------------------------------------------ #
# Paths                                                              #
# ------------------------------------------------------------------ #
WRAP="${WRAP:-$(pwd)}"
AFLPP="${AFLPP:-$WRAP/../AFLplusplus}"
AFL_ROOT="${AFL_ROOT:-$HOME/afl++}"
STOCK="${STOCK:-$WRAP/../afl_build}"
SEEDS="${SEEDS:-$WRAP/testcases/pdf}"
RESULTS="${RESULTS:-$WRAP/results}"
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
LOG_DIR="$(pwd)/logs"

[ -d "$SEEDS" ] && [ -n "$(ls -A "$SEEDS")" ] || { echo "Empty or missing seed dir: $SEEDS" >&2; exit 1; }

# Fuzzbiosis: afl-fuzz with the target linked in (build.sh), plus the two
# scripts de-instrumentation runs, and the parts build.sh left in output/.
FB_FUZZ_BIN=""
DE_CLANGXX_PATH=""
if [ "$NEEDS_FB" = 1 ]; then
    [ -d "$WRAP/output" ] || { echo "No build output: $WRAP/output (run build.sh first)" >&2; exit 1; }
    for f in fuzzbiosis.ll remove_edge fuzzbiosis.o track.o; do
        [ -e "$WRAP/output/$f" ] || { echo "Missing $WRAP/output/$f (run build.sh)" >&2; exit 1; }
    done
    d="$(cd "$AFLPP" 2>/dev/null && pwd)" || { echo "Missing AFL++ checkout: $AFLPP" >&2; exit 1; }
    AFLPP="$d"
    FB_FUZZ_BIN="$AFLPP/afl-fuzz"
    for f in afl-fuzz afl-fuzz-relink.sh; do
        [ -x "$AFLPP/$f" ] || { echo "Missing $AFLPP/$f (build.slurm builds afl-fuzz there)" >&2; exit 1; }
    done
    [ -x "$WRAP/fuzzbiosis-archive.sh" ] \
        || { echo "Missing $WRAP/fuzzbiosis-archive.sh" >&2; exit 1; }
    # De-instrumentation rebuilds need the same clang as the build.
    command -v llvm-config >/dev/null \
        || { echo "llvm-config not found (needed for de-instrumentation rebuilds)" >&2; exit 1; }
    DE_CLANGXX_PATH="$(llvm-config --bindir)/clang++"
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
    unset AFL_TRAP_MODE AFL_DISABLE_TRIM OUTPUT_HOME \
          META_DATA_FILE LOOP_THRESHOLD_FILE \
          ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE FOR_DE_INSTRUMENT \
          DE_EDGE_MAX DE_EDGE_ARC DE_CLANGXX DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS \
          LOG_FILE TRAP_PERSIST_CNT \
          FUZZBIOSIS_TARGET_ARGS FUZZBIOSIS_ARCHIVE FUZZBIOSIS_RELINK \
          FUZZBIOSIS_TRAP_STATE FUZZBIOSIS_DE_ON FUZZBIOSIS_DE_EDGE_MAX

    # Results live outside any per-run copy, so cleaning never touches them.
    local RESULTS_DIR="$RESULTS/$FUZZER"
    local FULL_ID FUZZ_BIN RUN_DIR FASTROOT=""
    local tmp_input OUTROOT
    local TARGET=()                            # what follows "--" on the command line

    if is_stock "$FUZZER"; then
        # -------- Stock AFL++ (afl-clang-fast builds) ---------------- #
        # aflpp_no uses the same pdftotext.stable as aflpp; afl-fuzz just
        # skips trimming. aflpp_persist uses the __AFL_LOOP build; afl-fuzz
        # detects persistent mode from the binary.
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

        # Private copy of the binary per run.
        local SUT="$BIN_DIR/$PROGRAM.$VARIANT"
        cp "$STOCK/$PROGRAM.$VARIANT" "$SUT"; chmod +x "$SUT"
        [ -x "$SUT" ] || { echo "Missing binary: $SUT" >&2; return 1; }
        FUZZ_BIN="$STOCK_FUZZ_BIN"
        TARGET=("$SUT" @@ /dev/null)
    else
        # -------- Fuzzbiosis ----------------------------------------- #
        FULL_ID="fuzzbiosis_${JOB}_${N}"

        # Per-run copy of the build output: de-instrumentation rewrites the
        # IR, the meta files and libtarget.a in it.
        local output="$WRAP/fuzzbiosis/output_${JOB}_${N}"
        rm -rf "$output"; mkdir -p "$output/bin"
        cp -r "$WRAP/output/." "$output/"

        # Per-run copy of afl-fuzz: de-instrumentation relinks afl-fuzz over
        # its own file and re-executes it, so runs must never share one.
        # The two scripts it runs are looked up next to it: the relink
        # script from the AFL++ checkout, the archive tool from $WRAP.
        cp "$AFLPP/afl-fuzz" "$AFLPP/afl-fuzz-relink.sh" \
           "$WRAP/fuzzbiosis-archive.sh" "$output/bin/"
        FUZZ_BIN="$output/bin/afl-fuzz"

        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"
        rm -rf "$tmp_input" "$OUTROOT" "$FASTROOT"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"

        export LOG_FILE="$OUTROOT/fuzzer_log_file"  # trap runtime log, ends up in the tarball

        # Trap mode: the in-process build runs only trap targets. A tree that
        # still gates trap mode on AFL_TRAP_MODE needs it set (without it,
        # afl-fuzz treats the target as a normal AFL++ target and stops with
        # "No instrumentation detected"); the trap-only build ignores it.
        export AFL_TRAP_MODE=1

        # The target's own arguments: @@ = the in-memory input file.
        export FUZZBIOSIS_TARGET_ARGS="@@ /dev/null"

        # De-instrumentation: the trap handler writes retired ids here
        # (shared.c, FOR_DE_INSTRUMENT=1) and the rebuild reads them.
        export AFL_NO_FASTRESUME=1
        export FUZZBIOSIS_RESET_LOG="$FASTROOT/fuzzer_reset_log.txt"
        export AFL_MAP_SIZE=65536
        export FOR_DE_INSTRUMENT=1
        export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
        export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
        : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
        export OUTPUT_HOME="$output"                # per-run copy: rebuilds stay private
        export DE_EDGE_MAX=4000
        export DE_IR_FILE="fuzzbiosis.ll"           # relative to OUTPUT_HOME
        export DE_CLANGXX="$DE_CLANGXX_PATH"
        # Runtime objects every rebuilt libtarget.a must contain. The link
        # flags (non-PIE, image base) are baked into afl-fuzz-relink.sh.
        export DE_LINK_EXTRA="$output/fuzzbiosis.o $output/track.o"

        RUN_DIR="$WRAP"
        TARGET=(/proc/self/exe)                     # the target lives inside afl-fuzz
    fi

    cp -rf "$SEEDS/." "$tmp_input/"

    cd "$RUN_DIR" || return 1
    echo "run=$FULL_ID core=${CORE:-any} afl-fuzz=$FUZZ_BIN target=${TARGET[*]}"

    local PIN=()
    [ -n "$CORE" ] && PIN=(taskset -c "$CORE")

    # Line-buffered output, so the log keeps the real order of events.
    local LINEBUF=()
    command -v stdbuf >/dev/null && LINEBUF=(stdbuf -oL -eL)

    local FUZZ_PID="" rc=0
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # -z: no deterministic stages. SIGINT makes afl-fuzz write final stats.
    "${PIN[@]}" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "${LINEBUF[@]}" "$FUZZ_BIN" -z -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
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
[ "$NEEDS_FB" = 1 ]    && echo "fuzzbiosis: wrap=$WRAP afl-fuzz=$FB_FUZZ_BIN (copied per run)"
[ "$NEEDS_STOCK" = 1 ] && echo "stock: binaries=$STOCK afl-fuzz=$STOCK_FUZZ_BIN"
echo "seeds=$SEEDS results=$RESULTS"

PIDS=()
k=0
for r in $(seq 1 "$RUNS"); do
    for f in "${SELECTED[@]}"; do
        core=""
        [ -n "$FIRST_CORE" ] && core=$(( FIRST_CORE + k * STEP ))
        log="$LOG_DIR/${f}_${JOB}_run${r}.log"
        if [ "$DRY" = 1 ]; then
            echo "[dry run] $f run $r core=${core:-any} log=$log"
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