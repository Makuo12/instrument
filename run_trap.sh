#!/bin/bash
# Run the trap-mode AFL++ fuzzers (no stock AFL++, no Slurm).
#
#   forkserver     fork-server harness, no de-instrumentation
#   deforkserver   fork-server harness + de-instrumentation
#   single         persistent closure harness
#   de_single      persistent closure harness + de-instrumentation
#
# Usage: ./run_trap.sh [options] <fuzzer>... | all
#   -r RUNS     runs of each selected fuzzer          (default 1)
#   -t SECONDS  fuzzing time per run                  (default 3600)
#   -c CORE     pin runs to cores CORE, CORE+STEP, ... (default: no pinning)
#   -s STEP     core step between runs                (default 1; use 4 for one run per L3 on EPYC)
#   -j ID       job id used in directory names        (default: date+time)
#   -a          arc link mode for rebuilds (bfd + --image-base), like `build.sh arc`
#   -n          dry run: print what would run, start nothing
#   -h          help
#
# Examples:
#   ./run_trap.sh single                       # one single run, 1 hour
#   ./run_trap.sh -r 2 -t 900 forkserver de_single
#   ./run_trap.sh -r 4 -c 4 -s 4 -a all        # 16 runs, one per L3 cluster
#
# Environment overrides:
#   WRAP     build dir with output/ from build.sh   (default: current dir)
#   AFLPP    patched AFL++ checkout                 (default $WRAP/../AFLplusplus)
#   SEEDS    seed directory                         (default $WRAP/testcases/pdf)
#   TMPDIR   fuzzer output dirs                     (default /tmp)
#   TMPFS    trap-handler record files              (default /tmp)

set -uo pipefail

ALL_FUZZERS=(forkserver deforkserver single de_single)

usage() { sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"; }

RUNS=1
FUZZ_SECONDS=3600
FIRST_CORE=""
STEP=1
JOB="$(date +%Y%m%d_%H%M%S)"
ARC=0
DRY=0

while getopts "r:t:c:s:j:anh" opt; do
    case "$opt" in
    r) RUNS="$OPTARG" ;;
    t) FUZZ_SECONDS="$OPTARG" ;;
    c) FIRST_CORE="$OPTARG" ;;
    s) STEP="$OPTARG" ;;
    j) JOB="$OPTARG" ;;
    a) ARC=1 ;;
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

# ------------------------------------------------------------------ #
# Paths                                                              #
# ------------------------------------------------------------------ #
WRAP="${WRAP:-$(pwd)}"
AFLPP="${AFLPP:-$WRAP/../AFLplusplus}"
SEEDS="${SEEDS:-$WRAP/testcases/pdf}"
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
LOG_DIR="$(pwd)/logs"

[ -d "$WRAP/output" ] || { echo "No build output: $WRAP/output (run build.sh first)" >&2; exit 1; }
AFLPP="$(cd "$AFLPP" 2>/dev/null && pwd)" || { echo "Missing AFL++ checkout: ${AFLPP}" >&2; exit 1; }
FUZZ_BIN="$AFLPP/afl-fuzz"
[ -x "$FUZZ_BIN" ] || { echo "Missing afl-fuzz: $FUZZ_BIN" >&2; exit 1; }
[ -d "$SEEDS" ] && [ -n "$(ls -A "$SEEDS")" ] || { echo "Empty or missing seed dir: $SEEDS" >&2; exit 1; }

# De-instrumentation rebuilds need the same clang as the build.
NEEDS_CLANG=0
for f in "${SELECTED[@]}"; do
    case "$f" in deforkserver|de_single) NEEDS_CLANG=1 ;; esac
done
DE_CLANGXX_PATH=""
if [ "$NEEDS_CLANG" = 1 ]; then
    command -v llvm-config >/dev/null \
        || { echo "llvm-config not found (needed for de-instrumentation rebuilds)" >&2; exit 1; }
    DE_CLANGXX_PATH="$(llvm-config --bindir)/clang++"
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
    export AFL_TRAP_MODE=1
    if [ -n "$CORE" ]; then
        export AFL_NO_AFFINITY=1               # pinning is done by taskset below
    fi

    # Start clean: nothing from the calling shell may switch modes on.
    unset AFL_DISABLE_TRIM OUTPUT_HOME \
          META_DATA_FILE LOOP_THRESHOLD_FILE \
          ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE FOR_DE_INSTRUMENT \
          DE_EDGE_MAX DE_EDGE_ARC DE_CLANGXX DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS \
          LOG_FILE TRAP_PERSIST_CNT

    local runner FULL_ID
    case "$FUZZER" in
    forkserver)   runner="$WRAP/forkserver";   FULL_ID="forkserver_${JOB}_${N}" ;;
    deforkserver) runner="$WRAP/deforkserver"; FULL_ID="de_forkserver_${JOB}_${N}" ;;
    single)       runner="$WRAP/single";       FULL_ID="single_${JOB}_${N}"
                  export TRAP_PERSIST_CNT=1000000 ;;   # inputs per child
    de_single)    runner="$WRAP/desingle";     FULL_ID="de_single_${JOB}_${N}"
                  export TRAP_PERSIST_CNT=1000000 ;;
    esac

    # Per-run copy of the build output: de-instrumentation rewrites it.
    # Only this run's own directory is removed, never $runner itself.
    local output="$runner/output_${JOB}_${N}"
    rm -rf "$output"; mkdir -p "$output"
    cp -r "$WRAP/output/." "$output/"

    # Results live outside $runner, so cleaning old copies never touches them.
    local RESULTS_DIR="$WRAP/results/$FUZZER"
    local tmp_input="$tmp_base/in_${FULL_ID}"
    local OUTROOT="$tmp_base/$FULL_ID"
    local FASTROOT="$tmpfs_base/${FULL_ID}_fast"
    rm -rf "$tmp_input" "$OUTROOT" "$FASTROOT"
    mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"
    cp -rf "$SEEDS/." "$tmp_input/"

    export LOG_FILE="$OUTROOT/fuzzer_log_file"  # harness log, ends up in the tarball

    local SUT HARNESS_BC
    case "$FUZZER" in
    single|de_single)
        SUT="$output/persistent.oracle"; HARNESS_BC="$output/persistent.bc" ;;
    *)
        SUT="$output/forkserver.oracle"; HARNESS_BC="$output/forkserver.bc" ;;
    esac
    [ -x "$SUT" ] || { echo "Missing binary: $SUT" >&2; return 1; }

    case "$FUZZER" in
    deforkserver|de_single)
        # De-instrumentation: the harness writes trap ids (shared.c,
        # FOR_DE_INSTRUMENT=1) and afl-fuzz's rebuild reads them.
        export FOR_DE_INSTRUMENT=1
        export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
        export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
        : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
        export OUTPUT_HOME="$output"            # per-run copy: rebuilds stay private
        export DE_EDGE_MAX=4000
        export BASE_ADDRESS=0x400000
        # Rebuild link mode must match how build.sh linked the oracle. Only
        # export when on: afl-fuzz treats any set value as "on".
        # IR that remove_edge rewrites, relative to OUTPUT_HOME.
        if [ "$FUZZER" = de_single ]; then
            export DE_IR_FILE="main.persistent.ll"
        else
            export DE_IR_FILE="main.forkserver.ll"
        fi
        export DE_CLANGXX="$DE_CLANGXX_PATH"

        # afl-fuzz links only the IR; everything else comes from DE_LINK_EXTRA:
        # the split harness (shared.bc + this variant's harness .bc), plus for
        # the persistent harness the closure runtime and the same --wrap flags
        # as build.sh (WRAP_FLAGS).
        DE_LINK_EXTRA="$output/shared.bc $HARNESS_BC"
        if [ "$FUZZER" = de_single ]; then
            DE_LINK_EXTRA="$DE_LINK_EXTRA \
            $output/global.o $output/filer.o $output/mem_track.o \
            -Wl,--wrap=fopen -Wl,--wrap=fopen64 -Wl,--wrap=freopen -Wl,--wrap=fdopen \
            -Wl,--wrap=tmpfile -Wl,--wrap=popen -Wl,--wrap=fclose -Wl,--wrap=pclose \
            -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free \
            -Wl,--wrap=reallocarray -Wl,--wrap=memalign -Wl,--wrap=aligned_alloc \
            -Wl,--wrap=posix_memalign -Wl,--wrap=valloc -Wl,--wrap=pvalloc \
            -Wl,--wrap=strdup -Wl,--wrap=strndup -Wl,--wrap=getline -Wl,--wrap=getdelim \
            -Wl,--wrap=exit -Wl,--wrap=_exit -Wl,--wrap=_Exit"
        fi
        export DE_LINK_EXTRA
        ;;
    *)
        # Oracle only: the harness writes trap addresses (FOR_DE_INSTRUMENT unset).
        export ORACLE_META_DATA_FILE="$FASTROOT/oracle_fuzzer_meta_data.txt"
        export ORACLE_LOOP_THRESHOLD_FILE="$FASTROOT/oracle_fuzzer_loop_threshold.txt"
        : > "$ORACLE_META_DATA_FILE"; : > "$ORACLE_LOOP_THRESHOLD_FILE"
        ;;
    esac

    cd "$WRAP" || return 1
    echo "run=$FULL_ID core=${CORE:-any} afl-fuzz=$FUZZ_BIN sut=$SUT"

    local PIN=()
    [ -n "$CORE" ] && PIN=(taskset -c "$CORE")

    # Line-buffered output: stdout to a file is block-buffered by default,
    # which made the log show "Spinning up the fork server" before the
    # "De-instrumenting" line that actually came first.
    local LINEBUF=()
    command -v stdbuf >/dev/null && LINEBUF=(stdbuf -oL -eL)

    local FUZZ_PID="" rc=0
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # -z: no deterministic stages. SIGINT makes afl-fuzz write final stats.
    # pdftotext needs "@@ /dev/null"; the harness ignores the 2nd arg.
    "${PIN[@]}" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "${LINEBUF[@]}" "$FUZZ_BIN" -z -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
        "$SUT" @@ /dev/null &
    FUZZ_PID=$!
    wait "$FUZZ_PID" || rc=$?
    wait "$FUZZ_PID" 2>/dev/null || true
    trap - TERM INT
    echo "afl-fuzz exited with code $rc (124 = reached time limit)"

    local stats="$OUTROOT/default/fuzzer_stats" plot="$OUTROOT/default/plot_data"
    [ -f "$stats" ] && cp "$stats" "$RESULTS_DIR/fuzzer_stats_$FULL_ID"
    [ -f "$plot" ]  && cp "$plot"  "$RESULTS_DIR/plot_data_$FULL_ID"

    # Trap-handler records live outside OUTROOT: copy them in before archiving.
    cp -r "$FASTROOT" "$OUTROOT/trap_records" 2>/dev/null || true
    tar -C "$(dirname "$OUTROOT")" -czf "$RESULTS_DIR/$FULL_ID.out.tar.gz" "$FULL_ID" || true
    echo "results: $RESULTS_DIR"
}

# ------------------------------------------------------------------ #
# Launch                                                             #
# ------------------------------------------------------------------ #
echo "fuzzers=${SELECTED[*]} runs=$RUNS seconds=$FUZZ_SECONDS job=$JOB arc=$ARC"
echo "wrap=$WRAP afl-fuzz=$FUZZ_BIN seeds=$SEEDS"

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
echo "All runs finished. Results in $WRAP/results/<fuzzer>/"