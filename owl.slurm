#!/bin/bash
#SBATCH --job-name=fuzz_owl
#SBATCH --partition=normal_q
#SBATCH --account=fuzzing
#SBATCH --time=25:30:00
#SBATCH --constraint=amd
#SBATCH --nodes=1
#SBATCH --exclusive
#SBATCH --constraint=avx512
#SBATCH --exclude=owl[161-168]
#SBATCH --mem=0
#SBATCH --output=./logs/fuzz_owl-%j.log
#SBATCH --error=./logs/fuzz_owl-%j.log
# Owl cluster. One node, RUNS runs (default 1) of each of 10 fuzzers.
# Usage: mkdir -p logs && sbatch fuzz_owl.slurm
#   short test:      FUZZ_SECONDS=900 sbatch --time=00:30:00 fuzz_owl.slurm
#   more runs:       RUNS=4 sbatch fuzz_owl.slurm
#   split over jobs: RUN_OFFSET=1 sbatch fuzz_owl.slurm          (run 2)
#   shared L3 layout: EXCLUSIVE_L3=0 RUNS=4 sbatch fuzz_owl.slurm (see below)
#
# Fuzzers (build.slurm builds the targets; see its header):
#   aflpp             stock AFL++ on pdftotext.stable (fork per input, trimming on)
#   cgt_block         1  coverage-guided tracing, blocks, fork server
#   cgt_block_de      2  ... with de-instrumentation
#   cgt_edge          3  blocks+edges, fork server
#   cgt_edge_de       4  ... with de-instrumentation
#   cgt_all           5  blocks+edges+hit counts, fork server
#   cgt_all_de        6  ... with de-instrumentation
#   reentrant_ipc     7  re-entrant: persistent fork server + state reset (IPC)
#   reentrant_inproc  8  re-entrant in a single process: target in afl-fuzz,
#                        state reset, no de-instrumentation
#   fuzzbiosis        9  Fuzzbiosis: 8 + de-instrumentation
# 1-7 use the afl-fuzz of the "fuzzer" branch (../AFLplusplus-fuzzer),
# 8-9 the one of the "fuzzbiosis" branch (../AFLplusplus).
#
# Nodes: the 160 standard Owl compute nodes owl[001-160], 2x AMD EPYC 9454
# (Genoa): 2 sockets x 48 cores = 96 cores, no SMT, 773608 MB. Selected with
# --constraint=avx512; owl[161-168] also have avx512 but are 3 TB large-memory
# nodes (some with 128 cores), so they are excluded.
#
# Core layout: each socket has 8 chiplets of 6 cores sharing one 32 MB L3
# cache (L3 groups 0-7 = cores 0-47 on socket 0, 8-15 = cores 48-95 on
# socket 1). Group 0 is left to the OS and this script, which leaves 15
# usable groups (1-7 on socket 0, 8-15 on socket 1). Every run gets its own
# core.
#
# EXCLUSIVE_L3=1 (default): every run also gets an L3 group of its own, so
# no two runs share a cache. Groups are taken alternately from the two
# sockets (1, 8, 2, 9, ..., 7, 14, 15), one core each (core 1 of the group).
# This holds at most 15 runs: the default 10 (RUNS=1) fit; for more runs,
# split them over jobs (RUN_OFFSET) or use EXCLUSIVE_L3=0.
#
# EXCLUSIVE_L3=0: the shared layout for many runs (RUNS=4: 40 runs, up to 3
# per L3 group):
#   - odd runs (1, 3) go to socket 0, even runs (2, 4) to socket 1, so each
#     fuzzer has the same number of runs on both sockets;
#   - within a socket, runs are dealt round-robin over its groups, using
#     cores 1, 3, 5 of each group first (then 2, 4), so a group never holds
#     two runs of the same fuzzer and cache sharing is spread over all
#     fuzzers alike.
# The placement of every run is printed to the job log and saved in
# results/layout_<job>.txt.
#
# A de-instrumentation rebuild (clang, archive, relink) is a child of the
# fuzzer and inherits its taskset pinning: it runs on the run's own core,
# so its cost counts against that run only.
set -uo pipefail

# The target's arguments, the same for every fuzzer: @@ = the input file.
# Default: pdftotext's. Others: FUZZBIOSIS_TARGET_ARGS="@@" (jhead), ". @@" (jq).
# Read here, because run_one clears the variable along with the other settings.
TARGET_ARGS="${FUZZBIOSIS_TARGET_ARGS:-@@ /dev/null}"
read -r -a TARGET_ARGV <<<"$TARGET_ARGS"
RUNS="${RUNS:-1}"                                  # runs of each fuzzer in this job
RUN_OFFSET="${RUN_OFFSET:-0}"                      # numbering when split over jobs
EXCLUSIVE_L3="${EXCLUSIVE_L3:-1}"                  # 1: one L3 group per run (max 15 runs)
FUZZERS=(aflpp
         cgt_block cgt_block_de cgt_edge cgt_edge_de cgt_all cgt_all_de
         reentrant_ipc reentrant_inproc fuzzbiosis)
CLUSTER=6                                          # cores per L3 group (EPYC 9454: 6 per chiplet)
CORE_OFFSETS=(1 3 5 2 4)                           # cores used within a group, in this order
EXPECT_CORES=96
EXPECT_MEM=773608                                  # MB, standard owl[001-160] node
FUZZ_SECONDS="${FUZZ_SECONDS:-$((24*60*60))}"      # default 24 hours
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
JOB="${SLURM_JOB_ID:-0}"
INSTR="$HOME/instrument"                           # build.slurm's $wrap on arc
BUILD_OUT="$INSTR/output"
RESULTS_BASE="$INSTR/results"                      # results of the trap runs
module load GCCcore/14.3.0 LLVM/20.1.8-GCCcore-14.3.0
mkdir -p ./logs "$HOME/afl_build/results" "$RESULTS_BASE"
echo "node=$(hostname -s) cpu=$(lscpu | grep 'Model name' | sed 's/.*: *//')"

# Make sure we got a standard 96-core, 773608 MB Genoa node
NODE="${SLURMD_NODENAME:-$(hostname -s)}"
REALMEM=$(scontrol show node "$NODE" | grep -o 'RealMemory=[0-9]*' | cut -d= -f2)
CORES=$(nproc)
echo "cores=$CORES RealMemory=${REALMEM}MB"
if [ "$REALMEM" != "$EXPECT_MEM" ] || [ "$CORES" -ne "$EXPECT_CORES" ]; then
    echo "Unexpected node (cores=$CORES, RealMemory=$REALMEM), aborting" >&2
    exit 1
fi

# Record the CPU topology the layout relies on (sockets, SMT, L3 groups).
lscpu | grep -E "Socket\(s\)|Thread\(s\) per core|Core\(s\) per socket"
L3_CPU9="$(cat /sys/devices/system/cpu/cpu9/cache/index3/shared_cpu_list 2>/dev/null || echo unknown)"
SOCK_CPU48="$(cat /sys/devices/system/cpu/cpu48/topology/physical_package_id 2>/dev/null || echo unknown)"
echo "L3 shared by cpu9: $L3_CPU9 (expected 6-11); socket of cpu48: $SOCK_CPU48 (expected 1)"
if [ "$L3_CPU9" != "6-11" ]; then
    echo "WARNING: L3 groups are not 6-core blocks; the layout may not match the caches" >&2
fi
if [ "$SOCK_CPU48" != "1" ]; then
    echo "WARNING: cores 48-95 are not socket 1; runs may not be split evenly" >&2
fi

echo "node=$(hostname -s) cores=$CORES RealMemory=${REALMEM}MB job=${JOB} l3_cpu9=$L3_CPU9 socket_cpu48=$SOCK_CPU48" \
    > "$HOME/afl_build/results/node_${JOB}.txt"

# Capacity: socket 0 has its groups 1..7 (group 0 is the OS's), socket 1
# groups 8..15, each with ${#CORE_OFFSETS[@]} usable cores.
NCLUSTERS=$(( CORES / CLUSTER ))
GPS=$(( NCLUSTERS / 2 ))                           # L3 groups per socket
NF=${#FUZZERS[@]}
TOTAL_RUNS=$(( RUNS * NF ))
if [ "$EXCLUSIVE_L3" = 1 ]; then
    # Usable groups, alternating sockets: 1, GPS, 2, GPS+1, ..., GPS-1, 2*GPS-2, 2*GPS-1
    GROUP_ORDER=()
    for (( i = 0; i < GPS; i++ )); do
        [ $(( 1 + i )) -lt "$GPS" ] && GROUP_ORDER+=( $(( 1 + i )) )
        GROUP_ORDER+=( $(( GPS + i )) )
    done
    if [ "$TOTAL_RUNS" -gt "${#GROUP_ORDER[@]}" ]; then
        echo "$RUNS runs x $NF fuzzers = $TOTAL_RUNS runs, but only ${#GROUP_ORDER[@]} L3 groups:" \
             "split over jobs (RUN_OFFSET) or set EXCLUSIVE_L3=0 to share L3 caches" >&2
        exit 1
    fi
else
    RUNS_S0=$(( (RUNS + 1) / 2 )); RUNS_S1=$(( RUNS / 2 ))
    CAP_S0=$(( (GPS - 1) * ${#CORE_OFFSETS[@]} )); CAP_S1=$(( GPS * ${#CORE_OFFSETS[@]} ))
    if [ $(( RUNS_S0 * NF )) -gt "$CAP_S0" ] || [ $(( RUNS_S1 * NF )) -gt "$CAP_S1" ]; then
        echo "$RUNS runs x $NF fuzzers do not fit (socket 0: $CAP_S0 cores, socket 1: $CAP_S1)" >&2
        exit 1
    fi
fi

# Copy files from the build output into a run's private directory $1.
# De-instrumentation rewrites the IR, the target binary / libtarget.a and the
# meta files, so runs must never share them; the others get copies too, so a
# rebuild in $BUILD_OUT cannot change a running campaign. Only the files the
# run needs are copied: 40 copies of the whole output would be large.
copy_run_files() {
    local dst=$1 f; shift
    mkdir -p "$dst/bin"
    for f in "$@"; do
        cp "$BUILD_OUT/$f" "$dst/" \
            || { echo "Missing $BUILD_OUT/$f (run build.slurm)" >&2; return 1; }
    done
}

# run_one <fuzzer> <run number> <core>   (runs as a background subshell, so settings stay private)
run_one() {
    FUZZER="$1"; N="$2"; CORE="$3"

    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    export AFL_SKIP_CPUFREQ=1
    export AFL_NO_UI=1
    export AFL_NO_AFFINITY=1                       # pinning is done by taskset below
    export AFL_FAST_CAL=1 AFL_NO_SYNC=1

    # Start clean: nothing from the submitting shell may switch modes on.
    unset AFL_TRAP_MODE AFL_DISABLE_TRIM AFL_MAP_SIZE OUTPUT_HOME \
          META_DATA_FILE LOOP_THRESHOLD_FILE \
          ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE FOR_DE_INSTRUMENT \
          DE_EDGE_MAX DE_EDGE_ARC DE_CLANGXX DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS \
          LOG_FILE TRAP_PERSIST_CNT \
          FUZZBIOSIS_TARGET_ARGS FUZZBIOSIS_ARCHIVE FUZZBIOSIS_RELINK FUZZBIOSIS_CC \
          FUZZBIOSIS_TRAP_STATE FUZZBIOSIS_DE_ON FUZZBIOSIS_DE_EDGE_MAX \
          FUZZBIOSIS_DE_START FUZZBIOSIS_HANG_CHAIN
    FASTROOT=""
    TARGET=()                                      # what follows "--" on the command line
    FULL_ID="${FUZZER}_${JOB}_${N}"
    tmp_input="$tmp_base/in_${FULL_ID}"
    OUTROOT="$tmp_base/$FULL_ID"

    # Trap runs: record files for the harness, and (with de-instrumentation)
    # the rebuild settings. $1 = 1 for de-instrumentation, 0 for none.
    trap_records() {
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"     # trap-handler record files
        rm -rf "$FASTROOT"; mkdir -p "$FASTROOT"
        if [ "$1" = 1 ]; then
            # Retired ids for the rebuild (FOR_DE_INSTRUMENT=1), and the
            # settings build.slurm wrote for this target (IR file, clang++,
            # link/archive inputs, arc flags).
            export AFL_NO_FASTRESUME=1
            export FOR_DE_INSTRUMENT=1
            export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
            export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
            : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
            export OUTPUT_HOME="$RUNDIR"           # private copy: rebuilds stay private
            # shellcheck disable=SC1090
            source "$RUNDIR/$2.deinstr.env"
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

    case "$FUZZER" in
    aflpp)
        # Stock AFL++ (afl-clang-fast build), trimming on (AFL++ default).
        PROGRAM="pdftotext"; VARIANT="stable"
        wrap="$HOME/afl_build"
        AFL_ROOT="$HOME/afl++"
        FULL_ID="${PROGRAM}_${VARIANT}_${JOB}_${N}"
        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RESULTS_DIR="$wrap/results"
        BIN_DIR="$tmp_base/bin_${FULL_ID}"
        WORK_DIR="$tmp_base/work_${FULL_ID}"
        export PATH="$AFL_ROOT/bin:$PATH"
        export AFL_PATH="$AFL_ROOT/lib/afl"
        mkdir -p "$tmp_input" "$BIN_DIR" "$WORK_DIR" "$OUTROOT" "$RESULTS_DIR"

        SUT="$BIN_DIR/$PROGRAM.$VARIANT"
        cp "$wrap/$PROGRAM.$VARIANT" "$SUT"; chmod +x "$SUT"
        [ -x "$SUT" ] || { echo "Missing binary: $SUT" >&2; return 1; }
        FUZZ_BIN="$AFL_ROOT/bin/afl-fuzz"
        TARGET=("$SUT" "${TARGET_ARGV[@]}")
        cd "$WORK_DIR"
        ;;

    cgt_block|cgt_block_de|cgt_edge|cgt_edge_de|cgt_all|cgt_all_de|reentrant_ipc)
        # 1-7: separate target binary, fork-server afl-fuzz ("fuzzer" branch).
        case "$FUZZER" in
        reentrant_ipc) ELF="ipc_persisent"; DEINSTR=0 ;;
        *_de)          lvl="${FUZZER#cgt_}"; lvl="${lvl%_de}"
                       ELF="ipc_forkserver_$lvl"; DEINSTR=1 ;;
        *)             ELF="ipc_forkserver_${FUZZER#cgt_}"; DEINSTR=0 ;;
        esac
        AFLPP_IPC_DIR="$(cd "$INSTR/../AFLplusplus-fuzzer" && pwd)" \
            || { echo "Missing AFL++ worktree: $INSTR/../AFLplusplus-fuzzer (run build.slurm)" >&2; return 1; }
        [ -x "$AFLPP_IPC_DIR/afl-fuzz" ] \
            || { echo "Missing $AFLPP_IPC_DIR/afl-fuzz (run build.slurm)" >&2; return 1; }

        RUNDIR="$tmp_base/run_${FULL_ID}"; rm -rf "$RUNDIR"
        files=("$ELF.elf")
        if [ "$DEINSTR" = 1 ]; then
            files+=("$ELF.ll" "$ELF.deinstr.env" remove_edge shared.bc forkserver.bc)
        fi
        copy_run_files "$RUNDIR" "${files[@]}" || return 1
        cp "$AFLPP_IPC_DIR/afl-fuzz" "$RUNDIR/bin/"
        FUZZ_BIN="$RUNDIR/bin/afl-fuzz"

        RESULTS_DIR="$RESULTS_BASE/$FULL_ID"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR"
        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball
        export AFL_TRAP_MODE=1
        export AFL_TRAP_DET="${AFL_TRAP_DET:-critical}"   # deterministic style
        export AFL_MAP_SIZE=65536
        trap_records "$DEINSTR" "$ELF"

        # The harness takes the input path; it builds the target's arguments
        # from FUZZBIOSIS_TARGET_ARGS. De-instrumentation replaces this file:
        # it must be the private copy.
        export FUZZBIOSIS_TARGET_ARGS="$TARGET_ARGS"
        TARGET=("$RUNDIR/$ELF.elf" @@)
        cd "$RUNDIR"
        ;;

    reentrant_inproc|fuzzbiosis)
        # 8-9: target linked into afl-fuzz ("fuzzbiosis" branch). The same
        # afl-fuzz; 9 adds the de-instrumentation settings.
        [ "$FUZZER" = fuzzbiosis ] && DEINSTR=1 || DEINSTR=0
        AFLPP_DIR="$(cd "$INSTR/../AFLplusplus" && pwd)" \
            || { echo "Missing AFL++ checkout: $INSTR/../AFLplusplus" >&2; return 1; }
        for f in afl-fuzz afl-fuzz-relink.sh; do
            [ -x "$AFLPP_DIR/$f" ] || { echo "Missing $AFLPP_DIR/$f (run build.slurm)" >&2; return 1; }
        done

        RUNDIR="$tmp_base/run_${FULL_ID}"; rm -rf "$RUNDIR"
        files=()
        if [ "$DEINSTR" = 1 ]; then
            files+=(fuzzbiosis.ll fuzzbiosis.deinstr.env fuzzbiosis-archive.sh
                    remove_edge fuzzbiosis.o track.o)
        fi
        copy_run_files "$RUNDIR" "${files[@]}" || return 1
        # Private afl-fuzz: de-instrumentation relinks afl-fuzz over its own
        # file and re-executes it, and a hang restarts it from that file.
        cp "$AFLPP_DIR/afl-fuzz" "$RUNDIR/bin/"
        FUZZ_BIN="$RUNDIR/bin/afl-fuzz"

        RESULTS_DIR="$RESULTS_BASE/$FULL_ID"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR"
        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball

        # Trap mode: a tree that still gates it on AFL_TRAP_MODE needs it set
        # (otherwise "No instrumentation detected"); the trap-only build
        # ignores it.
        export AFL_TRAP_MODE=1
        export AFL_TRAP_DET="${AFL_TRAP_DET:-critical}"   # deterministic style
        # Written by build.slurm: larger for targets with many probes.
        AFL_MAP_SIZE="$(cat "$BUILD_OUT/afl_map_size" 2>/dev/null || echo 65536)"
        export AFL_MAP_SIZE
        # The target's own arguments: @@ = the in-memory input file.
        export FUZZBIOSIS_TARGET_ARGS="$TARGET_ARGS"
        trap_records "$DEINSTR" fuzzbiosis

        TARGET=(/proc/self/exe)                    # the target lives inside afl-fuzz
        cd "$RUNDIR"
        ;;
    *)
        echo "Unknown fuzzer: $FUZZER" >&2
        return 1
        ;;
    esac
    cp -rf "$INSTR/testcases/pdf/." "$tmp_input/"

    [ -d "$tmp_input" ] && [ -n "$(ls -A "$tmp_input")" ] || { echo "Empty seed dir: $tmp_input" >&2; return 1; }
    [ -x "$FUZZ_BIN" ] || { echo "Missing afl-fuzz: $FUZZ_BIN" >&2; return 1; }

    echo "run=$FULL_ID core=$CORE node=$(hostname -s) afl-fuzz=$FUZZ_BIN target=${TARGET[*]}"

    FUZZ_PID=""
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # No -z: deterministic stages on. In trap mode AFL_TRAP_DET picks the
    # style (critical unless the caller sets another).
    # SIGINT makes afl-fuzz write its final stats before exiting.
    rc=0
    taskset -c "$CORE" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "$FUZZ_BIN" -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
        "${TARGET[@]}" &
    FUZZ_PID=$!
    wait "$FUZZ_PID" || rc=$?
    wait "$FUZZ_PID" 2>/dev/null || true
    trap - TERM INT
    echo "afl-fuzz exited with code $rc (124 = reached time limit)"

    stats="$OUTROOT/default/fuzzer_stats"          # AFL++ writes into default/
    [ -f "$stats" ] && cp "$stats" "$RESULTS_DIR/fuzzer_stats_$FULL_ID" || true
    plot="$OUTROOT/default/plot_data"
    [ -f "$plot" ] && cp "$plot" "$RESULTS_DIR/plot_data_$FULL_ID" || true

    # The trap-handler record files live in tmpfs, outside OUTROOT: copy them
    # in before archiving, or they are lost when the node's /tmp is cleaned.
    if [ -n "$FASTROOT" ] && [ -d "$FASTROOT" ]; then
        cp -r "$FASTROOT" "$OUTROOT/trap_records" || true
    fi
    tar -C "$(dirname "$OUTROOT")" -czf "$RESULTS_DIR/$FULL_ID.out.tar.gz" "$FULL_ID" || true
}

# Launch (layout: see the header). Exclusive: run k takes GROUP_ORDER[k].
# Shared: j0 / j1 count the runs placed on each socket so far; socket 0 uses
# groups 1..GPS-1, socket 1 groups GPS..2*GPS-1.
LAYOUT="$HOME/afl_build/results/layout_${JOB}.txt"
: > "$LAYOUT"
echo "layout: $([ "$EXCLUSIVE_L3" = 1 ] && echo 'one L3 group per run' || echo 'shared L3 groups')" | tee -a "$LAYOUT"
PIDS=()
j0=0; j1=0; k=0
for r in $(seq 1 "$RUNS"); do
    n=$(( RUN_OFFSET + r ))
    sock=$(( (r - 1) % 2 ))
    for f in "${FUZZERS[@]}"; do
        if [ "$EXCLUSIVE_L3" = 1 ]; then
            group=${GROUP_ORDER[k]}; k=$(( k + 1 ))
            sock=$(( group / GPS ))
            core=$(( CLUSTER * group + CORE_OFFSETS[0] ))
        else
            if [ "$sock" = 0 ]; then
                j=$j0; j0=$(( j0 + 1 )); first=1;    ng=$(( GPS - 1 ))
            else
                j=$j1; j1=$(( j1 + 1 )); first=$GPS; ng=$GPS
            fi
            group=$(( first + j % ng ))
            core=$(( CLUSTER * group + CORE_OFFSETS[j / ng] ))
        fi
        echo "run $n $f: socket $sock, L3 group $group, core $core" | tee -a "$LAYOUT"
        run_one "$f" "$n" "$core" > "./logs/${f}_${JOB}_run${n}.log" 2>&1 &
        PIDS+=($!)
    done
done

trap 'kill -TERM "${PIDS[@]}" 2>/dev/null || true' TERM INT
for p in "${PIDS[@]}"; do wait "$p" || true; done
echo "All runs finished."
