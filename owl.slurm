#!/bin/bash
#SBATCH --job-name=fuzz_owl
#SBATCH --partition=normal_q
#SBATCH --account=fuzzing
#SBATCH --time=25:30:00
#SBATCH --constraint=avx512
#SBATCH --exclude=owl[161-168]
#SBATCH --nodes=1
#SBATCH --exclusive
#SBATCH --mem=0
#SBATCH --output=./logs/fuzz_owl-%A_%a.log
#SBATCH --error=./logs/fuzz_owl-%A_%a.log
#SBATCH --array=1-4
# Owl cluster. Four nodes (array tasks 1-4), one run of each fuzzer per node:
# 4 runs per fuzzer in total, run N on array task N.
# Usage: mkdir -p logs && sbatch fuzz_owl.slurm
#   short test: FUZZ_SECONDS=900 sbatch --time=00:30:00 fuzz_owl.slurm
#
# Seven fuzzers, every run pinned to its own core:
#   aflpp_no       stock AFL++ on pdftotext.stable, trimming disabled (AFL_DISABLE_TRIM=1)
#   aflpp          stock AFL++ on pdftotext.stable  (fork per input)
#   aflpp_persist  stock AFL++ on pdftotext.persist (persistent, __AFL_LOOP)
#   forkserver     AFL++ trap mode, fork-server harness, no de-instrumentation
#   deforkserver   AFL++ trap mode, fork-server harness + de-instrumentation
#   single         AFL++ trap mode, persistent closure harness
#   de_single      AFL++ trap mode, persistent closure harness + de-instrumentation
#
# Nodes: the 160 standard Owl compute nodes owl[001-160], 2x AMD EPYC 9454
# (Genoa): 2 sockets x 48 cores = 96 cores, no SMT, 773608 MB. Selected with
# --constraint=avx512; owl[161-168] also have avx512 but are 3 TB large-memory
# nodes (some with 128 cores), so they are excluded.
#
# Core layout: the EPYC 9454 has 8 chiplets per socket with 6 cores enabled
# each, and each chiplet's 6 cores share one 32 MB L3 cache (0-5, 6-11, ...,
# confirmed on owl041): 16 groups, 8 per socket (cores 0-47 = socket 0,
# 48-95 = socket 1). Group 0 (cores 0-5) is left idle: core 0 runs the OS
# and this script. Each node runs 7 instances (one of each fuzzer) on every
# other group, so every run has its own core AND its own L3 cache, with an
# idle group between neighbours. Even array tasks mirror the layout, so each
# fuzzer gets 2 runs on each socket and 2 different L3 groups over the 4 nodes.
#
#          aflpp_no aflpp aflpp_persist forkserver deforkserver single de_single
#   run1 (task 1):   7    19            31         43           55     67        79
#   run2 (task 2):  85    73            61         49           37     25        13
#   run3 (task 3):   7    19            31         43           55     67        79
#   run4 (task 4):  85    73            61         49           37     25        13
set -uo pipefail
RUNS=1                                             # runs of each fuzzer per node (x4 nodes)
FUZZERS=(aflpp_no aflpp aflpp_persist forkserver deforkserver single de_single)
CLUSTER=6                                          # cores per L3 group (EPYC 9454: 6 per chiplet)
EXPECT_CORES=96
EXPECT_MEM=773608                                  # MB, standard owl[001-160] node
FUZZ_SECONDS="${FUZZ_SECONDS:-$((24*60*60))}"      # default 24 hours
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
# Job id shared by all array tasks, and run-number offset so tasks don't reuse numbers
JOB="${SLURM_ARRAY_JOB_ID:-${SLURM_JOB_ID:-0}}"
TASK="${SLURM_ARRAY_TASK_ID:-1}"
RUN_OFFSET=$(( RUNS * (TASK - 1) ))
module load GCCcore/14.3.0 LLVM/20.1.8-GCCcore-14.3.0
mkdir -p ./logs "$HOME/afl_build/results"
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
    echo "WARNING: L3 groups are not 6-core blocks; runs may share caches" >&2
fi
if [ "$SOCK_CPU48" != "1" ]; then
    echo "WARNING: cores 48-95 are not socket 1; runs may not be split evenly" >&2
fi

echo "node=$(hostname -s) cores=$CORES RealMemory=${REALMEM}MB job=${JOB} task=${TASK} l3_cpu9=$L3_CPU9 socket_cpu48=$SOCK_CPU48" \
    > "$HOME/afl_build/results/node_${JOB}_${TASK}.txt"

# One run per L3 group, group 0 excluded: need TOTAL <= NCLUSTERS - 1.
TOTAL=$(( RUNS * ${#FUZZERS[@]} ))
NCLUSTERS=$(( CORES / CLUSTER ))
if [ "$TOTAL" -gt $(( NCLUSTERS - 1 )) ]; then
    echo "$TOTAL runs need $TOTAL L3 groups besides group 0, node has $(( NCLUSTERS - 1 ))" >&2
    exit 1
fi

# run_one <fuzzer> <run 1..RUNS> <core>   (runs as a background subshell, so settings stay private)
run_one() {
    FUZZER="$1"; N=$(( RUN_OFFSET + $2 )); CORE="$3"

    export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
    export AFL_SKIP_CPUFREQ=1
    export AFL_NO_UI=1
    export AFL_NO_AFFINITY=1                       # pinning is done by taskset below
    export AFL_FAST_CAL=1 AFL_NO_SYNC=1

    # Start clean: nothing from the submitting shell may switch modes on.
    unset AFL_TRAP_MODE AFL_DISABLE_TRIM OUTPUT_HOME \
          META_DATA_FILE LOOP_THRESHOLD_FILE \
          ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE FOR_DE_INSTRUMENT \
          DE_EDGE_MAX DE_EDGE_ARC DE_CLANGXX DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS \
          LOG_FILE TRAP_PERSIST_CNT
    FASTROOT=""

    case "$FUZZER" in
    aflpp_no|aflpp|aflpp_persist)
        # Stock AFL++ (normal instrumentation, afl-clang-fast builds).
        # aflpp_persist uses the __AFL_LOOP build; afl-fuzz detects persistent
        # mode from the binary, the command line is the same.
        # VARIANT picks the binary, TAG names the run. aflpp_no uses the same
        # pdftotext.stable binary as aflpp; the only difference is that
        # afl-fuzz skips trimming (AFL_DISABLE_TRIM=1).
        case "$FUZZER" in
        aflpp_no)
            VARIANT="stable"; TAG="stable_no_trim"
            export AFL_DISABLE_TRIM=1 ;;
        aflpp)
            VARIANT="stable"; TAG="stable" ;;
        aflpp_persist)
            VARIANT="persist"; TAG="persist" ;;
        esac
        PROGRAM="pdftotext"
        wrap="$HOME/afl_build"
        AFL_ROOT="$HOME/afl++"
        FULL_ID="${PROGRAM}_${TAG}_${JOB}_${N}"
        RESULTS_DIR="$wrap/results"
        tmp_input="$tmp_base/in_${FULL_ID}"
        BIN_DIR="$tmp_base/bin_${FULL_ID}"
        WORK_DIR="$tmp_base/work_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        export PATH="$AFL_ROOT/bin:$PATH"
        export AFL_PATH="$AFL_ROOT/lib/afl"
        mkdir -p "$tmp_input" "$BIN_DIR" "$WORK_DIR" "$OUTROOT" "$RESULTS_DIR"

        SUT="$BIN_DIR/$PROGRAM.$VARIANT"
        cp "$wrap/$PROGRAM.$VARIANT" "$SUT"; chmod +x "$SUT"
        FUZZ_BIN="$AFL_ROOT/bin/afl-fuzz"
        cd "$WORK_DIR"
        ;;
    forkserver|deforkserver|single|de_single)
        # Trap-mode AFL++: all four share one build. build.sh (wrap=$HOME/instrument
        # on arc) puts both oracles (forkserver.oracle, persistent.oracle) and
        # everything the de-instrumentation relink needs into $wrap/output.
        # The patched AFL++ checkout is the sibling directory ../AFLplusplus.
        wrap="$HOME/instrument"
        AFLPP_DIR="$(cd "$wrap/../AFLplusplus" && pwd)" \
            || { echo "Missing AFL++ checkout: $wrap/../AFLplusplus" >&2; return 1; }
        export AFL_TRAP_MODE=1
        case "$FUZZER" in
        forkserver)
            runner="$wrap/forkserver"
            FULL_ID="forkserver_aflpp_${JOB}_${N}" ;;
        deforkserver)
            runner="$wrap/deforkserver"
            FULL_ID="de_forkserver_aflpp_${JOB}_${N}" ;;
        single)
            runner="$wrap/single"
            FULL_ID="single_aflpp_${JOB}_${N}"
            export TRAP_PERSIST_CNT=1000000 ;;     # inputs per child (same as ClosureX)
        de_single)
            runner="$wrap/desingle"
            FULL_ID="de_single_aflpp_${JOB}_${N}"
            export TRAP_PERSIST_CNT=1000000 ;;     # same as single
        esac
        output="$runner/output_${JOB}_${N}"        # per-run copy (de-instrumentation rewrites it)
        rm -rf "$output"; mkdir -p "$output"
        cp -r "$wrap/output/." "$output/"          # oracles, .bc, .ll, remove_edge, runtime .o

        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RESULTS_DIR="$output/results"
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"     # trap-handler record files, every trap variant
        rm -rf "$FASTROOT"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"

        export LOG_FILE="$OUTROOT/fuzzer_log_file" # harness log, ends up in the tarball

        # Which harness: fork server or persistent closure.
        if [ "$FUZZER" = single ] || [ "$FUZZER" = de_single ]; then
            SUT="$output/persistent.oracle"
            HARNESS_BC="$output/persistent.bc"
        else
            SUT="$output/forkserver.oracle"
            HARNESS_BC="$output/forkserver.bc"
        fi

        if [ "$FUZZER" = deforkserver ] || [ "$FUZZER" = de_single ]; then
            # De-instrumentation: the harness writes trap ids here (shared.c,
            # FOR_DE_INSTRUMENT=1) and afl-fuzz's rebuild reads them.
            export FOR_DE_INSTRUMENT=1
            export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
            export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
            : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
            export OUTPUT_HOME="$output"           # per-run copy: rebuilds stay private
            export DE_EDGE_MAX=4000
            export DE_EDGE_ARC=1                   # bfd + --image-base, like the arc build
            export BASE_ADDRESS=0x400000
            # IR that remove_edge rewrites, relative to OUTPUT_HOME.
            if [ "$FUZZER" = de_single ]; then
                export DE_IR_FILE="main.persistent.ll"
            else
                export DE_IR_FILE="main.forkserver.ll"
            fi
            export DE_CLANGXX="$(llvm-config --bindir)/clang++"   # same clang as the build

            # afl-fuzz links only the IR; everything else comes from
            # DE_LINK_EXTRA: the split harness (shared.bc + this variant's
            # harness .bc), plus for the persistent harness the closure
            # runtime and the same --wrap flags as build.sh (WRAP_FLAGS).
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
        else
            # Oracle only: the harness writes trap addresses here (shared.c,
            # FOR_DE_INSTRUMENT unset). Nothing is rebuilt.
            export ORACLE_META_DATA_FILE="$FASTROOT/oracle_fuzzer_meta_data.txt"
            export ORACLE_LOOP_THRESHOLD_FILE="$FASTROOT/oracle_fuzzer_loop_threshold.txt"
            : > "$ORACLE_META_DATA_FILE"; : > "$ORACLE_LOOP_THRESHOLD_FILE"
        fi

        FUZZ_BIN="$AFLPP_DIR/afl-fuzz"             # the patched afl-fuzz
        cd "$wrap"
        ;;
    *)
        echo "Unknown fuzzer: $FUZZER" >&2
        return 1
        ;;
    esac
    cp -rf "$HOME/instrument/testcases/pdf/." "$tmp_input/"

    [ -d "$tmp_input" ] && [ -n "$(ls -A "$tmp_input")" ] || { echo "Empty seed dir: $tmp_input" >&2; return 1; }
    [ -x "$SUT" ]      || { echo "Missing binary: $SUT" >&2; return 1; }
    [ -x "$FUZZ_BIN" ] || { echo "Missing afl-fuzz: $FUZZ_BIN" >&2; return 1; }

    echo "run=$FULL_ID core=$CORE node=$(hostname -s) afl-fuzz=$FUZZ_BIN sut=$SUT"

    FUZZ_PID=""
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # All seven are AFL++: -z = no deterministic stages (-d is deprecated),
    # SIGINT makes afl-fuzz write its final stats before exiting.
    # pdftotext needs "@@ /dev/null" (input, output); the harness ignores the 2nd arg.
    rc=0
    taskset -c "$CORE" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "$FUZZ_BIN" -z -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
        "$SUT" @@ /dev/null &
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

# Launch. Slot s (0..TOTAL-1) goes to L3 group 1 + s * (NCLUSTERS-1) / TOTAL,
# spreading the 7 runs evenly over groups 1..15 (group 0 stays idle); the run
# uses core 1 of its group. With 7 runs that is groups 1,3,5,7 on socket 0
# and 9,11,13 on socket 1.
# Even array tasks mirror the layout (group g -> NCLUSTERS-1-g): a fuzzer on
# socket 0 in odd tasks is on socket 1 in even tasks and vice versa, so over
# the 4 nodes every fuzzer gets 2 runs on each socket.
NF=${#FUZZERS[@]}
PIDS=()
for r in $(seq 1 "$RUNS"); do
    for i in $(seq 0 $(( NF - 1 ))); do
        f="${FUZZERS[$i]}"
        slot=$(( (r - 1) * NF + i ))
        cluster=$(( 1 + slot * (NCLUSTERS - 1) / TOTAL ))
        if [ $(( TASK % 2 )) -eq 0 ]; then
            cluster=$(( NCLUSTERS - 1 - cluster ))
        fi
        core=$(( CLUSTER * cluster + 1 ))
        run_one "$f" "$r" "$core" > "./logs/${f}_${JOB}_run$(( RUN_OFFSET + r )).log" 2>&1 &
        PIDS+=($!)
    done
done

trap 'kill -TERM "${PIDS[@]}" 2>/dev/null || true' TERM INT
for p in "${PIDS[@]}"; do wait "$p" || true; done
echo "All runs finished."
