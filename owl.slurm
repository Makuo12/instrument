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
# Owl cluster. One node, two runs of each fuzzer (12 runs in total).
# Usage: mkdir -p logs && sbatch fuzz_owl.slurm
#   short test: FUZZ_SECONDS=900 sbatch --time=00:30:00 fuzz_owl.slurm
#
# Six fuzzers, every run pinned to its own core:
#   aflpp          stock AFL++ on pdftotext.stable  (fork per input)
#   aflpp_persist  stock AFL++ on pdftotext.persist (persistent, __AFL_LOOP)
#   trap_fsrv      trap probes, fork server, no de-instrumentation
#                  (ipc_forkserver.elf, afl-fuzz from the "fuzzer" branch)
#   trap_fsrv_de   trap probes, fork server, with de-instrumentation
#                  (ipc_forkserver.elf, afl-fuzz from the "fuzzer" branch)
#   trap_persist   trap probes, persistent fork server + state reset, no
#                  de-instrumentation (ipc_persisent.elf, "fuzzer" branch)
#   fuzzbiosis     trap probes + de-instrumentation, state reset, target
#                  linked into afl-fuzz (single process, "fuzzbiosis" branch)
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
# and this script. The 12 runs go to 12 of the other 15 groups, so every run
# has its own core AND its own L3 cache. Run 1 of every fuzzer is on
# socket 0, run 2 on socket 1, so each fuzzer sees both sockets equally:
#
#                 aflpp aflpp_persist trap_fsrv trap_fsrv_de trap_persist fuzzbiosis
#   run 1 group:    1        2            3          4            6           7
#         core:     7       13           19         25           37          43
#   run 2 group:    8        9           11         12           13          14
#         core:    49       55           67         73           79          85
#
# A de-instrumentation rebuild (clang, archive, relink) is a child of the
# fuzzer and inherits its taskset pinning: it runs on the run's own core,
# so its cost counts against that run only.
set -uo pipefail
RUNS=2                                             # runs of each fuzzer on this node
FUZZERS=(aflpp aflpp_persist trap_fsrv trap_fsrv_de trap_persist fuzzbiosis)
CLUSTER=6                                          # cores per L3 group (EPYC 9454: 6 per chiplet)
EXPECT_CORES=96
EXPECT_MEM=773608                                  # MB, standard owl[001-160] node
FUZZ_SECONDS="${FUZZ_SECONDS:-$((24*60*60))}"      # default 24 hours
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
JOB="${SLURM_JOB_ID:-0}"
RUN_OFFSET=0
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

echo "node=$(hostname -s) cores=$CORES RealMemory=${REALMEM}MB job=${JOB} l3_cpu9=$L3_CPU9 socket_cpu48=$SOCK_CPU48" \
    > "$HOME/afl_build/results/node_${JOB}.txt"

# One run per L3 group, group 0 excluded: need TOTAL <= NCLUSTERS - 1.
TOTAL=$(( RUNS * ${#FUZZERS[@]} ))
NCLUSTERS=$(( CORES / CLUSTER ))
if [ "$TOTAL" -gt $(( NCLUSTERS - 1 )) ]; then
    echo "$TOTAL runs need $TOTAL L3 groups besides group 0, node has $(( NCLUSTERS - 1 ))" >&2
    exit 1
fi

# Per-run copy of the build output ($wrap/output from build.slurm) into $1.
# De-instrumentation rewrites the IR, the target binary / libtarget.a and the
# meta files in it, so runs must never share one. The other runs get a copy
# too, so a rebuild in $wrap/output cannot change a running campaign.
copy_build_output() {
    local dst=$1
    rm -rf "$dst"; mkdir -p "$dst/bin"
    cp -r "$HOME/instrument/output/." "$dst/"
}

# run_one <fuzzer> <run 1..RUNS> <core>   (runs as a background subshell, so settings stay private)
run_one() {
    FUZZER="$1"; N=$(( RUN_OFFSET + $2 )); CORE="$3"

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

    case "$FUZZER" in
    aflpp|aflpp_persist)
        # Stock AFL++ (normal instrumentation, afl-clang-fast builds).
        # aflpp_persist uses the __AFL_LOOP build; afl-fuzz detects persistent
        # mode from the binary, the command line is the same.
        case "$FUZZER" in
        aflpp)         VARIANT="stable";  TAG="stable" ;;
        aflpp_persist) VARIANT="persist"; TAG="persist" ;;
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
        [ -x "$SUT" ] || { echo "Missing binary: $SUT" >&2; return 1; }
        FUZZ_BIN="$AFL_ROOT/bin/afl-fuzz"
        TARGET=("$SUT" @@ /dev/null)
        cd "$WORK_DIR"
        ;;
    trap_fsrv|trap_fsrv_de|trap_persist)
        # The trap targets build.slurm makes for the fork-server afl-fuzz
        # (branch "fuzzer", in the worktree ../AFLplusplus-fuzzer).
        case "$FUZZER" in
        trap_fsrv)    ELF="ipc_forkserver"; DEINSTR=0 ;;
        trap_fsrv_de) ELF="ipc_forkserver"; DEINSTR=1 ;;
        trap_persist) ELF="ipc_persisent";  DEINSTR=0 ;;
        esac
        wrap="$HOME/instrument"
        AFLPP_IPC_DIR="$(cd "$wrap/../AFLplusplus-fuzzer" && pwd)" \
            || { echo "Missing AFL++ worktree: $wrap/../AFLplusplus-fuzzer (run build.slurm)" >&2; return 1; }
        [ -x "$AFLPP_IPC_DIR/afl-fuzz" ] \
            || { echo "Missing $AFLPP_IPC_DIR/afl-fuzz (run build.slurm)" >&2; return 1; }
        FULL_ID="${FUZZER}_${JOB}_${N}"

        output="$wrap/runs/output_${FULL_ID}"
        copy_build_output "$output"
        need=("$ELF.elf")
        if [ "$DEINSTR" = 1 ]; then
            need+=("$ELF.ll" "$ELF.deinstr.env" remove_edge shared.bc forkserver.bc)
        fi
        for f in "${need[@]}"; do
            [ -e "$output/$f" ] || { echo "Missing $output/$f (run build.slurm)" >&2; return 1; }
        done

        # Per-run copy of afl-fuzz, so a rebuild of the worktree cannot
        # change a running campaign.
        cp "$AFLPP_IPC_DIR/afl-fuzz" "$output/bin/"
        FUZZ_BIN="$output/bin/afl-fuzz"

        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RESULTS_DIR="$output/results"
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"     # trap-handler record files
        rm -rf "$FASTROOT"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"

        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball
        export AFL_TRAP_MODE=1
        export AFL_MAP_SIZE=65536

        if [ "$DEINSTR" = 1 ]; then
            # Retired ids for the rebuild (shared.c, FOR_DE_INSTRUMENT=1), and
            # the rebuild settings build.slurm wrote for this target: IR file,
            # clang++, harness files + libraries, arc link flags.
            export FOR_DE_INSTRUMENT=1
            export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
            export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
            : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
            export OUTPUT_HOME="$output"           # per-run copy: rebuilds stay private
            # shellcheck disable=SC1090
            source "$output/$ELF.deinstr.env"
            export DE_EDGE_MAX=4000
        else
            # No de-instrumentation: the harness still needs its record files
            # (oracle mode: probe addresses). OUTPUT_HOME / DE_IR_FILE stay
            # unset, so afl-fuzz leaves de-instrumentation off.
            export ORACLE_META_DATA_FILE="$FASTROOT/oracle_meta_data.txt"
            export ORACLE_LOOP_THRESHOLD_FILE="$FASTROOT/oracle_loop_threshold.txt"
            : > "$ORACLE_META_DATA_FILE"; : > "$ORACLE_LOOP_THRESHOLD_FILE"
        fi

        # The harness takes the input path; it adds /dev/null for pdftotext
        # itself (target_main(argv0, input, /dev/null)). De-instrumentation
        # replaces this file, so it must be the per-run copy.
        TARGET=("$output/$ELF.elf" @@)
        cd "$output"
        ;;
    fuzzbiosis)
        # build.slurm (wrap=$HOME/instrument on arc) leaves the parts the
        # de-instrumentation rebuild needs in $wrap/output, and builds the
        # Fuzzbiosis afl-fuzz (target linked in) in the patched AFL++
        # checkout, the sibling directory ../AFLplusplus (branch fuzzbiosis).
        wrap="$HOME/instrument"
        AFLPP_DIR="$(cd "$wrap/../AFLplusplus" && pwd)" \
            || { echo "Missing AFL++ checkout: $wrap/../AFLplusplus" >&2; return 1; }
        for f in afl-fuzz afl-fuzz-relink.sh; do
            [ -x "$AFLPP_DIR/$f" ] || { echo "Missing $AFLPP_DIR/$f (run build.slurm)" >&2; return 1; }
        done
        [ -x "$wrap/fuzzbiosis-archive.sh" ] \
            || { echo "Missing $wrap/fuzzbiosis-archive.sh" >&2; return 1; }
        FULL_ID="fuzzbiosis_${JOB}_${N}"

        # Per-run copy of the build output: de-instrumentation rewrites the
        # IR, the meta files and libtarget.a in it.
        output="$wrap/fuzzbiosis/output_${JOB}_${N}"
        copy_build_output "$output"
        for f in fuzzbiosis.ll remove_edge fuzzbiosis.o track.o; do
            [ -e "$output/$f" ] || { echo "Missing $output/$f (run build.slurm)" >&2; return 1; }
        done

        # Per-run copy of afl-fuzz: de-instrumentation relinks afl-fuzz over
        # its own file and re-executes it, so runs must never share one.
        # The two scripts it runs are looked up next to it: the relink
        # script from the AFL++ checkout, the archive tool from $wrap.
        cp "$AFLPP_DIR/afl-fuzz" "$AFLPP_DIR/afl-fuzz-relink.sh" \
           "$wrap/fuzzbiosis-archive.sh" "$output/bin/"
        FUZZ_BIN="$output/bin/afl-fuzz"

        tmp_input="$tmp_base/in_${FULL_ID}"
        OUTROOT="$tmp_base/$FULL_ID"
        RESULTS_DIR="$output/results"
        FASTROOT="$tmpfs_base/${FULL_ID}_fast"     # trap-handler record files
        rm -rf "$FASTROOT"
        mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"

        export LOG_FILE="$OUTROOT/fuzzer_log_file" # trap runtime log, ends up in the tarball

        # Trap mode: the in-process build runs only trap targets. A tree that
        # still gates trap mode on AFL_TRAP_MODE needs it set (without it,
        # afl-fuzz treats the target as a normal AFL++ target and stops with
        # "No instrumentation detected"); the trap-only build ignores it.
        export AFL_TRAP_MODE=1

        # The target's own arguments: @@ = the in-memory input file.
        export FUZZBIOSIS_TARGET_ARGS="@@ /dev/null"

        # De-instrumentation: the trap handler writes retired ids here
        # (fuzzbiosis_shared.c, FOR_DE_INSTRUMENT=1) and the rebuild reads them.
        export FOR_DE_INSTRUMENT=1
        export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
        export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
        : > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
        export OUTPUT_HOME="$output"               # per-run copy: rebuilds stay private
        export DE_EDGE_MAX=4000
        export AFL_MAP_SIZE=65536
        export DE_IR_FILE="fuzzbiosis.ll"          # relative to OUTPUT_HOME
        export DE_CLANGXX="$(llvm-config --bindir)/clang++"   # same clang as the build
        # Runtime objects every rebuilt libtarget.a must contain. The link
        # flags (non-PIE, bfd, image base) are baked into afl-fuzz-relink.sh.
        export DE_LINK_EXTRA="$output/fuzzbiosis.o $output/track.o"

        TARGET=(/proc/self/exe)                    # the target lives inside afl-fuzz
        cd "$wrap"
        ;;
    *)
        echo "Unknown fuzzer: $FUZZER" >&2
        return 1
        ;;
    esac
    cp -rf "$HOME/instrument/testcases/pdf/." "$tmp_input/"

    [ -d "$tmp_input" ] && [ -n "$(ls -A "$tmp_input")" ] || { echo "Empty seed dir: $tmp_input" >&2; return 1; }
    [ -x "$FUZZ_BIN" ] || { echo "Missing afl-fuzz: $FUZZ_BIN" >&2; return 1; }

    echo "run=$FULL_ID core=$CORE node=$(hostname -s) afl-fuzz=$FUZZ_BIN target=${TARGET[*]}"

    FUZZ_PID=""
    trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

    # All six are AFL++: -z = no deterministic stages (-d is deprecated),
    # SIGINT makes afl-fuzz write its final stats before exiting.
    rc=0
    taskset -c "$CORE" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
        "$FUZZ_BIN" -z -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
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

# Launch. Slot s (0..TOTAL-1) goes to L3 group 1 + s * (NCLUSTERS-1) / TOTAL,
# spreading the runs evenly over groups 1..15 (group 0 stays idle); the run
# uses core 1 of its group. Slots go run by run, so with 6 fuzzers x 2 runs
# run 1 of every fuzzer lands on socket 0 and run 2 on socket 1 (see the
# table at the top).
NF=${#FUZZERS[@]}
PIDS=()
for r in $(seq 1 "$RUNS"); do
    for i in $(seq 0 $(( NF - 1 ))); do
        f="${FUZZERS[$i]}"
        slot=$(( (r - 1) * NF + i ))
        cluster=$(( 1 + slot * (NCLUSTERS - 1) / TOTAL ))
        core=$(( CLUSTER * cluster + 1 ))
        run_one "$f" "$r" "$core" > "./logs/${f}_${JOB}_run$(( RUN_OFFSET + r )).log" 2>&1 &
        PIDS+=($!)
    done
done

trap 'kill -TERM "${PIDS[@]}" 2>/dev/null || true' TERM INT
for p in "${PIDS[@]}"; do wait "$p" || true; done
echo "All runs finished."
