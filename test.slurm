#!/bin/bash
#SBATCH --job-name=fuzz_test
#SBATCH --partition=normal_q
#SBATCH --account=fuzzing
#SBATCH --constraint=amd
#SBATCH --time=00:30:00
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --output=./logs/fuzz_test-%j.log
#SBATCH --error=./logs/fuzz_test-%j.log
# Test run: Fuzzbiosis only, once, on a shared node (no --exclusive).
# Usage: mkdir -p logs && sbatch test.slurm
#   other duration: FUZZ_SECONDS=3600 sbatch --time=01:15:00 test.slurm
#
# 2 CPUs are requested: afl-fuzz is pinned to the first one, the second
# leaves room for this script and the de-instrumentation relinks.
#
# The reset log (FUZZBIOSIS_RESET_LOG) is on, so the result shows what each
# reset had to clean up; it ends up in the tarball as reset_log.
set -uo pipefail
FUZZ_SECONDS="${FUZZ_SECONDS:-900}"                # default 15 minutes
tmp_base="${TMPDIR:-/tmp}"
tmpfs_base="${TMPFS:-/tmp}"
JOB="${SLURM_JOB_ID:-0}"
module load GCCcore/14.3.0 LLVM/20.1.8-GCCcore-14.3.0
mkdir -p ./logs

# First CPU of the ones Slurm gave this job (a shared node: not always 0).
CORE="$(taskset -pc $$ | sed 's/.*: *//' | cut -d, -f1 | cut -d- -f1)"
echo "node=$(hostname -s) core=$CORE allowed=$(taskset -pc $$ | sed 's/.*: *//')"

export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_SKIP_CPUFREQ=1
export AFL_NO_UI=1
export AFL_NO_AFFINITY=1                           # pinning is done by taskset below
export AFL_FAST_CAL=1 AFL_NO_SYNC=1

# Start clean: nothing from the submitting shell may switch modes on.
unset AFL_DISABLE_TRIM DE_LINK_EXTRA DE_IR_FILE BASE_ADDRESS TRAP_PERSIST_CNT \
      ORACLE_META_DATA_FILE ORACLE_LOOP_THRESHOLD_FILE \
      FUZZBIOSIS_ARCHIVE FUZZBIOSIS_RELINK FUZZBIOSIS_TRAP_STATE \
      FUZZBIOSIS_DE_ON FUZZBIOSIS_DE_EDGE_MAX

# ---- Fuzzbiosis setup (as in fuzz_owl.slurm) ---------------------------
wrap="$HOME/instrument"
AFLPP_DIR="$(cd "$wrap/../AFLplusplus" && pwd)" \
    || { echo "Missing AFL++ checkout: $wrap/../AFLplusplus" >&2; exit 1; }
for f in afl-fuzz afl-fuzz-relink.sh; do
    [ -x "$AFLPP_DIR/$f" ] || { echo "Missing $AFLPP_DIR/$f (run build.slurm)" >&2; exit 1; }
done
[ -x "$wrap/fuzzbiosis-archive.sh" ] \
    || { echo "Missing $wrap/fuzzbiosis-archive.sh" >&2; exit 1; }
FULL_ID="fuzzbiosis_test_${JOB}"

# Per-run copy of the build output: de-instrumentation rewrites it.
output="$wrap/fuzzbiosis/output_test_${JOB}"
rm -rf "$output"; mkdir -p "$output/bin"
cp -r "$wrap/output/." "$output/"
for f in fuzzbiosis.ll remove_edge fuzzbiosis.o track.o; do
    [ -e "$output/$f" ] || { echo "Missing $output/$f (run build.slurm)" >&2; exit 1; }
done

# Per-run copy of afl-fuzz: de-instrumentation relinks it over its own file.
cp "$AFLPP_DIR/afl-fuzz" "$AFLPP_DIR/afl-fuzz-relink.sh" \
   "$wrap/fuzzbiosis-archive.sh" "$output/bin/"
FUZZ_BIN="$output/bin/afl-fuzz"

tmp_input="$tmp_base/in_${FULL_ID}"
OUTROOT="$tmp_base/$FULL_ID"
RESULTS_DIR="$output/results"
FASTROOT="$tmpfs_base/${FULL_ID}_fast"             # trap-handler record files
rm -rf "$FASTROOT" "$OUTROOT" "$tmp_input"
mkdir -p "$tmp_input" "$OUTROOT" "$RESULTS_DIR" "$FASTROOT"

export LOG_FILE="$OUTROOT/fuzzer_log_file"         # trap runtime log
export FUZZBIOSIS_RESET_LOG="$OUTROOT/reset_log"   # what each reset cleaned up
export AFL_TRAP_MODE=1
export AFL_TRAP_DET="${AFL_TRAP_DET:-critical}"   # deterministic style
export FUZZBIOSIS_TARGET_ARGS="${FUZZBIOSIS_TARGET_ARGS:-@@ /dev/null}"
export FOR_DE_INSTRUMENT=1
export META_DATA_FILE="$FASTROOT/fuzzer_meta_data.txt"
export LOOP_THRESHOLD_FILE="$FASTROOT/fuzzer_loop_threshold.txt"
: > "$META_DATA_FILE"; : > "$LOOP_THRESHOLD_FILE"
export OUTPUT_HOME="$output"
export DE_EDGE_MAX=4000
export DE_IR_FILE="fuzzbiosis.ll"
export DE_CLANGXX="$(llvm-config --bindir)/clang++"
export DE_LINK_EXTRA="$output/fuzzbiosis.o $output/track.o"

cp -rf "$HOME/instrument/testcases/pdf/." "$tmp_input/"
[ -n "$(ls -A "$tmp_input")" ] || { echo "Empty seed dir: $tmp_input" >&2; exit 1; }

cd "$wrap"
echo "run=$FULL_ID core=$CORE seconds=$FUZZ_SECONDS afl-fuzz=$FUZZ_BIN"

# ---- Run ---------------------------------------------------------------
FUZZ_PID=""
trap '[ -n "$FUZZ_PID" ] && kill -INT "$FUZZ_PID" 2>/dev/null || true' TERM INT

rc=0
taskset -c "$CORE" timeout -s INT --kill-after=120 "$FUZZ_SECONDS" \
    "$FUZZ_BIN" -i "$tmp_input" -o "$OUTROOT" -t 5000 -m 2048 -- \
    /proc/self/exe &
FUZZ_PID=$!
wait "$FUZZ_PID" || rc=$?
wait "$FUZZ_PID" 2>/dev/null || true
trap - TERM INT
echo "afl-fuzz exited with code $rc (124 = reached time limit)"

# ---- Results -----------------------------------------------------------
stats="$OUTROOT/default/fuzzer_stats"
[ -f "$stats" ] && cp "$stats" "$RESULTS_DIR/fuzzer_stats_$FULL_ID" || true
plot="$OUTROOT/default/plot_data"
[ -f "$plot" ] && cp "$plot" "$RESULTS_DIR/plot_data_$FULL_ID" || true
[ -f "$FUZZBIOSIS_RESET_LOG" ] && cp "$FUZZBIOSIS_RESET_LOG" "$RESULTS_DIR/reset_log_$FULL_ID" || true
cp -r "$FASTROOT" "$OUTROOT/trap_records" 2>/dev/null || true
tar -C "$(dirname "$OUTROOT")" -czf "$RESULTS_DIR/$FULL_ID.out.tar.gz" "$FULL_ID" || true

# Quick summary in the job log.
if [ -f "$stats" ]; then
    grep -E "^(execs_done|execs_per_sec|corpus_count|saved_crashes|saved_hangs|edges_found) " "$stats"
fi
if [ -f "$FUZZBIOSIS_RESET_LOG" ]; then
    echo "reset log: $(wc -l < "$FUZZBIOSIS_RESET_LOG") lines, last 5:"
    tail -n 5 "$FUZZBIOSIS_RESET_LOG"
fi
echo "Results in $RESULTS_DIR"
