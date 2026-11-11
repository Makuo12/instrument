echo "Building afl-fuzz (AFL++ with trap mode)"
# Remove objects from earlier builds: -flto object files only link with the
# same GCC version that created them (GCC 11 objects + GCC 14 link = error).
wrap="$HOME/AFLplusplus"
rm -f "$wrap"/src/*.o "$wrap"/afl-fuzz
make -C "$wrap" afl-fuzz NO_PYTHON=1 NO_NYX=1