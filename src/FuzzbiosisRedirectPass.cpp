//===- FuzzbiosisRedirectPass.cpp - Redirect libc calls to the runtime ----===//
//
// Replaces every use of selected libc functions with the matching
// __fuzzbiosis_<name> function from the Fuzzbiosis reset runtime:
//
//   heap  (fuzzbiosis_mem_track.c): malloc, calloc, realloc, free, ...
//   files (fuzzbiosis_filer.c):     fopen, fdopen, popen, fclose, ...
//
//   malloc -> __fuzzbiosis_malloc
//   fopen  -> __fuzzbiosis_fopen
//   ...
//
// This replaces the -Wl,--wrap=<name> link flags. Because the pass rewrites
// all uses of the declaration (replaceAllUsesWith), it covers direct calls and
// address-taken uses such as `void *(*f)(size_t) = malloc;`.
//
// The pass runs at the very end of the optimization pipeline, so it sees the
// final set of calls (including any the optimizer created, e.g. calloc formed
// from malloc + memset) and does not block optimizations that run before it.
//
// Do NOT compile the runtime (fuzzbiosis_mem_track.c, fuzzbiosis_filer.c,
// global.c) with this plugin: the runtime must call the real libc functions.
// As a safeguard, the pass leaves a module alone if it defines any
// __fuzzbiosis_ function.
//
// Build:
//   clang++ -shared -fPIC $(llvm-config --cxxflags) \
//       FuzzbiosisRedirectPass.cpp -o FuzzbiosisRedirect.so \
//       $(llvm-config --ldflags)
//
// Use (target code only):
//   clang -fpass-plugin=./FuzzbiosisRedirect.so -c target.c
// or with opt:
//   opt -load-pass-plugin=./FuzzbiosisRedirect.so \
//       -passes=fuzzbiosis-redirect ...
//
//===----------------------------------------------------------------------===//

#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

#include <string>

using namespace llvm;

namespace {

constexpr const char *kPrefix = "__fuzzbiosis_";
#define ENTRYPOINT_NAME "main"
#define RENAME_MAIN_FUNC "target_main"

// libc function -> runtime replacement (without the prefix). Each target
// must have a __fuzzbiosis_<To> definition in the runtime.
//
// Some entries are glibc-internal or large-file names that headers can turn
// ordinary calls into:
//   - with optimization, <stdio.h> inlines getline() as __getdelim();
//   - some glibc versions' <string.h> turns strdup()/strndup() into
//     __strdup()/__strndup();
//   - with _FILE_OFFSET_BITS=64 on 32-bit targets, fopen/freopen/tmpfile
//     are redirected to fopen64/freopen64/tmpfile64.
// Without these entries those calls would bypass tracking.
const struct {
  const char *From;
  const char *To;
} kRedirected[] = {
    // ---- rename main ----
    {"main", "target_main"}
    // ---- heap: fuzzbiosis_mem_track.c ----
    {"malloc", "malloc"},
    {"calloc", "calloc"},
    {"realloc", "realloc"},
    {"free", "free"},
    {"reallocarray", "reallocarray"},
    {"memalign", "memalign"},
    {"aligned_alloc", "aligned_alloc"},
    {"posix_memalign", "posix_memalign"},
    {"valloc", "valloc"},
    {"pvalloc", "pvalloc"},
    {"strdup", "strdup"},
    {"strndup", "strndup"},
    {"__strdup", "strdup"},
    {"__strndup", "strndup"},
    {"getline", "getline"},
    {"getdelim", "getdelim"},
    {"__getdelim", "getdelim"},

    // ---- files: fuzzbiosis_filer.c ----
    {"fopen", "fopen"},
    {"fopen64", "fopen64"},
    {"freopen", "freopen"},
    {"freopen64", "freopen64"},
    {"fdopen", "fdopen"},
    {"tmpfile", "tmpfile"},
    {"tmpfile64", "tmpfile64"},
    {"popen", "popen"},
    {"fclose", "fclose"},
    {"pclose", "pclose"},
};

// True if this module is (part of) the runtime itself.
bool isRuntimeModule(const Module &M) {
  for (const Function &F : M)
    if (!F.isDeclaration() && F.getName().starts_with(kPrefix))
      return true;
  return false;
}

struct FuzzbiosisRedirectPass : PassInfoMixin<FuzzbiosisRedirectPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    if (isRuntimeModule(M))
      return PreservedAnalyses::all();

    bool Changed = false;
    for (const auto &R : kRedirected) {
      Function *Orig = M.getFunction(R.From);
      // Not used in this module, or the target defines its own version
      // (e.g. a custom allocator): leave it alone.
      if (Orig->getName() == ENTRYPOINT_NAME) {
        Orig.setName(R.To);
        continue;
      }
      if (!Orig || !Orig->isDeclaration() || Orig->use_empty())
        continue;

      // Declare the replacement with the same signature, so every existing
      // use stays well-typed. Attributes are deliberately not copied: the
      // replacement reads and writes runtime state, so memory-effect
      // attributes inferred for the libc function would be wrong for it.
      FunctionCallee Repl = M.getOrInsertFunction(
          std::string(kPrefix) + R.To, Orig->getFunctionType());
      if (auto *ReplF = dyn_cast<Function>(Repl.getCallee()))
        ReplF->setCallingConv(Orig->getCallingConv());

      Orig->replaceAllUsesWith(Repl.getCallee());
      Orig->eraseFromParent();
      Changed = true;
    }
    return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }

  // Run even at -O0 / on functions marked optnone.
  static bool isRequired() { return true; }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "FuzzbiosisRedirect", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            // opt -passes=fuzzbiosis-redirect
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name != "fuzzbiosis-redirect")
                    return false;
                  MPM.addPass(FuzzbiosisRedirectPass());
                  return true;
                });

            // clang -fpass-plugin=...: run at the end of the pipeline.
#if LLVM_VERSION_MAJOR >= 20
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel,
                   ThinOrFullLTOPhase) {
                  MPM.addPass(FuzzbiosisRedirectPass());
                });
#else
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) {
                  MPM.addPass(FuzzbiosisRedirectPass());
                });
#endif
            // Also cover full LTO, where calls can be created at link time.
            PB.registerFullLinkTimeOptimizationLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) {
                  MPM.addPass(FuzzbiosisRedirectPass());
                });
          }};
}
