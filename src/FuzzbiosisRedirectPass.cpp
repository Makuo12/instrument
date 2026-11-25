//===- FuzzbiosisRedirectPass.cpp - Redirect libc calls to the runtime ----===//
//
// Prepares target code for Fuzzbiosis's state reset:
//
// 1. Gathers the target's mutable globals into one section (__cls_glob),
//    so the runtime can snapshot and restore them as a single region.
//
// 2. Renames the target's main() to target_main(), so the harness can call
//    it and it never collides with afl-fuzz's own main().
//
// 3. Replaces every use of selected libc and C++ functions with the
//    matching __fuzzbiosis_<name> function from the reset runtime:
//
//      heap     (fuzzbiosis_mem_track.c):  malloc, calloc, realloc, free, ...
//      new/del  (fuzzbiosis_new.cpp):      operator new/delete (mangled names)
//      mappings (fuzzbiosis_mmap_track.c): mmap, munmap, shmat, shmdt
//      files    (fuzzbiosis_filer.c):      fopen, fdopen, popen, fclose, ...
//
//      malloc -> __fuzzbiosis_malloc
//      _Znwm  -> __fuzzbiosis_Znwm        (operator new(unsigned long))
//      fopen  -> __fuzzbiosis_fopen
//      ...
//
// This replaces the -Wl,--wrap=<name> link flags. Because the pass rewrites
// all uses of the declaration (replaceAllUsesWith), it covers direct calls and
// address-taken uses such as `void *(*f)(size_t) = malloc;`.
//
// The pass runs at the very end of the optimization pipeline, so it sees the
// final set of calls (including any the optimizer created, e.g. calloc formed
// from malloc + memset) and does not block optimizations that run before it.
//
// Do NOT compile the runtime (fuzzbiosis_mem_track.c, fuzzbiosis_new.cpp,
// fuzzbiosis_mmap_track.c, fuzzbiosis_filer.c, global.c) with this plugin:
// the runtime must call the real libc functions, and its own state must stay
// out of the snapshot. As a safeguard, the pass leaves a module alone if it
// defines any __fuzzbiosis_ function.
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
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

#include <string>

using namespace llvm;

namespace {

constexpr const char *kPrefix = "__fuzzbiosis_";
constexpr const char *ClosureGlobalSection = "__cls_glob";
#define ENTRYPOINT_NAME "main"
#define RENAME_MAIN_FUNC "target_main"

// libc/C++ function -> runtime replacement (without the prefix). Each target
// must have a __fuzzbiosis_<To> definition in the runtime.
//
// Some entries are glibc-internal or large-file names that headers can turn
// ordinary calls into:
//   - with optimization, <stdio.h> inlines getline() as __getdelim();
//   - some glibc versions' <string.h> turns strdup()/strndup() into
//     __strdup()/__strndup();
//   - with _FILE_OFFSET_BITS=64, fopen/freopen/tmpfile/mmap are redirected
//     to fopen64/freopen64/tmpfile64/mmap64.
// Without these entries those calls would bypass tracking.
//
// main() is NOT in this table: it is renamed separately in run(). Listing
// it here would redirect a mere declaration of main (in a module that calls
// it) to a __fuzzbiosis_target_main that does not exist.
const struct {
  const char *From;
  const char *To;
} kRedirected[] = {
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

    // ---- C++ new/delete: fuzzbiosis_new.cpp (Itanium mangled names) ----
    {"_Znwm", "Znwm"},                                 // new
    {"_Znam", "Znam"},                                 // new[]
    {"_ZnwmRKSt9nothrow_t", "ZnwmRKSt9nothrow_t"},     // new (nothrow)
    {"_ZnamRKSt9nothrow_t", "ZnamRKSt9nothrow_t"},     // new[] (nothrow)
    {"_ZdlPv", "ZdlPv"},                               // delete
    {"_ZdaPv", "ZdaPv"},                               // delete[]
    {"_ZdlPvm", "ZdlPvm"},                             // sized delete
    {"_ZdaPvm", "ZdaPvm"},                             // sized delete[]
    {"_ZdlPvRKSt9nothrow_t", "ZdlPvRKSt9nothrow_t"},   // delete (nothrow)
    {"_ZdaPvRKSt9nothrow_t", "ZdaPvRKSt9nothrow_t"},   // delete[] (nothrow)

    // ---- mappings: fuzzbiosis_mmap_track.c ----
    {"mmap", "mmap"},
    {"mmap64", "mmap"},
    {"munmap", "munmap"},
    {"shmat", "shmat"},
    {"shmdt", "shmdt"},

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

    // 1. Gather the target's mutable globals into one section for the
    //    snapshot. Skipped: declarations, constants, globals that already
    //    have a section (including any runtime or instrumentation state
    //    placed in fuzzbiosis_state), thread-locals, compiler-internal
    //    llvm.* globals, and common globals (build with -fno-common).
    for (GlobalVariable &G : M.globals()) {
      if (G.isDeclaration() || G.isConstant() || G.hasSection() ||
          G.isThreadLocal() || G.getName().starts_with("llvm.") ||
          G.hasCommonLinkage())
        continue;
      G.setSection(ClosureGlobalSection);
      Changed = true;
    }

    // 2. Rename the target's main() so the harness can call target_main().
    if (Function *Main = M.getFunction(ENTRYPOINT_NAME)) {
      if (!Main->isDeclaration()) {
        Main->setName(RENAME_MAIN_FUNC);
        Changed = true;
      }
    }

    // 3. Redirect libc/C++ calls to the runtime.
    for (const auto &R : kRedirected) {
      Function *Orig = M.getFunction(R.From);
      // Not used in this module, or the target defines its own version
      // (e.g. a custom allocator): leave it alone.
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