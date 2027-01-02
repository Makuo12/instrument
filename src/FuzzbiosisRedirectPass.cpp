//===- FuzzbiosisRedirectPass.cpp - Redirect libc calls to the runtime ----===//
//
// Prepares target code for Fuzzbiosis's state reset. The plugin provides two
// module passes:
//
//   fuzzbiosis-rename    Only renames the target's main() to target_main().
//   fuzzbiosis-redirect  Does the full preparation:
//
// 1. Gathers the target's mutable globals into one section (__cls_glob),
//    so the runtime can snapshot and restore them as a single region.
//
// 2. Renames the target's main() to target_main(), so the harness can call
//    it and it never collides with afl-fuzz's own main(). (Same as
//    fuzzbiosis-rename; renaming is idempotent, so running both is fine.)
//
// 3. Replaces every use of selected libc and C++ functions with the
//    matching __fuzzbiosis_<name> function from the reset runtime:
//
//      heap     (fuzzbiosis_mem_track.c):  malloc, calloc, realloc, free, ...
//      new/del  (fuzzbiosis_new.cpp):      operator new/delete (mangled names)
//      mappings (fuzzbiosis_mmap_track.c): mmap, munmap, shmat, shmdt
//      files    (fuzzbiosis_filer.c):      fopen, fdopen, popen, fclose, ...
//      signals  (fuzzbiosis_signal.c):     sigaction, signal, ...
//      exit     (the harness):             exit, _exit, _Exit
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
// With clang -fpass-plugin, fuzzbiosis-redirect runs at the very end of the
// optimization pipeline, so it sees the final set of calls (including any the
// optimizer created, e.g. calloc formed from malloc + memset) and does not
// block optimizations that run before it. Steps 1 and 2 instead run once, at
// the start of the pipeline, and never at link time (see
// FuzzbiosisPreparePass). Under (Thin)LTO the call redirection runs again at
// link time, but only on target functions (see FuzzbiosisRedirectPass).
//
// Do NOT compile the runtime (fuzzbiosis_mem_track.c, fuzzbiosis_new.cpp,
// fuzzbiosis_mmap_track.c, fuzzbiosis_filer.c, fuzzbiosis_signal.c, global.c)
// with this plugin:
// the runtime must call the real libc functions, and its own state must stay
// out of the snapshot. As a safeguard, both passes leave a module alone if it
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
//   opt -load-pass-plugin=./FuzzbiosisRedirect.so \
//       -passes=fuzzbiosis-rename ...
//
//===----------------------------------------------------------------------===//

#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/ErrorHandling.h"

#include <string>

using namespace llvm;

namespace
{

  constexpr const char *kPrefix = "__fuzzbiosis_";
  constexpr const char *kClosureGlobalSection = "__cls_glob";
  constexpr const char *kEntryPointName = "main";
  constexpr const char *kRenamedMainName = "target_main";

  // libc/C++ function -> runtime replacement (without the prefix). Each target
  // must have a __fuzzbiosis_<To> definition in the runtime.
  //
  // Some entries are glibc-internal or large-file names that headers can turn
  // ordinary calls into:
  //   - with optimization, <stdio.h> inlines getline() as __getdelim();
  //   - some glibc versions' <string.h> turns strdup()/strndup() into
  //     __strdup()/__strndup();
  //   - with _FILE_OFFSET_BITS=64, fopen/freopen/tmpfile/mmap are redirected
  //     to fopen64/freopen64/tmpfile64/mmap64;
  //   - with -std=c11 and _XOPEN_SOURCE (ffmpeg), <signal.h> turns signal()
  //     into __sysv_signal().
  // Without these entries those calls would bypass tracking.
  //
  // main() is NOT in this table: it is renamed separately (renameMain). Listing
  // it here would redirect a mere declaration of main (in a module that calls
  // it) to a __fuzzbiosis_target_main that does not exist.
  const struct
  {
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
      {"_Znwm", "Znwm"},                               // new
      {"_Znam", "Znam"},                               // new[]
      {"_ZnwmRKSt9nothrow_t", "ZnwmRKSt9nothrow_t"},   // new (nothrow)
      {"_ZnamRKSt9nothrow_t", "ZnamRKSt9nothrow_t"},   // new[] (nothrow)
      {"_ZdlPv", "ZdlPv"},                             // delete
      {"_ZdaPv", "ZdaPv"},                             // delete[]
      {"_ZdlPvm", "ZdlPvm"},                           // sized delete
      {"_ZdaPvm", "ZdaPvm"},                           // sized delete[]
      {"_ZdlPvRKSt9nothrow_t", "ZdlPvRKSt9nothrow_t"}, // delete (nothrow)
      {"_ZdaPvRKSt9nothrow_t", "ZdaPvRKSt9nothrow_t"}, // delete[] (nothrow)

      // ---- mappings: fuzzbiosis_mmap_track.c ----
      {"mmap", "mmap"},
      {"mmap64", "mmap"},
      {"munmap", "munmap"},
      {"shmat", "shmat"},
      {"shmdt", "shmdt"},

      // ---- process exit: the harness (fuzzbiosis_harness.c, persistent.c) ----
      // The replacements siglongjmp back into the harness, so the target's
      // exit() ends the current input instead of the process (in-process: the
      // process is afl-fuzz itself). atexit handlers do not run.
      {"exit", "exit"},   // -> __fuzzbiosis_exit
      {"_exit", "_exit"}, // -> __fuzzbiosis__exit
      {"_Exit", "_Exit"}, // -> __fuzzbiosis__Exit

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

      // ---- signal handlers: fuzzbiosis_signal.c ----
      // Signals that afl-fuzz or the trap runtime handles keep our handler;
      // the target's request for any other signal goes through.
      {"sigaction", "sigaction"},
      {"signal", "signal"},
      {"bsd_signal", "signal"},
      {"ssignal", "signal"},
      {"sysv_signal", "sysv_signal"},
      {"__sysv_signal", "sysv_signal"},
  };

  // True if this module is (part of) the runtime itself.
  bool isRuntimeModule(const Module &M)
  {
    for (const Function &F : M)
      if (!F.isDeclaration() && F.getName().starts_with(kPrefix))
        return true;
    return false;
  }

  // Put the target's mutable globals into the snapshot section. Skipped:
  // declarations, constants, globals that already have a section (including
  // runtime or instrumentation state such as SanitizerCoverage counters),
  // thread-locals, compiler-internal llvm.* globals, and common globals
  // (build with -fno-common).
  bool gatherGlobals(Module &M)
  {
    bool Changed = false;
    for (GlobalVariable &G : M.globals())
    {
      if (G.isDeclaration() || G.isConstant() || G.hasSection() ||
          G.isThreadLocal() || G.getName().starts_with("llvm.") ||
          G.hasCommonLinkage())
        continue;
      G.setSection(kClosureGlobalSection);
      Changed = true;
    }
    return Changed;
  }

  // Rename a defined main() to target_main(). Idempotent: once renamed, there
  // is no defined main left, so a second run does nothing.
  bool renameMain(Module &M)
  {
    Function *Main = M.getFunction(kEntryPointName);
    if (!Main || Main->isDeclaration())
      return false;

    // setName() would silently pick "target_main.1" on a clash, which the
    // harness could never find. Fail loudly instead.
    if (M.getNamedValue(kRenamedMainName))
      report_fatal_error(Twine("fuzzbiosis: module defines both '") +
                             kEntryPointName + "' and '" + kRenamedMainName +
                             "'",
                         /*gen_crash_diag=*/false);

    Main->setName(kRenamedMainName);
    // The harness calls target_main() repeatedly, so drop any main-specific
    // "called once / never re-entered" assumption the frontend attached.
    Main->removeFnAttr(Attribute::NoRecurse);
    return true;
  }

  // Every function defined in a target module carries this string attribute.
  // It survives into LTO bitcode, so the late (link-time) runs can tell target
  // code apart from harness / runtime code that ends up in the same module.
  constexpr const char *kTargetAttr = "fuzzbiosis-target";

  bool isTargetFunction(const Function &F)
  {
    return F.hasFnAttribute(kTargetAttr);
  }

  bool tagTargetFunctions(Module &M)
  {
    bool Changed = false;
    for (Function &F : M)
      if (!F.isDeclaration() && !isTargetFunction(F))
      {
        F.addFnAttr(kTargetAttr);
        Changed = true;
      }
    return Changed;
  }

  // Strip attributes the frontend or earlier passes put on a call to the libc
  // function itself (e.g. `builtin` on operator new/delete, memory effects):
  // they would be wrong for the runtime replacement, which reads and writes
  // runtime state.
  void stripLibcCallAttrs(Use &U)
  {
    if (auto *CB = dyn_cast<CallBase>(U.getUser()))
      if (CB->isCallee(&U))
      {
        CB->removeFnAttr(Attribute::Memory);
        CB->removeFnAttr(Attribute::Builtin);
      }
  }

  // Redirect uses of the libc/C++ functions to the runtime, for the uses that
  // ShouldRedirect accepts. The libc declaration is erased once unused.
  bool redirectUses(Module &M, function_ref<bool(const Use &)> ShouldRedirect)
  {
    bool Changed = false;
    for (const auto &R : kRedirected)
    {
      Function *Orig = M.getFunction(R.From);
      // Not used in this module, or the module defines its own version
      // (e.g. a custom allocator): leave it alone.
      if (!Orig || !Orig->isDeclaration())
        continue;
      if (none_of(Orig->uses(), [&](const Use &U)
                  { return ShouldRedirect(U); }))
        continue;

      // Declare the replacement with the same signature, so every existing
      // use stays well-typed. Attributes are deliberately not copied: memory-
      // effect attributes inferred for the libc function would be wrong for it.
      FunctionCallee Repl = M.getOrInsertFunction(
          std::string(kPrefix) + R.To, Orig->getFunctionType());
      Value *ReplV = Repl.getCallee();
      if (auto *ReplF = dyn_cast<Function>(ReplV))
      {
        ReplF->setCallingConv(Orig->getCallingConv());
        // noreturn is not a memory effect and holds for the replacements too
        // (exit & co jump back to the harness and never return here).
        if (Orig->doesNotReturn())
          ReplF->setDoesNotReturn();
      }

      // replaceUsesWithIf also handles uses inside constant expressions.
      Orig->replaceUsesWithIf(ReplV, [&](Use &U)
                              {
      if (!ShouldRedirect(U))
        return false;
      stripLibcCallAttrs(U);
      return true; });
      if (Orig->use_empty())
        Orig->eraseFromParent();
      Changed = true;
    }
    return Changed;
  }

  // Early stage: everything that must happen exactly once, on target code only.
  // Registered at PipelineStart, which runs at -O0 and -O1..3 and in the
  // (Thin)LTO *pre-link* pipelines, but never in the link-time pipelines. That
  // matters: at link time a module may also hold the harness (which defines its
  // own main() and has globals that must stay out of the snapshot) and the
  // runtime, so renaming and global gathering there would hit the wrong code.
  //
  // Calls are left alone here, so the optimizer still sees real malloc/free/...
  // and can optimize them. The exception is uses outside functions (global
  // initializers such as `void *(*f)(size_t) = malloc;`): the late stage only
  // touches code inside target functions, so those are redirected now.
  struct FuzzbiosisPreparePass : PassInfoMixin<FuzzbiosisPreparePass>
  {
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &)
    {
      if (isRuntimeModule(M))
        return PreservedAnalyses::all();

      bool Changed = gatherGlobals(M);
      Changed |= renameMain(M);
      Changed |= tagTargetFunctions(M);
      Changed |= redirectUses(
          M, [](const Use &U)
          { return !isa<Instruction>(U.getUser()); });
      return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }

    // Run even at -O0 / on functions marked optnone.
    static bool isRequired() { return true; }
  };

  // Late stage: redirect libc calls inside target functions. Runs at the end of
  // the optimizer (so it sees calls the optimizer created, e.g. calloc formed
  // from malloc + memset) and again at link time under (Thin)LTO, if the linker
  // loads the plugin. Only target functions are touched, so harness code, the
  // runtime, and runtime functions a ThinLTO backend imported for inlining keep
  // calling the real libc. Running it more than once is harmless.
  struct FuzzbiosisRedirectPass : PassInfoMixin<FuzzbiosisRedirectPass>
  {
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &)
    {
      bool Changed = redirectUses(M, [](const Use &U)
                                  {
      auto *I = dyn_cast<Instruction>(U.getUser());
      return I && isTargetFunction(*I->getFunction()); });
      return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }

    static bool isRequired() { return true; }
  };

  struct FuzzbiosisRenamePass : PassInfoMixin<FuzzbiosisRenamePass>
  {
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &)
    {
      if (isRuntimeModule(M))
        return PreservedAnalyses::all();

      return renameMain(M) ? PreservedAnalyses::none()
                           : PreservedAnalyses::all();
    }

    static bool isRequired() { return true; }
  };

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo()
{
  return {LLVM_PLUGIN_API_VERSION, "FuzzbiosisRedirect", LLVM_VERSION_STRING,
          [](PassBuilder &PB)
          {
            // opt -passes=fuzzbiosis-redirect   (prepare + redirect)
            // opt -passes=fuzzbiosis-rename     (rename main only)
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>)
                {
                  if (Name == "fuzzbiosis-redirect")
                  {
                    MPM.addPass(FuzzbiosisPreparePass());
                    MPM.addPass(FuzzbiosisRedirectPass());
                    return true;
                  }
                  if (Name == "fuzzbiosis-rename")
                  {
                    MPM.addPass(FuzzbiosisRenamePass());
                    return true;
                  }
                  return false;
                });

            // clang -fpass-plugin=...: compile-time-only work at the start.
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel)
                {
                  MPM.addPass(FuzzbiosisPreparePass());
                });

    // Redirect calls at the end of the pipeline. OptimizerLast also
    // fires in the (Thin)LTO pre-link pipelines and in each ThinLTO
    // backend at link time; the pass is safe in all of them, so the
    // LTO phase argument LLVM 20 added is ignored and the two
    // branches only differ in signature.
#if LLVM_VERSION_MAJOR >= 20
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel,
                   ThinOrFullLTOPhase)
                {
                  MPM.addPass(FuzzbiosisRedirectPass());
                });
#else
    PB.registerOptimizerLastEPCallback(
        [](ModulePassManager &MPM, OptimizationLevel)
        {
          MPM.addPass(FuzzbiosisRedirectPass());
        });
#endif
            // Full LTO: catch calls created at link time. This (and the
            // ThinLTO backend run above) only happens if the linker loads the
            // plugin too, e.g.
            //   -fuse-ld=lld -Wl,--load-pass-plugin=./FuzzbiosisRedirect.so
            // Without it, the compile-time runs still cover everything except
            // calls the LTO optimizer itself creates.
            PB.registerFullLinkTimeOptimizationLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel)
                {
                  MPM.addPass(FuzzbiosisRedirectPass());
                });
          }};
}