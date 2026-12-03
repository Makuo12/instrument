#include "Edge.h"
#include <fstream>
#include "llvm/ADT/StringSet.h"
#include <map>
#include <getopt.h>

using namespace llvm;
using namespace std;

enum class CodeCoverage
{
  BLOCKS,
  EDGES, // this is both blocks and critical edge
  ALL,   // this is blocks, critical edges and loop counts
  NONE
};

void processBlocks(Module &M, SmallPtrSet<BasicBlock *, 16> &seen, CodeCoverage codeCoverage)
{
  int wholeCount = 0;
  // Create up front so a harness declaring
  // `extern "C" void __reset_loop_counters()` links even with 0 loops.
  getOrCreateResetFn(M);
  // ---- Phase 1: edge handlers, all functions ----
  // These split blocks / edges, so they run BEFORE we count loop headers.
  for (Function &F : M)
  {
    if (!shouldProcessFunction(F))
      continue;
    if (codeCoverage == CodeCoverage::EDGES || codeCoverage == CodeCoverage::ALL)
    {
      for (BasicBlock &BB : llvm::make_early_inc_range(F))
        handleSwitchFallthroughEdge(*BB.getTerminator(), wholeCount, seen);
      for (BasicBlock &BB : llvm::make_early_inc_range(F))
        handleIfEdges(*BB.getTerminator(), wholeCount, seen);
      for (BasicBlock &BB : llvm::make_early_inc_range(F))
        handleInvokeEdges(*BB.getTerminator(), wholeCount, seen);
    }
    instrumentBlocks(F, seen, wholeCount);
  }
  if (codeCoverage == CodeCoverage::ALL)
  {
    // ---- Phase 2: count loop headers, create the array + reset body ----
    unsigned N = countLoopHeaders(M);
    GlobalVariable *CounterArr = nullptr;
    if (N > 0)
    {
      CounterArr = createCounterArray(M, N);
      buildResetFn(M, CounterArr, N);
    }

    // ---- Phase 3: loop guards, then block instrumentation, per function ----
    // Same per-function order as before (loops, then instrumentBlocks).
    unsigned slot = 0;
    for (Function &F : M)
    {
      if (!shouldProcessFunction(F))
        continue;
      if (CounterArr)
        processLoop(&F, CounterArr, slot, wholeCount);
    }
    assert(slot == N && "loop count and loop instrumentation disagree");
  }
  errs() << "meta_id count" << " " << wholeCount << "\n";
}

int writeToFile(Module &M, const char *outputFile)
{
  if (verifyModule(M, &errs()))
  {
    errs() << "ERROR: Module is invalid after transform!\n";
    return 1;
  }

  // Write the transformed IR to a new file
  std::error_code EC;
  raw_fd_ostream Out(outputFile, EC);
  if (EC)
  {
    errs() << "Could not open output file: " << EC.message() << "\n";
    return 1;
  }
  M.print(Out, nullptr);
  errs() << "Wrote transformed IR to << " << outputFile << "\n";
  return 0;
}

std::unique_ptr<Module> parseFile(const char *filename, SMDiagnostic &Err,
                                  LLVMContext &Context)
{
  std::unique_ptr<Module> M = parseIRFile(filename, Err, Context);
  if (!M)
  {
    Err.print(filename, errs());
    return nullptr;
  }
  return M;
}

void countBranches(Module &M)
{
  map<string, BlockInfo> blocks;
  for (Function &F : M)
  {
    int globalCount = 0;
    if (F.isDeclaration())
      continue;
    for (BasicBlock &BB : llvm::make_early_inc_range(F))
    {
      Instruction *TI = BB.getTerminator();
      switch (TI->getOpcode())
      {
      case Instruction::Ret:
        ++blocks["Ret"].blockCount;
        countCriticalEdge(*TI, globalCount, blocks["Ret"].criticalEdgeCount);
        break;
      case Instruction::Br:
        ++blocks["Br"].blockCount;
        countCriticalEdge(*TI, globalCount, blocks["Br"].criticalEdgeCount);
        break;
      case Instruction::Switch:
        ++blocks["Switch"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["Switch"].criticalEdgeCount);
        break;
      case Instruction::IndirectBr:
        ++blocks["IndirectBr"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["IndirectBr"].criticalEdgeCount);
        break;
      case Instruction::Invoke:
        ++blocks["Invoke"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["Invoke"].criticalEdgeCount);
        break;
      case Instruction::CallBr:
        ++blocks["CallBr"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["CallBr"].criticalEdgeCount);
        break;
      case Instruction::Resume:
        ++blocks["Resume"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["Resume"].criticalEdgeCount);
        break;
      case Instruction::CatchSwitch:
        ++blocks["CatchSwitch"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["CatchSwitch"].criticalEdgeCount);
        break;
      case Instruction::CatchRet:
        ++blocks["CatchRet"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["CatchRet"].criticalEdgeCount);
        break;
      case Instruction::CleanupRet:
        ++blocks["CleanupRet"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["CleanupRet"].criticalEdgeCount);
        break;
      case Instruction::Unreachable:
        ++blocks["Unreachable"].blockCount;
        countCriticalEdge(*TI, globalCount,
                          blocks["Unreachable"].criticalEdgeCount);
        break;
      }
    }
  }
  if (!blocks.empty())
  {
    errs() << "Instruction,BlockCount,CriticalEdgeCount \n";
    for (auto item : blocks)
    {
      errs() << item.first << "," << item.second.blockCount << ","
             << item.second.criticalEdgeCount << "\n";
    }
  }
}

int main(int argc, char **argv)
{
  map<string, BlockInfo> blocks;
  SmallPtrSet<BasicBlock *, 16> seen;
  int c;
  CodeCoverage codeCoverage = CodeCoverage::NONE;
  // getopt returns -1 when the options are done (not 0).
  while ((c = getopt(argc, argv, "c:")) != -1)
  {
    switch (c)
    {
    case 'c':
      if (!strcmp(optarg, "block"))
      {
        codeCoverage = CodeCoverage::BLOCKS;
      }
      else if (!strcmp(optarg, "edge"))
      {
        codeCoverage = CodeCoverage::EDGES;
      }
      else if (!strcmp(optarg, "all"))
      {
        codeCoverage = CodeCoverage::ALL;
      }
      else
      {
        errs() << "Unknown coverage '" << optarg
               << "': use block, edge or all\n";
        return 1;
      }
      break;
    default:
      errs() << "Usage: " << argv[0]
             << " -c block|edge|all <in.ll> <out.ll>\n";
      return 1;
    }
  }
  if (codeCoverage == CodeCoverage::NONE)
  {
    errs() << "To use fuzzer instrumentation is required: block, edge, all are the options \n";
    return 1;
  }
  // getopt moves the options in front, so the files start at optind.
  if (argc - optind != 2)
  {
    errs() << "Usage: " << argv[0] << " -c block|edge|all <in.ll> <out.ll>\n";
    return 1;
  }
  const char *inputFile = argv[optind];
  const char *outputFile = argv[optind + 1];
  LLVMContext Context;
  SMDiagnostic Err;
  auto M = parseFile(inputFile, Err, Context);
  if (M == nullptr)
    return 1;

  countBranches(*M);
  // Sanity check the IR is still well-formed after the transform
  // mainCountBlock(*M, blocks);
  // errs() << "Done counting blocks and critical edges.\n";
  processBlocks(*M, seen, codeCoverage);
  errs() << "After instrumentation and spliting \n";
  countBranches(*M);
  return writeToFile(*M, outputFile);
}