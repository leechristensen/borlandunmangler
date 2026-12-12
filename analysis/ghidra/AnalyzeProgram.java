// Runs Ghidra auto-analysis for the freshly imported program.
// @category BorlandUnmangler

import ghidra.app.script.GhidraScript;

public class AnalyzeProgram extends GhidraScript {
    @Override
    public void run() throws Exception {
        analyzeAll(currentProgram);
        println("analysis complete");
    }
}
