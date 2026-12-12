// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
public class AuditManglerRuntimePrototypes extends GhidraScript {
 private static final long[] A={0x401213L,0x4012d6L,0x43dbc8L,0x4809a0L,0x4809d0L,0x4862b4L};
 public void run() throws Exception {for(long a:A){Function f=getFunctionAt(toAddr(a));println(f.getEntryPoint()+" "+f.getSignature()+" return_storage="+f.getReturn().getVariableStorage());for(Parameter p:f.getParameters())println("  "+p.getName()+" "+p.getDataType().getDisplayName()+" "+p.getVariableStorage());}}
}
