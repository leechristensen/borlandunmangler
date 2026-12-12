// @category BorlandUnmangler
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
public class DecompileManglerRuntimeHelpers extends GhidraScript {
 private static final long[] A={0x401213L,0x4012d6L,0x43dbc8L,0x4809a0L,0x4809d0L,0x4862b4L};
 public void run() throws Exception {DecompInterface d=new DecompInterface();d.openProgram(currentProgram);
  for(long a:A){Function f=getFunctionAt(toAddr(a));println("FUNCTION "+f.getEntryPoint()+" "+f.getName()+" "+f.getSignature());
   DecompileResults r=d.decompileFunction(f,60,monitor);if(r.decompileCompleted())println(r.getDecompiledFunction().getC());
   for(Instruction i=getInstructionAt(f.getEntryPoint());i!=null&&f.getBody().contains(i.getAddress());i=i.getNext())println(i.getAddress()+" "+i);
  }d.dispose();}
}
