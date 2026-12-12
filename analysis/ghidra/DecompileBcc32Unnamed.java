// @category BorlandUnmangler
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class DecompileBcc32Unnamed extends GhidraScript {
  private static final long[] A={0x4712b4L,0x471384L,0x471da0L,0x471f90L};
  public void run() throws Exception {
    DecompInterface d=new DecompInterface(); d.openProgram(currentProgram);
    for(long a:A){Function f=getFunctionAt(toAddr(a)); if(f==null)continue;
      println("FUNCTION "+f.getEntryPoint()+" "+f.getName());
      DecompileResults r=d.decompileFunction(f,60,monitor);
      if(r.decompileCompleted())println(r.getDecompiledFunction().getC());
      for(var i=currentProgram.getListing().getInstructionAt(f.getEntryPoint()); i!=null && f.getBody().contains(i.getAddress()); i=i.getNext()) println(i.getAddress()+" "+i);
    } d.dispose();
  }
}
