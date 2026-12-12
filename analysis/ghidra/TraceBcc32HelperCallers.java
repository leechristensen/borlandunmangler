// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
public class TraceBcc32HelperCallers extends GhidraScript {
  private static final long[] A={0x471044L,0x471070L,0x4711d8L,0x471370L,0x4720dcL,0x4720f8L,0x4721a0L,0x4721b8L,0x4722dcL};
  public void run() throws Exception { for(long a:A){println("TARGET "+toAddr(a));
    for(Reference r:getReferencesTo(toAddr(a))){var f=getFunctionContaining(r.getFromAddress()); println(r.getFromAddress()+" "+(f==null?"<data>":f.getEntryPoint()+" "+f.getName()));}
  }}
}
