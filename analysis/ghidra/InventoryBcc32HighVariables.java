// @category BorlandUnmangler
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
public class InventoryBcc32HighVariables extends GhidraScript {
  public void run() throws Exception {
    DecompInterface d=new DecompInterface(); d.openProgram(currentProgram);
    for(Function f:currentProgram.getFunctionManager().getFunctions(toAddr(0x471070L),true)){
      if(f.getEntryPoint().getOffset()>0x4722a8L)break;
      DecompileResults r=d.decompileFunction(f,60,monitor); if(!r.decompileCompleted())continue;
      println("FUNCTION "+f.getEntryPoint()+" "+f.getName());
      HighFunction hf=r.getHighFunction();
      var it=hf.getLocalSymbolMap().getSymbols();
      while(it.hasNext()){
        HighSymbol s=it.next();
        println(" HIGH id="+s.getId()+" name="+s.getName()+" type="+s.getDataType().getDisplayName()+" storage="+s.getStorage()+" param="+s.isParameter());
      }
    } d.dispose();
  }
}
