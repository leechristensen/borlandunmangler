// @category BorlandUnmangler
import java.util.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
public class InventoryBcc32Variables extends GhidraScript {
  public void run() throws Exception {
    for(Function f:currentProgram.getFunctionManager().getFunctions(toAddr(0x471070L),true)){
      if(f.getEntryPoint().getOffset()>0x4722a8L)break;
      println("FUNCTION "+f.getEntryPoint()+" "+f.getName());
      for(Variable v:f.getAllVariables()) println(" VAR "+v.getName()+" storage="+v.getVariableStorage()+" type="+v.getDataType().getDisplayName()+" param="+(v instanceof Parameter));
      TreeSet<String> refs=new TreeSet<>();
      for(Instruction i=currentProgram.getListing().getInstructionAt(f.getEntryPoint());i!=null&&f.getBody().contains(i.getAddress());i=i.getNext()){
        for(Reference r:i.getReferencesFrom()) if(r.isMemoryReference()&&!f.getBody().contains(r.getToAddress())) {
          Symbol s=getSymbolAt(r.getToAddress());
          refs.add(r.getToAddress()+" "+(s==null?"<no-symbol>":s.getName()));
        }
      }
      for(String s:refs)println(" GLOBAL "+s);
    }
  }
}
