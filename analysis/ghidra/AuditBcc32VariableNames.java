// @category BorlandUnmangler
import java.util.*;
import java.util.regex.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
public class AuditBcc32VariableNames extends GhidraScript {
  // extraout_* values are decompiler-created call-clobber p-code, not persisted program variables.
  private static final Pattern AUTO=Pattern.compile("^(?:local_[0-9a-f]+$|auStack|in_|[a-zA-Z]*Var[0-9]+$).*");
  public void run() throws Exception {
    int highOffenders=0, globalOffenders=0;
    DecompInterface d=new DecompInterface(); d.openProgram(currentProgram);
    List<Function> functions=new ArrayList<>();
    for(long a:new long[]{0x43db94L,0x43e340L,0x47302cL,0x473044L,0x473130L,0x443b7cL,0x44c0a8L,0x455298L,0x45041cL,0x450814L,0x44edb0L,0x44ee20L,0x44ef6cL,0x44f398L,0x44f460L,0x44f594L,0x44f5a0L,0x45c6e0L}){Function helper=getFunctionAt(toAddr(a));if(helper!=null)functions.add(helper);}
    Function thunkProducer=getFunctionAt(toAddr(0x452a50L)); if(thunkProducer!=null) functions.add(thunkProducer);
    Function equivalence=getFunctionAt(toAddr(0x43dbc8L)); if(equivalence!=null) functions.add(equivalence);
    for(Function f:currentProgram.getFunctionManager().getFunctions(toAddr(0x471070L),true)){
      if(f.getEntryPoint().getOffset()>0x4722a8L)break; functions.add(f);
    }
    for(Function f:functions){
      DecompileResults result=d.decompileFunction(f,60,monitor);
      if(result.decompileCompleted()){
        Iterator<HighSymbol> it=result.getHighFunction().getLocalSymbolMap().getSymbols();
        while(it.hasNext()) { HighSymbol s=it.next(); if(AUTO.matcher(s.getName()).matches()) {
          println("AUTO_LOCAL "+f.getEntryPoint()+" "+f.getName()+" "+s.getName()+" "+s.getStorage()); highOffenders++;
        }}
      }
      for(Instruction i=currentProgram.getListing().getInstructionAt(f.getEntryPoint());i!=null&&f.getBody().contains(i.getAddress());i=i.getNext()){
        for(Reference r:i.getReferencesFrom()) if(r.isMemoryReference()&&!f.getBody().contains(r.getToAddress())){
          Symbol s=getSymbolAt(r.getToAddress());
          if(s!=null&&s.getName().startsWith("DAT_")){println("AUTO_GLOBAL "+f.getEntryPoint()+" "+r.getToAddress()+" "+s.getName());globalOffenders++;}
        }
      }
    }
    d.dispose(); println("AUDIT auto_locals="+highOffenders+" auto_globals="+globalOffenders);
  }
}
