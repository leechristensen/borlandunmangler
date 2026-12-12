// @category BorlandUnmangler
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class AuditBcc32ModelGaps extends GhidraScript {
 private int audit(DecompInterface d, Function f) throws Exception {int n=0;
  DecompileResults r=d.decompileFunction(f,60,monitor);if(!r.decompileCompleted())return n;String c=r.getDecompiledFunction().getC();
  for(String p:new String[]{"field_0x","parameter["," + 0xe"," + 0x10"})if(c.contains(p)){println("MODEL_GAP "+f.getEntryPoint()+" "+f.getName()+" pattern="+p);n++;}
  return n;
 }
 public void run() throws Exception {int n=0;DecompInterface d=new DecompInterface();d.openProgram(currentProgram);
  for(long a:new long[]{0x43db94L,0x43e340L,0x47302cL,0x473044L,0x473130L,0x443b7cL,0x44c0a8L,0x455298L,0x45041cL,0x450814L,0x44edb0L,0x44ee20L,0x44ef6cL,0x44f398L,0x44f460L,0x44f594L,0x44f5a0L,0x45c6e0L}){Function helper=getFunctionAt(toAddr(a));if(helper!=null)n+=audit(d,helper);}
  Function thunkProducer=getFunctionAt(toAddr(0x452a50L));if(thunkProducer!=null)n+=audit(d,thunkProducer);
  Function equivalence=getFunctionAt(toAddr(0x43dbc8L));if(equivalence!=null)n+=audit(d,equivalence);
  for(Function f:currentProgram.getFunctionManager().getFunctions(toAddr(0x471070L),true)){if(f.getEntryPoint().getOffset()>0x4722a8L)break;n+=audit(d,f);}
  d.dispose();println("MODEL_AUDIT gaps="+n);}
}
