// @category BorlandUnmangler
import ghidra.app.script.GhidraScript;
public class DumpBcc32TokenBytes extends GhidraScript {
 public void run() throws Exception { for(long a:new long[]{0x49b826L,0x49b8e9L}) {StringBuilder s=new StringBuilder(); for(int i=0;i<16;i++){int b=getByte(toAddr(a+i))&255; if(b==0)break; s.append((char)b);} println(Long.toHexString(a)+" bytes='"+s+"'");}}
}
