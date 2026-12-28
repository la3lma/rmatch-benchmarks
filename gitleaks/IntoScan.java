import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import no.rmz.rmatch.AsciiRuleSet;
public class IntoScan{
 static List<String> load(String f)throws IOException{
   String text=Files.readString(Path.of(f), StandardCharsets.US_ASCII);
   if(!text.endsWith("\n"))throw new AssertionError();
   return Arrays.asList(text.substring(0,text.length()-1).split("\n",-1));
 }
 public static void main(String[] args)throws Exception{
   var patterns=load(args[0]);var rows=load(args[1]);
   BitSet b=new BitSet();long[] times=new long[Integer.parseInt(args[4])];
   long start=System.nanoTime();
   try(var set=AsciiRuleSet.compile(patterns)){
     long setup=System.nanoTime()-start;
     var hits=new ArrayList<Long>(8192);List<Long> first=List.of();
     for(int n=0;n<times.length;n++){
       hits.clear();start=System.nanoTime();
       for(int i=0;i<rows.size();i++){
        set.matchingRulesInto(rows.get(i),b);
        for(int j=b.nextSetBit(0);j>=0;j=b.nextSetBit(j+1))hits.add(((long)i<<32)|j);
       }
       times[n]=System.nanoTime()-start;
       if(n==0)first=List.copyOf(hits);else if(!first.equals(hits))throw new AssertionError();
     }
     try(var f=new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(Path.of(args[2]))))){for(var pair:first)f.writeLong(pair);}
     System.out.println("{\"setup_ns\":"+setup+",\"scans_ns\":"+Arrays.toString(times)+",\"hits\":"+hits.size()+",\"arch\":\""+System.getProperty("os.arch")+"\",\"runtime\":\""+Runtime.version()+"\"}");
   }
 }
}
