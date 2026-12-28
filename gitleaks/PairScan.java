import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import no.rmz.rmatch.AsciiRuleSet;

// Same setup, output sink and canonical digest convention as the pinned JavaScan.
public final class PairScan {
  static String[] load(String f) throws IOException {
    String text = Files.readString(Path.of(f), StandardCharsets.US_ASCII);
    if (!text.endsWith("\n")) throw new AssertionError();
    return text.substring(0, text.length()-1).split("\n", -1);
  }
  // Mimic the lock-only implementation externally with the original synchronized method.
  static List<AsciiRuleSet.RuleHit> loop(AsciiRuleSet set, String[] rows) {
    List<AsciiRuleSet.RuleHit> pairs = new ArrayList<>();
    for (int i=0;i<rows.length;i++) {
      BitSet b = set.matchingRules(rows[i]);
      for (int j=b.nextSetBit(0);j>=0;j=b.nextSetBit(j+1))
        pairs.add(new AsciiRuleSet.RuleHit(i,j));
    }
    return List.copyOf(pairs);
  }
  public static void main(String[] args)throws Exception {
    var patterns=Arrays.asList(load(args[0]));
    var rows=load(args[1]);
    boolean separate=args[3].equals("loop");
    long[] times=new long[Integer.parseInt(args[4])];
    long start=System.nanoTime();
    try(var set=AsciiRuleSet.compile(patterns)) {
      long setup=System.nanoTime()-start;
      var hits=new ArrayList<Long>(8192);
      List<Long> first=List.of();
      for(int n=0;n<times.length;n++) {
        hits.clear();
        start=System.nanoTime();
        var pairs=separate?loop(set,rows):set.matchingPairs(rows);
        for(var p:pairs)hits.add(((long)p.recordIndex()<<32)|p.ruleId());
        times[n]=System.nanoTime()-start;
        if(n==0)first=List.copyOf(hits);
        else if(!first.equals(hits))throw new AssertionError();
      }
      try(var f=new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(Path.of(args[2]))))) {
        for(var pair:first)f.writeLong(pair);
      }
      System.out.println("{\"setup_ns\":"+setup+",\"scans_ns\":"+Arrays.toString(times)+",\"hits\":"+hits.size()+",\"arch\":\""+System.getProperty("os.arch")+"\",\"runtime\":\""+Runtime.version()+"\"}");
    }
  }
}
