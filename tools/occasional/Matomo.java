import com.google.re2j.Pattern;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HexFormat;
import java.util.List;
import no.rmz.rmatch.Matcher;
import no.rmz.rmatch.RMatch;

/** One process, one worker, one full set of rules. IDs are distinct per input record. */
public final class Matomo implements AutoCloseable {
  private final BitSet ids = new BitSet();
  private final Matcher matcher;
  private final com.google.re2j.Matcher[] rules;

  private Matomo(List<String> patterns, String engine) throws Exception {
    if (engine.equals("rmatch")) {
      matcher = RMatch.newSingleMatcher();
      rules = null;
      for (int i = 0; i < patterns.size(); i++) {
        int id = i + 1;
        matcher.add(patterns.get(i), (buf, start, end) -> ids.set(id));
      }
    } else if (engine.equals("re2j")) {
      matcher = null;
      rules = new com.google.re2j.Matcher[patterns.size()];
      for (int i = 0; i < rules.length; i++) {
        rules[i] = Pattern.compile(patterns.get(i)).matcher("");
      }
    } else {
      throw new IllegalArgumentException("Unknown engine");
    }
  }

  private int scan(List<String> records, MessageDigest audit) {
    int count = 0;
    for (int row = 0; row < records.size(); row++) {
      String text = records.get(row);
      ids.clear();
      if (matcher != null) {
        matcher.match(RMatch.stringBuffer(text));
      } else {
        for (int i = 0; i < rules.length; i++) {
          if (rules[i].reset(text).find()) ids.set(i + 1);
        }
      }
      count += ids.cardinality();
      if (audit != null) {
        for (int id = ids.nextSetBit(1); id >= 0; id = ids.nextSetBit(id + 1)) {
          audit.update(((row + 1) + ":" + id + "\n").getBytes(StandardCharsets.US_ASCII));
        }
      }
    }
    return count;
  }

  public void close() {
    if (matcher != null) matcher.close();
  }

  public static void main(String[] args) throws Exception {
    Path data = Path.of(args[0]);
    List<String> patterns = Files.readAllLines(data.resolve("patterns.txt"))
        .subList(0, Integer.parseInt(args[1]));
    List<String> records = Files.readAllLines(data.resolve("records.txt"))
        .subList(0, Integer.parseInt(args[2]));
    long[] times = new long[Integer.parseInt(args[3])];
    long start = System.nanoTime();
    try (Matomo lane = new Matomo(patterns, args[4])) {
      long registration = System.nanoTime() - start;
      int hits = -1;
      for (int i = 0; i < times.length; i++) {
        start = System.nanoTime();
        int actual = lane.scan(records, null);
        times[i] = System.nanoTime() - start;
        if (i > 0 && hits != actual) throw new IllegalStateException("Scan count changed");
        hits = actual;
      }
      MessageDigest audit = MessageDigest.getInstance("SHA-256");
      if (lane.scan(records, audit) != hits) throw new IllegalStateException("Replay count changed");
      String ids = HexFormat.of().formatHex(audit.digest());
      Runtime runtime = Runtime.getRuntime();
      runtime.gc();
      long used = runtime.totalMemory() - runtime.freeMemory();
      Reference.reachabilityFence(lane);
      System.out.printf(
          "{\"patterns\":%d,\"records\":%d,\"hits\":%d,\"ids\":\"%s\",\"registration_ns\":%d,"
              + "\"times_ns\":%s,\"heap_bytes\":%d}%n",
          patterns.size(), records.size(), hits, ids, registration, Arrays.toString(times), used);
    }
  }
}
