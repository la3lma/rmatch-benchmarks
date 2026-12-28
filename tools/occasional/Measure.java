import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import no.rmz.rmatch.Matcher;
import no.rmz.rmatch.RMatch;

/** One JVM per engine, case and fork. The untimed replay checks every event. */
public final class Measure {
  interface Lane extends AutoCloseable {
    void register(List<String> patterns, String text, Measure sink) throws Exception;
    void scan();
    default void close() {}
  }

  static final class Rmatch implements Lane {
    private final Matcher matcher = RMatch.newMatcher(1);
    private String text;

    public void register(List<String> patterns, String input, Measure sink) throws Exception {
      text = input;
      for (int p = 0; p < patterns.size(); p++) {
        int id = p + 1;
        matcher.add(patterns.get(p), (buf, start, end) -> sink.hit(id, start, end));
      }
    }

    public void scan() {
      matcher.match(RMatch.stringBuffer(text));
    }

    public void close() {
      matcher.close();
    }
  }

  private long count;
  private List<String> events;
  private int length;

  void hit(int id, long start, long end) {
    count++;
    if (events != null) {
      if (start < 0 || start >= end || end > length) {
        throw new IllegalStateException("Invalid half-open span");
      }
      events.add(id + ":" + start + ":" + end + "\n");
    }
  }

  private void run(String[] args) throws Exception {
    Path input = Path.of(args[0]);
    int warm = Integer.parseInt(args[2]);
    int repeats = Integer.parseInt(args[3]);
    long expected = Long.parseLong(args[4]);
    List<String> patterns = new ArrayList<>();
    for (String row : Files.readAllLines(input.resolve("patterns.tsv"))) {
      int tab = row.indexOf('\t');
      if (tab < 1 || Integer.parseInt(row.substring(0, tab)) != patterns.size() + 1) {
        throw new IllegalArgumentException("Unexpected registration ID");
      }
      patterns.add(row.substring(tab + 1));
    }
    String text = Files.readString(input.resolve("corpus.bin"), StandardCharsets.UTF_8);
    length = text.length();
    long[] times = new long[warm + repeats];
    long before = System.nanoTime();
    try (Lane lane = args[1].equals("rmatch") ? new Rmatch()
        : Class.forName("Re2Lane").asSubclass(Lane.class).getDeclaredConstructor().newInstance()) {
      lane.register(patterns, text, this);
      long setup = System.nanoTime() - before;
      for (int i = 0; i < times.length; i++) {
        count = 0;
        long start = System.nanoTime();
        lane.scan();
        times[i] = System.nanoTime() - start;
        if (count != expected) {
          throw new IllegalStateException("Expected " + expected + " callbacks, got " + count);
        }
      }
      events = new ArrayList<>();
      count = 0;
      lane.scan();
      Collections.sort(events);
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      for (String e : events) sha.update(e.getBytes(StandardCharsets.US_ASCII));
      String digest = HexFormat.of().formatHex(sha.digest());
      if (count != expected || !digest.equals(args[5])) {
        throw new IllegalStateException("Event identity/offset mismatch " + count + " " + digest);
      }
      System.out.printf(
          "{\"patterns\":%d,\"units\":%d,\"hits\":%d,\"spans\":\"%s\",\"registration_ns\":%d,"
              + "\"times_ns\":%s}%n",
          patterns.size(), length, count, digest, setup, Arrays.toString(times));
    }
  }

  public static void main(String[] args) throws Exception {
    new Measure().run(args);
  }
}
