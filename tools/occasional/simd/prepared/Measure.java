import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import no.rmz.rmatch.RMatch;
import no.rmz.rmatch.jni.NativeMatchers;
import no.rmz.rmatch.jni.wide.WideMatchers;
import no.rmz.rmatch.jni.filters.FilterMatchers;
import no.rmz.rmatch.jni.structures.StructureMatchers;
import no.rmz.rmatch.jni.structures.IdentifierMatchers;
import no.rmz.rmatch.jni.events.LiteralSets;
import no.rmz.rmatch.jni.events.FieldSets;
import no.rmz.rmatch.jni.tuples.TupleFields;
import no.rmz.rmatch.jni.tuples.ByteTupleFields;
import no.rmz.rmatch.jni.tuples.ByteAnchoredFields;
import no.rmz.rmatch.jni.structures.KeywordMatchers;
import no.rmz.rmatch.jni.bytes.ByteLiteralSets;

import no.rmz.rmatch.Matcher;
import no.rmz.rmatch.Buffer;
import no.rmz.rmatch.jni.filters.PreparedGapMatchers;

/** One JVM per engine, case and fork. The untimed replay checks every event. */
public final class Measure {
  interface Lane extends AutoCloseable {
    void register(List<String> patterns, String text, Measure sink) throws Exception;
    void scan();
    default void close() {}
  }

  static final class Rmatch implements Lane {
    private final Matcher matcher;
    private final String mode;
    private final byte[] inputBytes;
    Rmatch(String mode, byte[] bytes) {
      this.mode = mode;
      this.inputBytes = bytes;
      matcher = switch (mode) {
        case "triples" -> NativeMatchers.newSingleMatcher();
        case "wide" -> WideMatchers.newSingleMatcher();
        case "prepared-gap" -> PreparedGapMatchers.newSingleMatcher();
        case "filters" -> FilterMatchers.newSingleMatcher();
        case "struct" -> StructureMatchers.newSingleMatcher();
        case "idents" -> IdentifierMatchers.newSingleMatcher();
        case "fields" -> FieldSets.newSingleMatcher();
        case "direct" -> ByteLiteralSets.newSingleMatcher();
        case "keywords" -> KeywordMatchers.newSingleMatcher();
        case "tuples-byte" -> ByteTupleFields.newSingleMatcher();
        case "runs-byte" -> ByteTupleFields.newRunMatcher();
        case "anchored" -> ByteAnchoredFields.newSingleMatcher();
        case "base" -> RMatch.newSingleMatcher();
        default -> throw new IllegalArgumentException(mode);
      };
    }
    private String text;
    private Buffer prepared;

    public void register(List<String> patterns, String input, Measure sink) throws Exception {
      text = input;
      if (mode.equals("prepared-gap")) {
        long start = System.nanoTime();
        prepared = PreparedGapMatchers.prepare(text);
        sink.prepareNs = System.nanoTime() - start;
      }
      for (int p = 0; p < patterns.size(); p++) {
        int id = p + 1;
        matcher.add(patterns.get(p), (buf, start, end) -> sink.hit(id, start, end));
      }
    }

    public void scan() {
      matcher.match(switch (mode) {
        case "direct" -> ByteLiteralSets.wrapLatin1(inputBytes);
        case "tuples-byte", "runs-byte" -> ByteTupleFields.wrapLatin1(inputBytes);
        case "anchored" -> ByteAnchoredFields.wrapLatin1(inputBytes);
        case "prepared-gap" -> prepared;
        default -> RMatch.stringBuffer(text);
      });
    }

    public void close() {
      matcher.close();
    }
  }

  private long count;
  private long prepareNs;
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
    byte[] bytes = Files.readAllBytes(input.resolve("corpus.bin"));
    if (List.of("direct","tuples-byte","runs-byte","anchored").contains(args[1]) && !text.equals(new String(bytes, StandardCharsets.ISO_8859_1)))
      throw new IllegalArgumentException("Byte and String benchmark input differ");
    long[] times = new long[warm + repeats];
    long before = System.nanoTime();
    try (Lane lane = new Rmatch(args[1], bytes)) {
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
      // Optional oracle export after replay. No output I/O in the timed loop.
      if (args.length == 7) {
        Files.writeString(Path.of(args[6]), String.join("", events), StandardCharsets.US_ASCII);
      }
      System.out.printf(
          "{\"patterns\":%d,\"units\":%d,\"hits\":%d,\"spans\":\"%s\",\"registration_ns\":%d,\"prepare_ns\":%d,"
              + "\"times_ns\":%s,\"native_scans\":%d,\"copies\":%d,\"filter_scans\":%d,\"structure_scans\":%d}%n",
          patterns.size(), length, count, digest, setup, prepareNs, Arrays.toString(times),
          NativeMatchers.nativeScans() + WideMatchers.nativeScans() + FilterMatchers.nativeScans() + StructureMatchers.nativeScans() + IdentifierMatchers.nativeScans() + LiteralSets.nativeScans() + FieldSets.nativeScans() + TupleFields.nativeScans() + ByteLiteralSets.nativeScans() + ByteTupleFields.nativeScans() + ByteAnchoredFields.nativeScans() + KeywordMatchers.nativeScans() + PreparedGapMatchers.nativeScans(), 0, 0, 0);
    }
  }

  public static void main(String[] args) throws Exception {
    new Measure().run(args);
  }
}
