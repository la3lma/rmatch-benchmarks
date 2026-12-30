import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import no.rmz.rmatch.AsciiRuleSet;
import no.rmz.rmatch.RMatch;

/** One engine, one input and one compiled collection per process. See README.md for the protocol. */
public final class CompareRegex {
  private static final int LIMIT = 100_000;

  private static void require(boolean ok, String reason) {
    if (!ok) throw new IllegalArgumentException(reason);
  }

  private static String hash(byte[] data) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    } catch (NoSuchAlgorithmException ex) {
      throw new AssertionError(ex);
    }
  }

  // LF alone delimits records. A trailing CR and all empty records are significant.
  private static String[] lines(Path file, boolean ascii) throws IOException {
    String all = Files.readString(file, ascii ? StandardCharsets.US_ASCII : StandardCharsets.UTF_8);
    require(all.endsWith("\n"), "Missing final LF in " + file);
    return all.substring(0, all.length() - 1).split("\n", -1);
  }

  // Only the two documented translations used in these fixtures. No general regex conversion.
  private static String patternSpelling(String pattern) {
    String text = pattern.replace("[:alnum:]", "A-Za-z0-9");
    int start;
    while ((start = text.indexOf("(?P<")) >= 0) {
      int end = text.indexOf('>', start + 4);
      require(end > start + 4, "Invalid named group");
      text = text.substring(0, start) + "(?:" + text.substring(end + 1);
    }
    return text;
  }

  private record Input(String name, boolean records, String[] rules, String[] jdkRules,
                       String[] rows, int chars, int translated) {
    static Input load(Path dir) throws IOException {
      String name = dir.getFileName().toString();
      boolean records = switch (name) {
        case "gitleaks", "gitleaks-sample", "sanity-rules" -> true;
        case "wuthering-1k", "wuthering-10k", "sanity-words" -> false;
        default -> throw new IllegalArgumentException("Unknown fixture " + name);
      };
      String[] rules = lines(dir.resolve("patterns.txt"), records);
      require(lines(dir.resolve("names.txt"), false).length == rules.length, "Rule name count");
      int count = switch (name) {
        case "gitleaks", "gitleaks-sample" -> 221;
        case "wuthering-1k" -> 1_000;
        case "wuthering-10k" -> 10_000;
        default -> rules.length;
      };
      require(rules.length == count, "Rule count");
      Path adapted = dir.resolve("patterns-java.txt");
      String[] jdkRules = Files.exists(adapted) ? lines(adapted, records) : rules;
      require(jdkRules.length == rules.length, "Java pattern count");
      int translated = 0;
      for (int id = 0; id < rules.length; id++) {
        String rule = rules[id];
        require(!rule.isEmpty(), "Empty rule " + id);
        if (!records) {
          for (int i = 0; i < rule.length(); i++) {
            require("\\^$.|?*+()[]{}".indexOf(rule.charAt(i)) < 0, "Expected literal rule " + id);
          }
        }
        String allowed = records ? patternSpelling(rule) : rule;
        require(allowed.equals(jdkRules[id]), "Unexpected Java pattern translation at " + id);
        if (!rule.equals(allowed)) translated++;
      }
      Path file = dir.resolve("input.txt");
      String[] rows = records ? lines(file, true) : new String[] {Files.readString(file)};
      int chars = 0;
      for (String row : rows) chars = Math.addExact(chars, row.length());
      if (name.equals("gitleaks")) {
        require(rows.length == 239_738 && chars == 7_132_152, "Unexpected full record dimensions");
      }
      return new Input(name, records, rules, jdkRules, rows, chars, translated);
    }
  }

  /** A reusable primitive sink, shared by the two implementations of each workload. */
  private static final class Output {
    private final boolean records;
    private final long[][] values;
    private final int[] sizes;
    private int count;

    Output(Input input) {
      records = input.records;
      values = new long[records ? 1 : input.rules.length][8];
      sizes = new int[values.length];
    }

    void reset() {
      Arrays.fill(sizes, 0);
      count = 0;
    }

    void put(int group, int a, int b) {
      long[] v = values[group];
      int pos = sizes[group]++;
      if (pos == v.length) {
        values[group] = v = Arrays.copyOf(v, Math.multiplyExact(pos, 2));
      }
      v[pos] = ((long) a << 32) | (b & 0xffff_ffffL);
      count++;
    }

    void row(int record, BitSet bits) {
      for (int id = bits.nextSetBit(0); id >= 0; id = bits.nextSetBit(id + 1)) {
        put(0, record, id);
      }
    }

    // RMatch leaves callback order unspecified. Canonicalization and full parity checks
    // run after every timer. Duplicate outputs remain visible in the comparison.
    void visit(ByteBuffer buffer, boolean write) {
      require(buffer.capacity() == sizeBytes(), "Wrong result count, actual " + count);
      buffer.clear();
      for (int id = 0; id < values.length; id++) {
        long[] bucket = values[id];
        if (!records) Arrays.sort(bucket, 0, sizes[id]);
        for (int i = 0; i < sizes[id]; i++) {
          if (write) {
            if (!records) buffer.putInt(id);
            buffer.putLong(bucket[i]);
          } else if ((!records && buffer.getInt() != id) || buffer.getLong() != bucket[i]) {
            throw new IllegalStateException("Result mismatch at group " + id + ", entry " + i);
          }
        }
      }
      require(!buffer.hasRemaining(), "Trailing oracle data");
    }

    int sizeBytes() {
      return Math.multiplyExact(count, records ? 8 : 12);
    }
  }

  private interface Sweep extends AutoCloseable {
    void scan();
    @Override default void close() {}
  }

  private static Sweep recordSweep(Input in, String engine, Output out) throws Exception {
    BitSet bits = new BitSet(in.rules.length);
    if (engine.equals("rmatch")) {
      AsciiRuleSet set = AsciiRuleSet.compile(List.of(in.rules));
      return new Sweep() {
        public void scan() {
          for (int row = 0; row < in.rows.length; row++) {
            set.matchingRulesInto(in.rows[row], bits);
            out.row(row, bits);
          }
        }
        public void close() { set.close(); }
      };
    }
    Matcher[] matchers = new Matcher[in.rules.length];
    for (int id = 0; id < matchers.length; id++) {
      // LF cannot occur inside a record. Treat CR as data in dot and anchor tests.
      matchers[id] = Pattern.compile(in.jdkRules[id], Pattern.UNIX_LINES).matcher("");
    }
    return () -> {
      for (int row = 0; row < in.rows.length; row++) {
        bits.clear();
        String text = in.rows[row];
        for (int id = 0; id < matchers.length; id++) {
          if (matchers[id].reset(text).find()) bits.set(id);
        }
        out.row(row, bits);
      }
    };
  }

  // The smallest distance between overlapping occurrences is the smallest positive
  // shift with equal suffix and prefix. A word without a border can use ordinary find().
  private static int minimumShift(String word) {
    for (int shift = 1; shift < word.length(); shift++) {
      if (word.regionMatches(shift, word, 0, word.length() - shift)) return shift;
    }
    return word.length();
  }

  private static Sweep wordSweep(Input in, String engine, Output out) throws Exception {
    String text = in.rows[0];
    if (engine.equals("indexof")) {
      return () -> {
        for (int id = 0; id < in.rules.length; id++) {
          String word = in.rules[id];
          for (int p = text.indexOf(word); p >= 0; p = text.indexOf(word, p + 1)) {
            out.put(id, p, p + word.length());
          }
        }
      };
    }
    if (engine.equals("rmatch")) {
      var matcher = RMatch.newSingleMatcher();
      try {
        for (int i = 0; i < in.rules.length; i++) {
          int id = i;
          matcher.add(in.rules[id], (buffer, start, end) ->
              out.put(id, Math.toIntExact(start), Math.toIntExact(end)));
        }
      } catch (Exception | Error ex) {
        matcher.close();
        throw ex;
      }
      return new Sweep() {
        public void scan() { matcher.match(RMatch.stringBuffer(text)); }
        public void close() { matcher.close(); }
      };
    }
    Matcher[] matchers = new Matcher[in.rules.length];
    int[] shifts = new int[matchers.length];
    for (int id = 0; id < matchers.length; id++) {
      String word = in.rules[id];
      matchers[id] = Pattern.compile(word, Pattern.LITERAL).matcher("");
      shifts[id] = minimumShift(word);
    }
    return () -> {
      for (int id = 0; id < matchers.length; id++) {
        Matcher matcher = matchers[id].reset(text);
        int shift = shifts[id];
        if (shift == in.rules[id].length()) {
          while (matcher.find()) out.put(id, matcher.start(), matcher.end());
        } else {
          int from = 0;
          while (matcher.find(from)) {
            out.put(id, matcher.start(), matcher.end());
            from = matcher.start() + shift;
          }
        }
      }
    };
  }

  private static String quoted(String s) {
    return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
        .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + "\"";
  }

  // Each record is durable in the process pipe before starting another expensive sweep.
  private static void emit(Object... pairs) {
    StringBuilder line = new StringBuilder("{");
    for (int i = 0; i < pairs.length; i += 2) {
      if (i > 0) line.append(',');
      line.append(quoted((String) pairs[i])).append(':');
      Object value = pairs[i + 1];
      if (value instanceof String s) line.append(quoted(s));
      else if (value instanceof long[] times) line.append(Arrays.toString(times));
      else line.append(value);
    }
    System.out.println(line.append('}'));
    System.out.flush();
  }

  private static long[] phase(Sweep sweep, Output out, String phase, int minScans, int cap,
                              long budgetNs, ByteBuffer gold) {
    long[] samples = new long[cap];
    int size = 0;
    long elapsed = 0;
    do {
      emit("kind", "begin", "phase", phase, "index", size);
      long start = System.nanoTime();
      out.reset();
      sweep.scan();
      long ns = System.nanoTime() - start;
      samples[size] = ns;
      elapsed += ns;
      out.visit(gold, false);
      emit("kind", "scan", "phase", phase, "index", size, "ns", ns, "hits", out.count,
           "verified", true);
      size++;
    } while (size < cap && (size < minScans || elapsed < budgetNs));
    return Arrays.copyOf(samples, size);
  }

  private static void verifyDigest(Path dir, String digest, int count) throws IOException {
    String expected = Files.readString(dir.resolve("gold.sha")).strip();
    require(expected.length() >= 64 && expected.substring(0, 64).equals(digest), "Golden SHA-256");
    require(Integer.parseInt(Files.readString(dir.resolve("gold.count")).strip()) == count,
            "Golden hit count");
  }

  public static void main(String[] args) throws Exception {
    require(args.length == 6 || args.length == 7,
        "CompareRegex MODE ENGINE FIXTURE_DIR GOLD_FILE WARM_MS MEASURED_MS [MAX_SCANS]");
    String mode = args[0], engine = args[1];
    boolean generate = mode.equals("gold"), time = mode.equals("time");
    require(generate || time || mode.equals("check"), "Unknown mode");
    Path dir = Path.of(args[2]), file = Path.of(args[3]);
    int warmMs = Integer.parseInt(args[4]), measureMs = Integer.parseInt(args[5]);
    int cap = args.length == 7 ? Integer.parseInt(args[6]) : LIMIT;
    require(0 < cap && cap <= LIMIT && warmMs >= 0 && measureMs >= 0, "Invalid scan budget");
    require(time || (warmMs == 0 && measureMs == 0), "Use 0 0 for gold and check");
    Input in = Input.load(dir);
    require(engine.equals("jdk") || engine.equals("rmatch")
            || (engine.equals("indexof") && generate && !in.records), "Unknown engine or mode");
    ByteBuffer gold = generate ? null : ByteBuffer.wrap(Files.readAllBytes(file));
    String digest = generate ? "" : hash(gold.array());
    if (!generate) verifyDigest(dir, digest, gold.capacity() / (in.records ? 8 : 12));
    Output out = new Output(in);
    emit("kind", "metadata", "mode", mode, "engine", engine, "case", in.name,
         "rules", in.rules.length, "records", in.rows.length, "chars", in.chars,
         "translated", engine.equals("jdk") ? in.translated : 0, "sha256", digest,
         "warm_ms", warmMs, "measure_ms", measureMs, "max_scans", cap,
         "runtime", System.getProperty("java.runtime.version"), "arch", System.getProperty("os.arch"));
    emit("kind", "begin", "phase", "setup", "index", 0);
    long start = System.nanoTime();
    try (Sweep sweep = in.records ? recordSweep(in, engine, out) : wordSweep(in, engine, out)) {
      long setup = System.nanoTime() - start;
      emit("kind", "setup", "setup_ns", setup);
      long first;
      if (generate) {
        emit("kind", "begin", "phase", "first", "index", 0);
        start = System.nanoTime();
        out.reset();
        sweep.scan();
        first = System.nanoTime() - start;
        gold = ByteBuffer.allocate(out.sizeBytes());
        out.visit(gold, true);
        digest = hash(gold.array());
        verifyDigest(dir, digest, out.count);
        Files.write(file, gold.array(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        emit("kind", "scan", "phase", "first", "index", 0, "ns", first, "hits", out.count,
             "verified", true);
      } else {
        first = phase(sweep, out, "first", 1, 1, 0, gold)[0];
      }
      long[] warm = time ? phase(sweep, out, "warm", 1, cap, warmMs * 1_000_000L, gold) : new long[0];
      long[] measured = time ? phase(sweep, out, "measure", 3, cap, measureMs * 1_000_000L, gold) : new long[0];
      emit("kind", "complete", "setup_ns", setup, "first_ns", first, "warm_ns", warm,
           "times_ns", measured, "hits", out.count, "sha256", digest);
    }
  }
}
