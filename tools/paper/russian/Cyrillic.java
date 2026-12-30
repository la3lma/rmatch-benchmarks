import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import no.rmz.rmatch.Action;
import no.rmz.rmatch.Buffer;
import no.rmz.rmatch.Matcher;
import no.rmz.rmatch.RMatch;

/** One process, one expression, one explicitly requested implementation. */
public final class Cyrillic implements Action {
  private static final int LIMIT = 100_000;
  private final long[] samples = new long[LIMIT];
  private final String original;
  private final boolean letters;
  private final boolean countSpans;
  private long[] hits = new long[64];
  private int size;
  private boolean unordered;
  private int answer = -1;

  private Cyrillic(String text, String model) {
    original = text;
    letters = model.equals("count");
    countSpans = switch (model) {
      case "count" -> false;
      case "count-spans" -> true;
      default -> throw new IllegalArgumentException("Unsupported model " + model);
    };
  }

  // A String has int offsets. Sorting this key orders starts ascending, then ends descending.
  @Override public void performMatch(Buffer ignored, long start, long end) {
    long key = (start << 32) | (~end & 0xffff_ffffL);
    if (size == hits.length) hits = Arrays.copyOf(hits, Math.multiplyExact(size, 2));
    if (size != 0 && key < hits[size - 1]) unordered = true;
    hits[size++] = key;
  }

  private static int start(long key) { return (int) (key >>> 32); }
  private static int end(long key) { return ~(int) key; }

  private int scan(Matcher matcher) {
    size = 0;
    unordered = false;
    matcher.match(RMatch.stringBuffer(project(original, letters)));
    // Callback order is unspecified. Keep the longest span at the earliest available
    // start and ignore every start inside it. Compact in place for the replay.
    if (unordered) Arrays.sort(hits, 0, size);
    int cursor = 0, kept = 0, length = 0;
    for (int i = 0; i < size; i++) {
      long key = hits[i];
      int first = start(key);
      if (first < cursor) continue;
      hits[kept++] = key;
      cursor = end(key);
      length += cursor - first;
    }
    size = kept;
    return countSpans ? length : kept;
  }

  private int phase(Matcher matcher, long budgetNs) {
    int n = 0;
    long begin = System.nanoTime(), stop;
    do {
      long before = System.nanoTime();
      int result = scan(matcher);
      stop = System.nanoTime();
      samples[n++] = stop - before;
      if (answer == -1) answer = result;
      if (result != answer) throw new IllegalStateException("Inconsistent scan result");
    } while (n < LIMIT && stop - begin < budgetNs);
    return n;
  }

  // The measured queries only observe membership, runs and boundaries. One BMP
  // unit stays one unit. A surrogate needs an offset map and is out of scope.
  static String project(String text, boolean letters) {
    char[] mapped = new char[text.length()];
    for (int i = 0; i < mapped.length; i++) {
      char c = text.charAt(i);
      if (Character.isSurrogate(c)) throw new IllegalArgumentException("Requires BMP input");
      boolean member = letters ? Character.isLetter(c) : word(c);
      mapped[i] = member ? 'X' : ' ';
    }
    return new String(mapped);
  }

  private static boolean word(char c) {
    return Character.isAlphabetic(c) || c == 0x200c || c == 0x200d
        || switch (Character.getType(c)) {
          case Character.NON_SPACING_MARK, Character.COMBINING_SPACING_MARK,
              Character.ENCLOSING_MARK, Character.DECIMAL_DIGIT_NUMBER,
              Character.CONNECTOR_PUNCTUATION -> true;
          default -> false;
        };
  }

  private static String translate(String p, boolean letters) {
    if (letters && p.equals("\\p{L}{8,13}")) return "[A-Z]{8,13}";
    if (!letters && (p.equals("\\b\\w+\\b") || p.equals("\\b\\w{12,}\\b"))) return p;
    throw new IllegalArgumentException("Only the declared three predicates are supported");
  }

  private static long budget(String ms) {
    long ns = Math.multiplyExact(Long.parseLong(ms), 1_000_000L);
    if (ns < 0) throw new IllegalArgumentException("Negative phase duration");
    return ns;
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 3) {
      throw new IllegalArgumentException("Cyrillic CASE_DIR WARMUP_MS MEASURE_MS");
    }
    Path dir = Path.of(args[0]);
    long warm = budget(args[1]), measure = budget(args[2]);
    List<String> meta = Files.readAllLines(dir.resolve("case.txt"));
    if (meta.size() != 5) throw new IllegalArgumentException("Expected five metadata lines");
    String text = Files.readString(dir.resolve("input.txt"));
    if (!meta.get(2).equals("0") || !meta.get(3).equals("1")) {
      throw new IllegalArgumentException("Requires case-sensitive Unicode mode");
    }
    String source = Files.readString(dir.resolve("pattern.txt"));
    Cyrillic paper = new Cyrillic(text, meta.get(1));
    long begin = System.nanoTime();
    try (Matcher matcher = RMatch.newSingleMatcher()) {
      matcher.add(translate(source, paper.letters), paper);
      long compile = System.nanoTime() - begin;
      int warmed = paper.phase(matcher, warm);
      int measured = paper.phase(matcher, measure);
      if (paper.scan(matcher) != paper.answer) throw new IllegalStateException("Replay mismatch");
      paper.report(0L, warmed, compile, measured, text.length());
    }
  }

  private void report(long entries, int warmed, long compile, int measured, int units) {
    StringBuilder out = new StringBuilder("OK\t").append(entries).append('\t').append(warmed)
        .append('\t').append(compile).append('\t').append(answer).append('\t');
    for (int i = 0; i < measured; i++) {
      if (i != 0) out.append(',');
      out.append(samples[i]);
    }
    out.append('\n');
    for (int i = 0; i < size; i++) {
      int a = start(hits[i]), b = end(hits[i]);
      if (a >= b || b > units) throw new IllegalStateException("Invalid replay span");
      out.append(a).append('\t').append(b).append('\n');
    }
    System.out.print(out);
  }
}
