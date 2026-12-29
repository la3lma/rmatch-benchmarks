import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import no.rmz.rmatch.Action;
import no.rmz.rmatch.Buffer;
import no.rmz.rmatch.Matcher;
import no.rmz.rmatch.RMatch;
import no.rmz.rmatch.jni.events.LiteralSets;
import no.rmz.rmatch.jni.wide.WideMatchers;

/** One process, one expression, one explicitly requested implementation. */
public final class Paper implements Action {
  private static final int LIMIT = 100_000;
  private final long[] samples = new long[LIMIT];
  private final Buffer input;
  private final boolean countSpans;
  private long[] hits = new long[64];
  private int size;
  private boolean unordered;
  private int answer = -1;

  private Paper(String text, String model) {
    input = RMatch.stringBuffer(text);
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
    matcher.match(input);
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

  private static boolean flag(String value) {
    return switch (value) {
      case "0" -> false;
      case "1" -> true;
      default -> throw new IllegalArgumentException("Expected flag 0 or 1");
    };
  }

  private static String expression(List<String> meta, String pattern, String text) {
    boolean ignoreCase = flag(meta.get(2)), unicode = flag(meta.get(3));
    for (int i = 0; i + 1 < pattern.length(); i++) {
      if (pattern.charAt(i) != '\\') continue;
      char escape = pattern.charAt(++i);
      if (escape == 'p' || escape == 'P' || (unicode && "bBwWdDsS".indexOf(escape) >= 0)) {
        throw new UnsupportedOperationException("Unsupported Unicode escape in " + meta.get(0));
      }
    }
    // These archived extension families use unescaped dots. RC2 is always multiline.
    if (meta.get(0).startsWith("resharp/07-long-") && pattern.startsWith("(?m)")) {
      pattern = pattern.substring(4).replace(".", "[^\n]");
    } else if (meta.get(0).startsWith("resharp/02-monster/context-")) {
      pattern = pattern.replace(".{0,50}", "[^\n]{0,50}");
    }
    // RC2 dot includes LF. Only this exact expression consists of three unescaped dots.
    if (meta.get(0).startsWith("curated/06-cloud-flare-redos/simplified-")
        && pattern.equals(".*.*=.*") && text.indexOf('\n') >= 0) {
      pattern = pattern.replace(".", "[^\n]");
    }
    return ignoreCase ? "(?i)" + pattern : pattern;
  }

  private static long budget(String ms) {
    long ns = Math.multiplyExact(Long.parseLong(ms), 1_000_000L);
    if (ns < 0) throw new IllegalArgumentException("Negative phase duration");
    return ns;
  }

  public static void main(String[] args) throws Exception {
    if (args.length != 4) {
      throw new IllegalArgumentException("Paper CASE_DIR WARMUP_MS MEASURE_MS java|jni");
    }
    Path dir = Path.of(args[0]);
    long warm = budget(args[1]), measure = budget(args[2]);
    List<String> meta = Files.readAllLines(dir.resolve("case.txt"));
    if (meta.size() != 5) throw new IllegalArgumentException("Expected five metadata lines");
    String text = Files.readString(dir.resolve("input.txt"));
    String pattern = expression(meta, Files.readString(dir.resolve("pattern.txt")), text);
    Paper paper = new Paper(text, meta.get(1));
    String route = switch (args[3]) {
      case "java" -> "java";
      case "jni" -> switch (meta.get(4)) {
        case "wide", "literals" -> meta.get(4);
        default -> throw new IllegalArgumentException("No explicit JNI plan. Reuse the Java row.");
      };
      default -> throw new IllegalArgumentException("Expected java or jni");
    };

    long begin = System.nanoTime();
    try (Matcher matcher = switch (route) {
      case "wide" -> WideMatchers.newSingleMatcher();
      case "literals" -> LiteralSets.newSingleMatcher();
      default -> RMatch.newSingleMatcher();
    }) {
      if (route.equals("literals")) {
        // Explicit alternative plan. Every branch must be a distinct, simple literal.
        List<String> branches = List.of(pattern.split("\\|", -1));
        if (!LiteralSets.supports(branches)) throw new IllegalArgumentException("Invalid literal set");
        for (String branch : branches) matcher.add(branch, paper);
      } else {
        if (route.equals("wide") && !WideMatchers.supports(pattern)) {
          throw new IllegalArgumentException("Invalid wide literal");
        }
        matcher.add(pattern, paper);
      }
      long compile = System.nanoTime() - begin;
      int warmed = paper.phase(matcher, warm);
      int measured = paper.phase(matcher, measure);
      if (paper.scan(matcher) != paper.answer) throw new IllegalStateException("Replay mismatch");
      long entries = switch (route) {
        case "wide" -> WideMatchers.nativeScans();
        case "literals" -> LiteralSets.nativeScans();
        default -> 0L;
      };
      if (!route.equals("java") && (entries != warmed + measured + 1L
          || (route.equals("wide") && WideMatchers.copyCount() != 0))) {
        throw new IllegalStateException("JNI fallback during " + route + " run");
      }
      paper.report(entries, warmed, compile, measured, text.length());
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
