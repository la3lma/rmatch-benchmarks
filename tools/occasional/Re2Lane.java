import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.util.List;

/** One worker. Reuse compiled matchers and include overlapping starts when necessary. */
public final class Re2Lane implements Measure.Lane {
  private final boolean overlap = Boolean.getBoolean("occasional.overlap");
  private Matcher[] rules;
  private Measure sink;

  public void register(List<String> patterns, String text, Measure results) {
    rules = patterns.stream().map(p -> Pattern.compile(p).matcher(text)).toArray(Matcher[]::new);
    sink = results;
  }

  public void scan() {
    for (int i = 0; i < rules.length; i++) {
      Matcher rule = rules[i];
      rule.reset();
      boolean matched = rule.find();
      while (matched) {
        sink.hit(i + 1, rule.start(), rule.end());
        matched = overlap ? rule.find(rule.start() + 1) : rule.find();
      }
    }
  }
}
