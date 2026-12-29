using System.Diagnostics;
using System.Globalization;
using System.Text;
using Re = Resharp.Regex;

internal static class Program
{
    const int MaxScans = 100_000;

    static bool Flag(string field) => field switch
    {
        "0" => false,
        "1" => true,
        _ => throw new InvalidDataException("Expected a 0 or 1 flag")
    };

    static long Nanos(long ticks) => (long)Math.Round(ticks * (1e9 / Stopwatch.Frequency));

    static long Scan(Re re, string text, bool sumLengths)
    {
        if (!sumLengths) return re.Count(text.AsSpan());
        long answer = 0;
        using var matches = re.ValueMatches(text.AsSpan());
        foreach (var match in matches) answer += match.Length;
        return answer;
    }

    static int Run(Re re, string text, bool sumLengths, int milliseconds, ref long answer, long[]? times)
    {
        long budget = (long)Math.Ceiling(milliseconds * (Stopwatch.Frequency / 1000.0));
        long start = Stopwatch.GetTimestamp();
        int scans = 0;
        do
        {
            long begin = Stopwatch.GetTimestamp();
            long actual = Scan(re, text, sumLengths);
            long end = Stopwatch.GetTimestamp();
            if (answer >= 0 && answer != actual) throw new InvalidDataException("Scan result changed");
            answer = actual;
            if (times != null) times[scans] = Nanos(end - begin);
            scans++;
        } while (scans < MaxScans && Stopwatch.GetTimestamp() - start < budget);
        return scans;
    }

    static void Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        if (args.Length != 3) throw new ArgumentException("Driver CASE_DIR WARMUP_MS MEASURE_MS");
        int warmup = int.Parse(args[1], NumberStyles.None);
        int measure = int.Parse(args[2], NumberStyles.None);
        var utf8 = new UTF8Encoding(false, true);
        string Read(string name) => utf8.GetString(File.ReadAllBytes(Path.Combine(args[0], name)));
        var fields = File.ReadAllLines(Path.Combine(args[0], "case.txt"), utf8);
        if (fields.Length != 5 || fields[0].Length == 0) throw new InvalidDataException("Invalid case.txt");
        bool sumLengths = fields[1] switch
        {
            "count" => false,
            "count-spans" => true,
            _ => throw new InvalidDataException("Unknown model")
        };
        // The last field selects a Java factory. It has no effect on this engine.
        bool ignoreCase = Flag(fields[2]), unicode = Flag(fields[3]);
        string pattern = Read("pattern.txt");
        string text = Read("input.txt");
        var times = new long[MaxScans];

        long begin = Stopwatch.GetTimestamp();
        var options = Resharp.ResharpOptions.HighThroughputDefaults;
        options.UseDotnetUnicode = unicode;
        options.IgnoreCase = ignoreCase;
        // In standard patterns _, & and ~ are literals rather than RE# operators.
        var re = new Re(Re.FromRegex(pattern), options);
        long compile = Nanos(Stopwatch.GetTimestamp() - begin);

        long answer = -1;
        int warmed = Run(re, text, sumLengths, warmup, ref answer, null);
        int measured = Run(re, text, sumLengths, measure, ref answer, times);
        using var output = new StreamWriter(Console.OpenStandardOutput(), utf8);
        output.Write($"OK\t0\t{warmed}\t{compile}\t{answer}\t");
        for (int i = 0; i < measured; i++)
        {
            if (i > 0) output.Write(',');
            output.Write(times[i]);
        }
        output.WriteLine();

        // Off the clock, report the half-open UTF-16 spans as returned by RE#.
        long replay = 0;
        using var matches = re.ValueMatches(text.AsSpan());
        foreach (var match in matches)
        {
            output.WriteLine($"{match.Index}\t{match.Index + match.Length}");
            replay += sumLengths ? match.Length : 1;
        }
        if (replay != answer) throw new InvalidDataException("Replay disagrees with scans");
    }
}
