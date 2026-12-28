using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BclRegex = System.Text.RegularExpressions.Regex;
using Re = Resharp.Regex;
using System.Text.RegularExpressions;

sealed class Driver
{
    private long hits;
    private List<string>? events;
    private readonly string text;
    private Re[]? re;
    private BclRegex[]? net;
    private Dictionary<string, int>? ids;

    Driver(string input) { text = input; }

    void Register(string[] words, string mode)
    {
        if (mode is "union" or "dotnetunion")
        {
            if (words.Length != 32 || words.Any(w => w.Length != 5 ||
                !w.Equals("SHERL", StringComparison.OrdinalIgnoreCase) || !w.All(char.IsAsciiLetter)))
                throw new ArgumentException("Union requires the 32 disjoint ASCII spellings of SHERL");
            ids = new(StringComparer.Ordinal);
            for (int i = 0; i < words.Length; i++) ids.Add(words[i], i + 1);
            words = new[] { string.Join('|', words) };
        }
        if (mode is "single" or "union")
        {
            re = new Re[words.Length];
            for (int i = 0; i < words.Length; i++)
            {
                // In this corpus every underscore is literal. RE# otherwise treats it as a wildcard.
                var pattern = words[i].Replace("_", @"\_");
                re[i] = new Re(pattern, Resharp.ResharpOptions.HighThroughputDefaults);
            }
        }
        else if (mode is "dotnet" or "dotnetunion")
        {
            net = new BclRegex[words.Length];
            for (int i = 0; i < words.Length; i++)
                net[i] = new BclRegex(words[i], RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
        }
        else throw new ArgumentException("Unknown mode");
    }

    void Hit(int id, int start, int len)
    {
        hits++;
        if (ids != null) id = ids.GetAlternateLookup<ReadOnlySpan<char>>()[text.AsSpan(start, len)];
        if (events is null) return;
        if (start < 0 || len <= 0 || start > text.Length - len) throw new InvalidDataException("Invalid span");
        events.Add($"{id}:{start}:{start+len}\n");
    }

    void Scan()
    {
        if (re != null)
        {
            for (int i = 0; i < re.Length; i++)
            {
                using var slices = re[i].ValueMatches(text.AsSpan());
                foreach (var s in slices)
                {
                    Hit(i+1, s.Index, s.Length);
                    // The iterator skips starts inside the emitted interval. Check them
                    // against the entire remaining text, including beyond that interval.
                    // Valid for this assertion-free, non-nullable set only.
                    for (int start = s.Index+1; start < s.Index+s.Length; start++)
                    {
                        int length = re[i].LongestEnd(text.AsSpan(start));
                        if (length > 0) Hit(i+1, start, length);
                    }
                }
            }
        }
        else
        {
            for (int i = 0; i < net!.Length; i++)
                foreach (var s in net[i].EnumerateMatches(text.AsSpan())) Hit(i+1, s.Index, s.Length);
        }
    }

    static long Nanos(long begin, long end) =>
        (long)Math.Round((end - begin) * (1e9 / Stopwatch.Frequency));

    public static void Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        if (args.Length != 3) throw new ArgumentException("Driver <workload> <single|union|dotnet|dotnetunion> <scans>");
        string dir = Path.GetFullPath(args[0]).TrimEnd(Path.DirectorySeparatorChar);
        using var index = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(dir)!, "index.json")));
        var spec = index.RootElement.GetProperty(Path.GetFileName(dir));
        if (Path.GetFileName(dir) != "rust-structure-full") throw new NotSupportedException("Expected full Rust structure fixture");
        long expected = spec.GetProperty("hits").GetInt64();
        var rows = File.ReadAllLines(Path.Combine(dir,"patterns.tsv"));
        var words = new string[rows.Length];
        for (int i=0;i<rows.Length;i++)
        {
            int tab = rows[i].IndexOf('\t');
            if (tab < 1 || int.Parse(rows[i][..tab]) != i+1) throw new InvalidDataException("Bad registration ID");
            words[i] = rows[i][(tab+1)..];
        }
        string input = new UTF8Encoding(false,true).GetString(File.ReadAllBytes(Path.Combine(dir,"corpus.bin")));
        if (input.Length != spec.GetProperty("utf16").GetInt32() || words.Length != spec.GetProperty("patterns").GetInt32())
            throw new InvalidDataException("Unexpected input sizes");
        long[] times = new long[int.Parse(args[2])];
        if (times.Length < 1) throw new ArgumentException("At least one scan is required");
        long begin = Stopwatch.GetTimestamp();
        var d = new Driver(input);
        d.Register(words, args[1]);
        long setup = Nanos(begin, Stopwatch.GetTimestamp());
        for (int i = 0; i < times.Length; i++)
        {
            d.hits = 0;
            long start = Stopwatch.GetTimestamp();
            d.Scan();
            times[i] = Nanos(start, Stopwatch.GetTimestamp());
            if (d.hits != expected) throw new InvalidDataException($"Expected {expected} hits, received {d.hits}");
        }
        d.events = new();
        d.hits = 0;
        d.Scan();
        d.events.Sort(StringComparer.Ordinal);
        var spans = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(string.Concat(d.events))));
        if (d.hits != expected || spans != spec.GetProperty("spans").GetString())
            throw new InvalidDataException($"Replay mismatch {d.hits}, {spans}");
        Console.WriteLine(JsonSerializer.Serialize(new { patterns=words.Length, units=input.Length, hits=d.hits,
            spans, registration_ns=setup, times_ns=times }));
    }
}
