using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Re = Resharp.Regex;

// A group limits the number of live matchers. Rules are never joined into an alternation.
internal static class Program
{
    const int BatchSize = 128;

    static string[] Read(string dir, string file, int count)
    {
        var lines = File.ReadLines(Path.Combine(dir, file), new UTF8Encoding(false, true))
            .Take(count).ToArray();
        if (count <= 0 || lines.Length != count) throw new InvalidDataException(file);
        return lines;
    }

    static Re Compile(string pattern)
    {
        // Unlike standard regex, RE# reserves _, & and ~. The pinned data has no
        // already-escaped operators. A pair of backslashes denotes a literal backslash.
        return new Re(Re.FromRegex(pattern), Resharp.ResharpOptions.HighThroughputDefaults);
    }

    static int Scan(Re[] rules, string[] records, int offset, List<int>[]? audit)
    {
        int count = 0;
        for (int row = 0; row < records.Length; row++)
        {
            var text = records[row].AsSpan();
            for (int i = 0; i < rules.Length; i++)
            {
                if (!rules[i].IsMatch(text)) continue;
                count++;
                if (audit != null) audit[row].Add(offset + i + 1);
            }
        }
        return count;
    }

    static long Elapsed(long start) =>
        (long)Math.Round((Stopwatch.GetTimestamp() - start) * (1e9 / Stopwatch.Frequency));

    static void Measure(string[] patterns, string[] records, int offset, List<int>[] audit,
                        ref long registration, long[] times)
    {
        long start = Stopwatch.GetTimestamp();
        var rules = new Re[Math.Min(BatchSize, patterns.Length - offset)];
        for (int i = 0; i < rules.Length; i++) rules[i] = Compile(patterns[offset + i]);
        registration += Elapsed(start);

        int hits = -1;
        for (int i = 0; i < times.Length; i++)
        {
            start = Stopwatch.GetTimestamp();
            int actual = Scan(rules, records, offset, null);
            times[i] += Elapsed(start);
            if (i > 0 && actual != hits) throw new InvalidDataException("Scan count changed");
            hits = actual;
        }
        if (Scan(rules, records, offset, audit) != hits)
            throw new InvalidDataException("Replay count changed");
    }

    public static void Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        if (args.Length != 4) throw new ArgumentException("Expected directory, rules, records, scans");
        var patterns = Read(args[0], "patterns.txt", int.Parse(args[1]));
        var records = Read(args[0], "records.txt", int.Parse(args[2]));
        if (records.Any(text => !System.Text.Ascii.IsValid(text)))
            throw new InvalidDataException("Expected ASCII records in the pinned fixture");
        var times = new long[int.Parse(args[3])];
        if (times.Length == 0) throw new ArgumentException("Need at least one scan");
        var audit = records.Select(_ => new List<int>()).ToArray();
        long registration = 0;
        int batches = 0;
        for (int offset = 0; offset < patterns.Length; offset += BatchSize)
        {
            Measure(patterns, records, offset, audit, ref registration, times);
            batches++;
        }

        // Sequential batches append IDs in numeric order within each record.
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int row = 0; row < audit.Length; row++)
            foreach (int id in audit[row])
                digest.AppendData(Encoding.ASCII.GetBytes($"{row + 1}:{id}\n"));
        Console.WriteLine(JsonSerializer.Serialize(new {
            patterns = patterns.Length, records = records.Length,
            hits = audit.Sum(list => list.Count),
            ids = Convert.ToHexStringLower(digest.GetHashAndReset()),
            registration_ns = registration, times_ns = times, batches
        }));
    }
}
