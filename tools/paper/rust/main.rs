use regex_automata::{meta::Regex, util::syntax};
use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MAX_SCANS: usize = 100_000;

fn flag(value: &str) -> Result<bool, &'static str> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err("expected a 0 or 1 flag"),
    }
}

fn run(
    re: &Regex,
    text: &[u8],
    sum_lengths: bool,
    budget: Duration,
    answer: &mut Option<usize>,
    mut times: Option<&mut Vec<u128>>,
) -> Result<usize, &'static str> {
    let start = Instant::now();
    for scan in 1..=MAX_SCANS {
        let begin = Instant::now();
        let actual = if sum_lengths {
            re.find_iter(text).map(|m| m.len()).sum()
        } else {
            re.find_iter(text).count()
        };
        let elapsed = begin.elapsed();
        if *answer.get_or_insert(actual) != actual {
            return Err("scan result changed");
        }
        if let Some(samples) = times.as_mut() {
            samples.push(elapsed.as_nanos());
        }
        if start.elapsed() >= budget {
            return Ok(scan);
        }
    }
    Ok(MAX_SCANS)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [directory, warmup, measure] = args.as_slice() else {
        return Err("expected paper-rust CASE_DIR WARMUP_MS MEASURE_MS".into());
    };
    let directory = PathBuf::from(directory);
    let warmup = Duration::from_millis(warmup.to_str().ok_or("invalid warmup")?.parse()?);
    let measure = Duration::from_millis(measure.to_str().ok_or("invalid duration")?.parse()?);
    let spec = fs::read_to_string(directory.join("case.txt"))?;
    // The route is only for the Java adapter.
    let fields: Vec<_> = spec.lines().collect();
    if fields.len() != 5 || fields[0].is_empty() {
        return Err("invalid case.txt".into());
    }
    let sum_lengths = match fields[1] {
        "count" => false,
        "count-spans" => true,
        _ => return Err("unknown model".into()),
    };
    let insensitive = flag(fields[2])?;
    let unicode = flag(fields[3])?;
    let pattern = fs::read_to_string(directory.join("pattern.txt"))?;
    let text = fs::read_to_string(directory.join("input.txt"))?.into_bytes();
    let mut times = Vec::with_capacity(MAX_SCANS);

    // Rebar's rust/regex runner uses the byte-oriented meta engine. Unicode
    // character classes are controlled independently of UTF-8 boundaries.
    let begin = Instant::now();
    let re = Regex::builder()
        .configure(
            Regex::config()
                .utf8_empty(false)
                .nfa_size_limit(Some(100 << 20)),
        )
        .syntax(
            syntax::Config::new()
                .utf8(false)
                .unicode(unicode)
                .case_insensitive(insensitive),
        )
        .build_many(&[pattern])?;
    let compile = begin.elapsed().as_nanos();

    let mut answer = None;
    let warmed = run(&re, &text, sum_lengths, warmup, &mut answer, None)?;
    run(
        &re,
        &text,
        sum_lengths,
        measure,
        &mut answer,
        Some(&mut times),
    )?;
    let answer = answer.ok_or("no scans")?;
    let mut output = BufWriter::new(io::stdout().lock());
    write!(output, "OK\t0\t{warmed}\t{compile}\t{answer}\t")?;
    for (index, sample) in times.iter().enumerate() {
        if index > 0 {
            write!(output, ",")?;
        }
        write!(output, "{sample}")?;
    }
    writeln!(output)?;

    // Untimed replay. Keep the half-open byte offsets returned by the engine.
    let mut replay = 0;
    for m in re.find_iter(&text) {
        writeln!(output, "{}\t{}", m.start(), m.end())?;
        replay += if sum_lengths { m.len() } else { 1 };
    }
    if replay != answer {
        return Err("replay disagrees with scans".into());
    }
    output.flush()?;
    Ok(())
}
