#include <re2/re2.h>
#include <re2/set.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
using Hits = std::vector<std::pair<std::uint32_t, std::uint32_t>>;
struct Error : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// Single-threaded. PartialMatch can silently fall back to an NFA on DFA failure.
bool dfa_failed = false;
std::uint64_t resets = 0;

std::int64_t elapsed(Clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
}

std::int64_t positive(std::string_view s) {
  std::int64_t n{};
  auto r = std::from_chars(s.data(), s.data() + s.size(), n);
  if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || n <= 0)
    throw Error("expected a positive integer");
  return n;
}

std::vector<std::string> lines(const char* path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw Error("cannot open input");
  std::vector<std::string> rows;
  std::string row;
  while (std::getline(in, row)) {
    if (in.eof()) throw Error("missing final LF");
    if (std::any_of(row.begin(), row.end(), [](unsigned char c) { return c > 127; }))
      throw Error("non-ASCII input");
    rows.push_back(std::move(row));  // Keep CR, NUL and empty rows.
  }
  if (!in.eof() || in.bad()) throw Error("input read failed");
  return rows;
}

void save(const char* path, const Hits& hits) {
  std::ofstream out(path, std::ios::binary);
  for (const auto& [record, id] : hits) {
    for (auto n : {record, id}) {
      const unsigned char bytes[] = {std::uint8_t(n >> 24), std::uint8_t(n >> 16),
                                     std::uint8_t(n >> 8), std::uint8_t(n)};
      out.write(reinterpret_cast<const char*>(bytes), sizeof bytes);
    }
  }
  out.close();
  if (!out) throw Error("output write failed");
}
}  // namespace

int main(int argc, char** argv) try {
  if (argc != 6) throw Error("usage: re2 PATTERNS INPUTS HITS set|loop PASSES");
  const std::string_view mode = argv[4];
  const bool grouped = mode == "set";
  if (!grouped && mode != "loop") throw Error("invalid mode");
  std::vector<std::int64_t> scans(positive(argv[5]));
  const auto patterns = lines(argv[1]);
  const auto records = lines(argv[2]);
  if (patterns.empty() || patterns.size() > std::numeric_limits<int>::max() ||
      records.size() > std::numeric_limits<std::uint32_t>::max())
    throw Error("invalid row count");
  const int count = static_cast<int>(patterns.size());
  const char* env = std::getenv("RE2_MEMORY_BYTES");
  const auto budget = env ? positive(env) : (1LL << 30);
  const auto limit = grouped ? budget : budget / count;
  if (limit < 3 || limit > std::numeric_limits<std::int64_t>::max() / 2)
    throw Error("invalid RE2 memory budget");
  RE2::Options options;
  options.set_log_errors(false);
  options.set_max_mem(limit);
  re2::hooks::SetDFASearchFailureHook([](const re2::hooks::DFASearchFailure&) {
    dfa_failed = true;
  });
  re2::hooks::SetDFAStateCacheResetHook([](const re2::hooks::DFAStateCacheReset&) {
    ++resets;
  });

  const auto start = Clock::now();
  std::unique_ptr<RE2::Set> set;
  std::vector<std::unique_ptr<RE2>> rules;
  if (grouped) {
    set = std::make_unique<RE2::Set>(options, RE2::UNANCHORED);
    for (int i = 0; i < count; ++i)
      if (set->Add(patterns[i], nullptr) != i)
        throw Error("RE2 set add failed at rule " + std::to_string(i));
    const bool compiled = set->Compile();
    if (dfa_failed) throw Error("RE2 set DFA out of memory during compilation");
    if (!compiled) throw Error("RE2 set compilation failed");
  } else {
    rules.reserve(count);
    for (int i = 0; i < count; ++i) {
      rules.push_back(std::make_unique<RE2>(patterns[i], options));
      if (!rules.back()->ok() || dfa_failed)
        throw Error("RE2 compilation failed at rule " + std::to_string(i));
    }
  }
  const auto setup_ns = elapsed(start);

  Hits first, hits;
  std::vector<int> ids;
  ids.reserve(count);
  for (std::size_t pass = 0; pass < scans.size(); ++pass) {
    hits.clear();
    const auto before = Clock::now();
    for (std::size_t r = 0; r < records.size(); ++r) {
      const absl::string_view text = records[r];
      if (grouped) {
        RE2::Set::ErrorInfo error{};
        const bool found = set->Match(text, &ids, &error);
        if (dfa_failed || error.kind == RE2::Set::kOutOfMemory)
          throw Error("RE2 set DFA out of memory");
        if (error.kind != RE2::Set::kNoError || found != !ids.empty())
          throw Error("RE2 set match failed");
        for (int id : ids) {
          if (id < 0 || id >= count) throw Error("invalid RE2 rule index");
          hits.emplace_back(r, id);
        }
      } else {
        for (int i = 0; i < count; ++i) {
          if (RE2::PartialMatch(text, *rules[i])) hits.emplace_back(r, i);
          if (dfa_failed) throw Error("RE2 DFA out of memory at rule " + std::to_string(i));
        }
      }
    }
    scans[pass] = elapsed(before);
    std::sort(hits.begin(), hits.end());
    if (std::adjacent_find(hits.begin(), hits.end()) != hits.end())
      throw Error("duplicate record and rule index");
    if (pass == 0) first = hits;
    else if (first != hits) throw Error("inconsistent scan results");
  }
  save(argv[3], first);
  std::cout << "{\"setup_ns\":" << setup_ns << ",\"scans_ns\":[";
  for (std::size_t i = 0; i < scans.size(); ++i)
    std::cout << (i ? "," : "") << scans[i];
  std::cout << "],\"hits\":" << first.size() << ",\"memory_budget\":" << budget
            << ",\"max_mem_per_re2\":" << limit << ",\"dfa_cache_resets\":" << resets
            << "}\n" << std::flush;
  return std::cout ? 0 : 1;
} catch (const Error& e) {
  std::cerr << e.what() << '\n';
  return 1;
} catch (...) {
  std::cerr << "RE2 benchmark failed\n";
  return 1;
}
