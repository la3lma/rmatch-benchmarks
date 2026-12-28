#include <re2/re2.h>

#include <charconv>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
using Rules = std::vector<std::unique_ptr<re2::RE2>>;

std::size_t number(std::string_view s) {
  std::size_t n{};
  const auto result = std::from_chars(s.data(), s.data() + s.size(), n);
  if (result.ec != std::errc{} || result.ptr != s.data() + s.size())
    throw std::runtime_error("invalid unsigned integer");
  return n;
}

std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in) throw std::runtime_error("cannot open " + path);
  const std::streamoff length = in.tellg();
  if (length <= 0) throw std::runtime_error("empty or unreadable file " + path);
  std::string data(static_cast<std::size_t>(length), '\0');
  if (!in.seekg(0).read(data.data(), length))
    throw std::runtime_error("short read of " + path);
  return data;
}

// Validate UTF-8 once, outside the timers. Count a supplementary scalar as two
// Java units. The byte offsets printed during replay refer to the original file.
std::size_t utf16_units(std::string_view text) {
  std::size_t units = 0;
  for (std::size_t i = 0; i < text.size();) {
    const auto lead = static_cast<unsigned char>(text[i++]);
    if (lead < 0x80) {
      ++units;
      continue;
    }
    if (lead < 0xc2 || lead > 0xf4) throw std::runtime_error("invalid UTF-8 lead");
    const int extra = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    unsigned cp = lead & (0x3fU >> extra);
    for (int j = 0; j < extra; ++j) {
      if (i == text.size() || (text[i] & 0xc0) != 0x80)
        throw std::runtime_error("invalid UTF-8 continuation");
      cp = (cp << 6) | (text[i++] & 0x3f);
    }
    if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
        (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
      throw std::runtime_error("invalid UTF-8 scalar");
    units += cp >= 0x10000 ? 2 : 1;
  }
  return units;
}

std::vector<std::string> read_patterns(const std::string& path) {
  const std::string data = read_file(path);
  utf16_units(data);
  std::vector<std::string> patterns;
  for (std::size_t pos = 0; pos < data.size();) {
    const auto nl = data.find('\n', pos);
    const auto row = std::string_view(data).substr(pos, nl - pos);
    const auto tab = row.find('\t');
    if (tab == std::string_view::npos || tab + 1 == row.size() ||
        row.substr(0, tab) != std::to_string(patterns.size() + 1))
      throw std::runtime_error("invalid TSV registration");
    patterns.emplace_back(row.substr(tab + 1));
    if (nl == std::string::npos) break;
    pos = nl + 1;
  }
  return patterns;
}

template <bool Replay, bool Overlap>
std::size_t scan(const Rules& rules, absl::string_view text) {
  std::size_t count = 0;
  for (std::size_t i = 0; i < rules.size(); ++i) {
    const auto& rule = *rules[i];
    absl::string_view hit;
    std::size_t offset = 0;
    while (rule.Match(text, offset, text.size(), re2::RE2::UNANCHORED, &hit, 1)) {
      if (hit.empty()) throw std::runtime_error("empty match");
      const auto begin = static_cast<std::size_t>(hit.data() - text.data());
      const auto end = begin + hit.size();
      if constexpr (Replay)
        std::cout << i + 1 << ':' << begin << ':' << end << '\n';
      ++count;
      if constexpr (Overlap) {
        offset = begin + 1;
        while (offset < text.size() && (text[offset] & 0xc0) == 0x80) ++offset;
      } else {
        offset = end;
      }
    }
  }
  return count;
}

std::int64_t elapsed(Clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
}
}  // namespace

int main(int argc, char** argv) try {
  std::ios::sync_with_stdio(false);
  if (argc != 5) throw std::runtime_error("usage: runner DIR SCANS OVERLAP EXPECTED_HITS");
  const std::string dir = argv[1];
  const auto scans = number(argv[2]);
  const auto overlap = number(argv[3]);
  const auto expected = number(argv[4]);
  if (scans == 0 || overlap > 1) throw std::runtime_error("invalid scan options");
  const auto text = read_file(dir + "/corpus.bin");
  const auto units = utf16_units(text);
  const auto patterns = read_patterns(dir + "/patterns.tsv");
  std::vector<std::int64_t> timings(scans);

  const auto start = Clock::now();
  Rules rules;
  rules.reserve(patterns.size());
  for (const auto& pattern : patterns) {
    auto rule = std::make_unique<re2::RE2>(pattern);
    if (!rule->ok()) throw std::runtime_error(rule->error());
    rules.push_back(std::move(rule));
  }
  const auto registration_ns = elapsed(start);

  const auto measure = overlap ? scan<false, true> : scan<false, false>;
  std::size_t hits = 0;
  for (auto& ns : timings) {
    const auto before = Clock::now();
    hits = measure(rules, text);
    ns = elapsed(before);
    if (hits != expected) throw std::runtime_error("unexpected timed hit count");
  }
  std::cout << "{\"hits\":" << hits << ",\"patterns\":" << rules.size()
            << ",\"units\":" << units << ",\"registration_ns\":" << registration_ns
            << ",\"times_ns\":[";
  for (std::size_t i = 0; i < scans; ++i) {
    if (i) std::cout << ',';
    std::cout << timings[i];
  }
  std::cout << "]}\n";
  const auto replay = overlap ? scan<true, true> : scan<true, false>;
  if (replay(rules, text) != expected) throw std::runtime_error("unexpected replay hit count");
  std::cout.flush();
  return std::cout ? 0 : 1;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
