// Single worker, one contiguous UTF-8 block. No SOM or event materialization in timing.
#include <hs/hs.h>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using Clock = std::chrono::steady_clock;
using Event = std::pair<unsigned, unsigned long long>;
static long long elapsed(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
}

static int count(unsigned, unsigned long long, unsigned long long, unsigned, void *ctx) {
    ++*static_cast<size_t *>(ctx);
    return 0;
}

static int record(unsigned id, unsigned long long, unsigned long long end, unsigned, void *ctx) {
    auto &out = *static_cast<std::vector<Event> *>(ctx);
    if (out.size() >= out.capacity()) return 1;
    out.emplace_back(id, end);
    return 0;
}

static void require(bool ok, const std::string &message) {
    if (!ok) throw std::runtime_error(message);
}

int main(int argc, char **argv) try {
    require(argc == 3, "usage: scan CASE_DIRECTORY EXPECTED_HITS");
    const std::string dir(argv[1]);
    const size_t expected = std::stoull(argv[2]);
    require(hs_valid_platform() == HS_SUCCESS, "unsupported CPU");
    std::ifstream file(dir + "/corpus.bin", std::ios::binary);
    std::ifstream rules(dir + "/patterns.hs");
    require(file && rules, "missing input");
    const std::string data((std::istreambuf_iterator<char>(file)), {});
    require(!file.bad() && !data.empty() && data.size() <= UINT_MAX, "invalid block size");
    std::vector<std::string> expressions;
    std::vector<unsigned> ids;
    std::string line;
    while (std::getline(rules, line)) {
        const auto prefix = std::to_string(ids.size() + 1) + ":/";
        require(line.compare(0, prefix.size(), prefix) == 0 && line.back() == '/' &&
                line.size() > prefix.size() + 1 && line.find('\0') == std::string::npos,
                "expected sequential unflagged id:/expression/ rows");
        expressions.push_back(line.substr(prefix.size(), line.size() - prefix.size() - 1));
        ids.push_back(ids.size() + 1);
    }
    require(!rules.bad() && !ids.empty(), "empty or unreadable expressions");
    std::vector<const char *> ptrs;
    for (auto &expr : expressions) ptrs.push_back(expr.c_str());
    std::vector<unsigned> flags(ids.size(), 0);
    hs_database_t *raw = nullptr;
    hs_compile_error_t *err = nullptr;
    const auto start = Clock::now();
    if (hs_compile_multi(ptrs.data(), flags.data(), ids.data(), ids.size(), HS_MODE_BLOCK,
                         nullptr, &raw, &err) != HS_SUCCESS) {
        const std::string why = err ? err->message : "compile failed";
        hs_free_compile_error(err);
        throw std::runtime_error(why);
    }
    std::unique_ptr<hs_database_t, decltype(&hs_free_database)> db(raw, hs_free_database);
    hs_scratch_t *space = nullptr;
    require(hs_alloc_scratch(db.get(), &space) == HS_SUCCESS, "scratch allocation failed");
    std::unique_ptr<hs_scratch_t, decltype(&hs_free_scratch)> scratch(space, hs_free_scratch);
    const auto setup = elapsed(start);
    long long samples[12];
    for (auto &sample : samples) {
        size_t hits = 0;
        const auto before = Clock::now();
        const auto rc = hs_scan(db.get(), data.data(), data.size(), 0, space, count, &hits);
        sample = elapsed(before);
        require(rc == HS_SUCCESS && hits == expected, "scan failed or unexpected callback count");
    }
    std::vector<Event> out;
    out.reserve(expected);
    require(hs_scan(db.get(), data.data(), data.size(), 0, space, record, &out) == HS_SUCCESS
            && out.size() == expected, "invalid replay");
    char *info = nullptr;
    require(hs_database_info(db.get(), &info) == HS_SUCCESS, "missing database info");
    std::cout << info << '\n' << setup << ' ' << ids.size() << ' ' << data.size();
    std::free(info);
    for (auto sample : samples) std::cout << ' ' << sample;
    std::cout << '\n';
    for (const auto &item : out) std::cout << item.first << ' ' << item.second << '\n';
    return std::cout.flush() ? 0 : 1;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
