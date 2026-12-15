// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard_calibration_check --packguard <binary> --expected <expected.tsv>
//     --fixtures <directory> --fixture <name> --config <config>
//     --policy <policy.toml> --site-rules <directory> [--column v101|v100]
//
// Runs one row of tests/data/calibration/expected.tsv (the CTest
// calibration.<fixture>.<config>): scans the fixture with
// `packguard scan --non-interactive --format json`, then checks the exit
// code of the requested column (default v101) and the row's conditions
// (checks100 always, checks101 for v101). The run is hermetic: every scan
// gets an explicit policy, rules directory and allowlist, so configuration
// installed on the host (/etc/packguard, /usr/local/etc/packguard) never
// takes part. Configs:
//   default               no rule packs, an empty allowlist
//   site                  the shipped site rule packs (examples/rules.d),
//                         read from the source tree at test time and staged
//                         into a private directory (root only loads rule
//                         packs from directories it owns)
//   allowlist             AST-SEC-002 entry pinned to the digest the first
//                         scan reports, package_name = the fixture
//   allowlist-wrong-name  the same entry for package_name "base-passwd"
//
// Exit status: 0 the row matches, 1 it does not (or the harness failed),
// 77 skipped: the scan could not run because this host cannot provide the
// sandbox (error code sandbox_*). A skip is reported as such by CTest and
// is never turned into a pass. PackGuard runs through fork()/execve() with
// an explicit argument vector; no shell is involved.

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

extern char** environ;

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

constexpr int kSkip = 77;

struct Row {
  std::string fixture;
  std::string config;
  int v100{-1};
  int v101{-1};
  std::string checks100;
  std::string checks101;
  std::string origin;
};

struct Options {
  std::string packguard;
  std::string expected;
  std::string fixtures;
  std::string fixture;
  std::string config;
  std::string policy;
  std::string site_rules;
  std::string column{"v101"};
};

// Owns a private temporary directory and removes it on every exit path.
class TempDir {
 public:
  TempDir() {
    const char* base = std::getenv("TMPDIR");
    std::string tmpl = std::string(base != nullptr && *base != '\0' ? base : "/tmp") +
                       "/packguard-calibration-XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (::mkdtemp(buf.data()) == nullptr) {
      throw std::runtime_error("mkdtemp: " + std::string(std::strerror(errno)));
    }
    path_ = buf.data();
  }
  TempDir(const TempDir&) = delete;
  TempDir& operator=(const TempDir&) = delete;
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path_, ec);
  }
  [[nodiscard]] const fs::path& path() const noexcept { return path_; }

 private:
  fs::path path_;
};

std::string read_text(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot open " + path.string());
  }
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_text(const fs::path& path, const std::string& text) {
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.flush();
    if (!out) {
      throw std::runtime_error("cannot write " + path.string());
    }
  }
  if (::chmod(path.c_str(), 0644) != 0) {
    throw std::runtime_error("chmod " + path.string() + ": " + std::strerror(errno));
  }
}

void make_dir(const fs::path& path) {
  if (::mkdir(path.c_str(), 0755) != 0 || ::chmod(path.c_str(), 0755) != 0) {
    throw std::runtime_error("mkdir " + path.string() + ": " + std::strerror(errno));
  }
}

int parse_exit(const std::string& text) {
  int v = -1;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
  if (ec != std::errc{} || ptr != text.data() + text.size()) {
    throw std::runtime_error("expected.tsv: bad exit code '" + text + "'");
  }
  return v;
}

std::vector<std::string> split(const std::string& line, char sep) {
  std::vector<std::string> out;
  std::size_t start = 0;
  for (;;) {
    const std::size_t at = line.find(sep, start);
    out.push_back(line.substr(start, at == std::string::npos ? std::string::npos : at - start));
    if (at == std::string::npos) {
      return out;
    }
    start = at + 1;
  }
}

Row find_row(const fs::path& tsv, const std::string& fixture, const std::string& config) {
  std::istringstream in(read_text(tsv));
  std::string line;
  bool header = false;
  std::optional<Row> found;
  while (std::getline(in, line)) {
    if (line.empty() || line.front() == '#') {
      continue;
    }
    const std::vector<std::string> c = split(line, '\t');
    if (c.size() != 7) {
      throw std::runtime_error("expected.tsv: row with " + std::to_string(c.size()) +
                               " columns: " + line);
    }
    if (!header) {
      if (c[0] != "fixture" || c[1] != "config" || c[2] != "v100" || c[3] != "v101" ||
          c[4] != "checks100" || c[5] != "checks101" || c[6] != "origin") {
        throw std::runtime_error("expected.tsv: unexpected header: " + line);
      }
      header = true;
      continue;
    }
    if (c[0] == fixture && c[1] == config) {
      if (found.has_value()) {
        throw std::runtime_error("expected.tsv: duplicate row " + fixture + " " + config);
      }
      found = Row{c[0], c[1], parse_exit(c[2]), parse_exit(c[3]), c[4], c[5], c[6]};
    }
  }
  if (!found.has_value()) {
    throw std::runtime_error("expected.tsv has no row " + fixture + " " + config);
  }
  return *found;
}

fs::path find_fixture(const fs::path& dir, const std::string& name) {
  std::vector<fs::path> hits;
  const std::string prefix = name + "_1.0-1_";
  for (const auto& entry : fs::directory_iterator(dir)) {
    const std::string f = entry.path().filename().string();
    if (f.starts_with(prefix) && f.ends_with(".deb") &&
        f.find('_', prefix.size()) == std::string::npos) {
      hits.push_back(entry.path());
    }
  }
  if (hits.size() != 1) {
    throw std::runtime_error("expected exactly one fixture " + prefix + "<arch>.deb in " +
                             dir.string() + ", found " + std::to_string(hits.size()));
  }
  return hits.front();
}

struct RunResult {
  int exit_code{-1};
  std::string out;
  std::string err;
};

// fork() + execve() with an explicit argv; the environment is inherited
// (sanitizer options, TMPDIR) with NO_COLOR=1 added.
RunResult run(const std::vector<std::string>& args) {
  int out_pipe[2];
  int err_pipe[2];
  if (::pipe2(out_pipe, O_CLOEXEC) != 0 || ::pipe2(err_pipe, O_CLOEXEC) != 0) {
    throw std::runtime_error("pipe: " + std::string(std::strerror(errno)));
  }
  std::vector<std::string> env;
  for (char** e = environ; e != nullptr && *e != nullptr; ++e) {
    if (std::string_view(*e).starts_with("NO_COLOR=")) {
      continue;
    }
    env.emplace_back(*e);
  }
  env.emplace_back("NO_COLOR=1");
  std::vector<char*> argv;
  for (const std::string& a : args) {
    argv.push_back(const_cast<char*>(a.c_str()));
  }
  argv.push_back(nullptr);
  std::vector<char*> envp;
  for (const std::string& e : env) {
    envp.push_back(const_cast<char*>(e.c_str()));
  }
  envp.push_back(nullptr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    throw std::runtime_error("fork: " + std::string(std::strerror(errno)));
  }
  if (pid == 0) {
    const int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull < 0 || ::dup2(devnull, STDIN_FILENO) < 0 || ::dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
        ::dup2(err_pipe[1], STDERR_FILENO) < 0) {
      ::_exit(127);
    }
    ::execve(argv[0], argv.data(), envp.data());
    ::_exit(127);
  }
  ::close(out_pipe[1]);
  ::close(err_pipe[1]);
  RunResult r;
  pollfd fds[2] = {{out_pipe[0], POLLIN, 0}, {err_pipe[0], POLLIN, 0}};
  std::string* sinks[2] = {&r.out, &r.err};
  int open_fds = 2;
  while (open_fds > 0) {
    if (::poll(fds, 2, -1) < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw std::runtime_error("poll: " + std::string(std::strerror(errno)));
    }
    for (int i = 0; i < 2; ++i) {
      if (fds[i].fd < 0 || fds[i].revents == 0) {
        continue;
      }
      char buf[8192];
      const ssize_t n = ::read(fds[i].fd, buf, sizeof buf);
      if (n > 0) {
        sinks[i]->append(buf, static_cast<std::size_t>(n));
      } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
        ::close(fds[i].fd);
        fds[i].fd = -1;
        --open_fds;
      }
    }
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      throw std::runtime_error("waitpid: " + std::string(std::strerror(errno)));
    }
  }
  if (!WIFEXITED(status)) {
    throw std::runtime_error("packguard terminated abnormally (wait status " +
                             std::to_string(status) + ")\nstderr:\n" + r.err);
  }
  r.exit_code = WEXITSTATUS(status);
  return r;
}

struct Scan {
  json report;
  RunResult process;
};

class Checker {
 public:
  explicit Checker(Options o) : o_(std::move(o)) {}

  int main() {
    const Row row = find_row(o_.expected, o_.fixture, o_.config);
    const fs::path deb = find_fixture(o_.fixtures, row.fixture);
    const int want = o_.column == "v100" ? row.v100 : row.v101;

    make_dir(tmp_.path() / "rules.d");
    if (o_.config == "site") {
      stage_site_rules();
    } else if (o_.config != "default" && o_.config != "allowlist" &&
               o_.config != "allowlist-wrong-name") {
      throw std::runtime_error("unknown config '" + o_.config + "'");
    }
    const fs::path empty_allowlist = tmp_.path() / "empty-allowlist.toml";
    write_text(empty_allowlist, "schema_version = 1\n");

    Scan scan = run_scan(deb, empty_allowlist, "scan");
    if (o_.config == "allowlist" || o_.config == "allowlist-wrong-name") {
      if (const int skip = skip_if_sandbox_unavailable(scan); skip != 0) {
        return skip;
      }
      const std::string digest = first_digest(scan.report, "AST-SEC-002");
      const fs::path allowlist = tmp_.path() / "allowlist.toml";
      write_text(allowlist,
                 "schema_version = 1\n\n[[allowlist]]\nrule_id = \"AST-SEC-002\"\nsha256 = \"" +
                     digest + "\"\npackage_name = \"" +
                     (o_.config == "allowlist" ? row.fixture : std::string("base-passwd")) +
                     "\"\nreason = \"calibration fixture\"\n");
      scan = run_scan(deb, allowlist, "scan-with-allowlist");
    }
    if (const int skip = skip_if_sandbox_unavailable(scan); skip != 0) {
      return skip;
    }

    std::vector<std::string> failures;
    const json& r = scan.report;
    const int got = r.at("exit_code").get<int>();
    if (got != want) {
      failures.push_back("exit " + std::to_string(got) + " != " + std::to_string(want));
    }
    check(r, row.checks100, failures);
    if (o_.column == "v101") {
      check(r, row.checks101, failures);
    }
    print_line(row, r, scan.process, failures);
    return failures.empty() ? 0 : 1;
  }

 private:
  void stage_site_rules() {
    const fs::path dst = tmp_.path() / "rules.d";
    std::size_t n = 0;
    std::vector<fs::path> packs;
    for (const auto& entry : fs::directory_iterator(o_.site_rules)) {
      if (entry.is_regular_file() && entry.path().extension() == ".toml") {
        packs.push_back(entry.path());
      }
    }
    std::sort(packs.begin(), packs.end());
    for (const fs::path& p : packs) {
      write_text(dst / p.filename(), read_text(p));
      ++n;
    }
    if (n == 0) {
      throw std::runtime_error("no *.toml rule packs in " + o_.site_rules);
    }
  }

  Scan run_scan(const fs::path& deb, const fs::path& allowlist, const std::string& tag) {
    const fs::path out = tmp_.path() / (tag + ".json");
    const std::vector<std::string> args = {o_.packguard,
                                           "scan",
                                           "--non-interactive",
                                           "--format",
                                           "json",
                                           "--policy",
                                           o_.policy,
                                           "--rules-dir",
                                           (tmp_.path() / "rules.d").string(),
                                           "--allowlist",
                                           allowlist.string(),
                                           "-o",
                                           out.string(),
                                           deb.string()};
    Scan s;
    s.process = run(args);
    static const std::regex kSanitizer(
        "ERROR: AddressSanitizer|runtime error:|ERROR: LeakSanitizer");
    if (std::regex_search(s.process.err, kSanitizer)) {
      throw std::runtime_error("sanitizer report from packguard:\n" + s.process.err);
    }
    if (!fs::exists(out)) {
      throw std::runtime_error("no report written (exit " + std::to_string(s.process.exit_code) +
                               "):\n" + s.process.err);
    }
    s.report = json::parse(read_text(out), nullptr, false);
    if (s.report.is_discarded() || !s.report.is_object()) {
      throw std::runtime_error("report is not a JSON object");
    }
    if (s.report.at("exit_code").get<int>() != s.process.exit_code) {
      throw std::runtime_error("report exit_code " + s.report.at("exit_code").dump() +
                               " != process exit " + std::to_string(s.process.exit_code));
    }
    return s;
  }

  // The host cannot provide the sandbox: report a skip, never a pass.
  static int skip_if_sandbox_unavailable(const Scan& s) {
    if (s.report.value("status", "") != "error") {
      return 0;
    }
    const std::string code = s.report.at("error").value("code", "");
    if (!code.starts_with("sandbox_")) {
      return 0;
    }
    std::cout << "SKIP: the sandbox is unavailable on this host (" << code << ": "
              << s.report.at("error").value("message", "") << ")\n";
    return kSkip;
  }

  static std::string first_digest(const json& r, const std::string& rule) {
    if (r.value("status", "") == "completed") {
      for (const json& f : r.at("findings")) {
        if (f.at("rule_id") == rule) {
          return f.at("artifact_sha256").get<std::string>();
        }
      }
    }
    throw std::runtime_error("the first scan reports no " + rule + " finding to allow-list");
  }

  static void check(const json& r, const std::string& spec, std::vector<std::string>& failures) {
    if (spec == "-" || spec.empty()) {
      return;
    }
    const bool completed = r.value("status", "") == "completed";
    std::map<std::string, int> counts;
    if (completed) {
      for (const json& f : r.at("findings")) {
        if (!f.at("suppressed").get<bool>()) {
          ++counts[f.at("rule_id").get<std::string>()];
        }
      }
    }
    static const std::regex kCount("([A-Z0-9.-]+)(=|<=|>=)([0-9]+)");
    for (const std::string& cond : split(spec, ';')) {
      if (cond.starts_with("error=")) {
        const std::string code =
            completed ? std::string("(completed)") : r.at("error").value("code", "");
        if (code != cond.substr(6)) {
          failures.push_back(cond + " (got " + code + ")");
        }
        continue;
      }
      if (!completed) {
        failures.push_back(cond + " (report not completed: " + r.at("error").value("code", "") +
                           ")");
        continue;
      }
      if (cond.starts_with("verdict:interactive=")) {
        const json& s = r.at("summary");
        const std::string got =
            s.at("prompt_escalated").get<bool>() ? "prompt" : s.at("verdict").get<std::string>();
        if (got != cond.substr(cond.find('=') + 1)) {
          failures.push_back(cond + " (got " + got + ")");
        }
        continue;
      }
      std::smatch m;
      if (!std::regex_match(cond, m, kCount)) {
        throw std::runtime_error("expected.tsv: bad condition '" + cond + "'");
      }
      const int got = counts[m[1].str()];
      const int n = std::stoi(m[3].str());
      const std::string op = m[2].str();
      const bool good = op == "=" ? got == n : (op == "<=" ? got <= n : got >= n);
      if (!good) {
        failures.push_back(cond + " (got " + std::to_string(got) + ")");
      }
    }
  }

  void print_line(const Row& row, const json& r, const RunResult& p,
                  const std::vector<std::string>& failures) const {
    std::ostringstream line;
    line << (failures.empty() ? "ok   " : "FAIL ") << row.fixture << ' ' << row.config << ' '
         << o_.column << " exit=" << r.at("exit_code").get<int>();
    if (r.value("status", "") == "completed") {
      const json& s = r.at("summary");
      std::vector<std::string> rules;
      for (const json& f : r.at("findings")) {
        if (!f.at("suppressed").get<bool>()) {
          rules.push_back(f.at("rule_id").get<std::string>());
        }
      }
      std::sort(rules.begin(), rules.end());
      rules.erase(std::unique(rules.begin(), rules.end()), rules.end());
      std::string joined;
      for (const std::string& id : rules) {
        joined += (joined.empty() ? "" : ",") + id;
      }
      line << " verdict=" << s.at("verdict").get<std::string>()
           << " score=" << s.at("risk_score").get<std::uint64_t>() << ' '
           << (joined.empty() ? "-" : joined);
    } else {
      line << " error=" << r.at("error").value("code", "");
    }
    if (!failures.empty()) {
      line << "  <- ";
      for (std::size_t i = 0; i < failures.size(); ++i) {
        line << (i == 0 ? "" : "; ") << failures[i];
      }
    }
    std::cout << line.str() << '\n' << "origin: " << row.origin << '\n';
    if (p.err.find("sandbox degraded") != std::string::npos) {
      std::cout << "note: the scan ran with a degraded sandbox on this host\n";
    }
    if (!failures.empty()) {
      std::cout << "report:\n" << r.dump(2) << "\nstderr:\n" << p.err << '\n';
    }
  }

  Options o_;
  TempDir tmp_;
};

std::optional<Options> parse_args(int argc, char** argv) {
  Options o;
  const std::map<std::string_view, std::string*> flags = {
      {"--packguard", &o.packguard}, {"--expected", &o.expected},     {"--fixtures", &o.fixtures},
      {"--fixture", &o.fixture},     {"--config", &o.config},         {"--policy", &o.policy},
      {"--site-rules", &o.site_rules}, {"--column", &o.column}};
  for (int i = 1; i < argc; i += 2) {
    const auto it = flags.find(argv[i]);
    if (it == flags.end() || i + 1 >= argc) {
      return std::nullopt;
    }
    *it->second = argv[i + 1];
  }
  if (o.packguard.empty() || o.expected.empty() || o.fixtures.empty() || o.fixture.empty() ||
      o.config.empty() || o.policy.empty() || o.site_rules.empty() ||
      (o.column != "v101" && o.column != "v100")) {
    return std::nullopt;
  }
  return o;
}

}  // namespace

int main(int argc, char** argv) {
  const auto options = parse_args(argc, argv);
  if (!options.has_value()) {
    std::cerr << "usage: packguard_calibration_check --packguard <binary> --expected <tsv> "
                 "--fixtures <dir> --fixture <name> --config <config> --policy <policy.toml> "
                 "--site-rules <dir> [--column v101|v100]\n";
    return 1;
  }
  try {
    Checker checker(*options);
    return checker.main();
  } catch (const std::exception& e) {
    std::cout << "FAIL " << options->fixture << ' ' << options->config << ": " << e.what() << '\n';
    return 1;
  }
}
