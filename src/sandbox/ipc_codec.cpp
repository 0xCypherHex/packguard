// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <string>
#include <utility>

#include <packguard/rules/scorer.hpp>
#include <packguard/sandbox/ipc.hpp>

namespace packguard::sandbox::ipc {

using ingestion::ArMember;
using ingestion::ManifestEntry;
using ingestion::PackageManifest;

namespace {

// --- Writer -------------------------------------------------------------------

class ByteWriter {
 public:
  void u8(std::uint8_t v) { out_.push_back(static_cast<std::byte>(v)); }
  void boolean(bool v) { u8(v ? 1U : 0U); }
  void u16(std::uint16_t v) { little_endian(v, 2); }
  void u32(std::uint32_t v) { little_endian(v, 4); }
  void u64(std::uint64_t v) { little_endian(v, 8); }
  void f64(double v) { u64(std::bit_cast<std::uint64_t>(v)); }
  void str(std::string_view s) {
    u32(static_cast<std::uint32_t>(s.size()));
    if (!s.empty()) {
      const std::size_t at = out_.size();
      out_.resize(at + s.size());
      std::memcpy(out_.data() + at, s.data(), s.size());
    }
  }
  void digest(const Sha256Digest& d) {
    for (const std::uint8_t b : d.bytes()) {
      u8(b);
    }
  }
  void opt_str(const std::optional<std::string>& s) {
    boolean(s.has_value());
    if (s.has_value()) {
      str(*s);
    }
  }
  void indices(const std::vector<std::uint32_t>& v) {
    u32(static_cast<std::uint32_t>(v.size()));
    for (const std::uint32_t i : v) {
      u32(i);
    }
  }
  [[nodiscard]] std::size_t size() const noexcept { return out_.size(); }
  [[nodiscard]] std::vector<std::byte> take() { return std::move(out_); }

 private:
  void little_endian(std::uint64_t v, int bytes) {
    for (int i = 0; i < bytes; ++i) {
      out_.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xffU));
    }
  }
  std::vector<std::byte> out_;
};

// --- Reader -------------------------------------------------------------------

class ByteReader {
 public:
  explicit ByteReader(std::span<const std::byte> data, std::string_view what) noexcept
      : data_(data), what_(what) {}

  Result<std::uint8_t> u8() {
    if (auto r = need(1); !r) {
      return fail(std::move(r).error());
    }
    return std::to_integer<std::uint8_t>(data_[pos_++]);
  }
  Result<bool> boolean() {
    auto v = u8();
    if (!v) {
      return fail(std::move(v).error());
    }
    if (*v > 1) {
      return bad("boolean out of range");
    }
    return *v == 1;
  }
  Result<std::uint16_t> u16() {
    auto v = little_endian(2);
    if (!v) {
      return fail(std::move(v).error());
    }
    return static_cast<std::uint16_t>(*v);
  }
  Result<std::uint32_t> u32() {
    auto v = little_endian(4);
    if (!v) {
      return fail(std::move(v).error());
    }
    return static_cast<std::uint32_t>(*v);
  }
  Result<std::uint64_t> u64() { return little_endian(8); }
  Result<double> f64() {
    auto v = u64();
    if (!v) {
      return fail(std::move(v).error());
    }
    return std::bit_cast<double>(*v);
  }
  Result<std::string> str(std::size_t max_len) {
    auto len = u32();
    if (!len) {
      return fail(std::move(len).error());
    }
    if (*len > max_len) {
      return bad("string field longer than " + std::to_string(max_len) + " bytes");
    }
    if (auto r = need(*len); !r) {
      return fail(std::move(r).error());
    }
    std::string s(reinterpret_cast<const char*>(data_.data() + pos_), *len);
    pos_ += *len;
    return s;
  }
  Result<std::optional<std::string>> opt_str(std::size_t max_len) {
    auto present = boolean();
    if (!present) {
      return fail(std::move(present).error());
    }
    if (!*present) {
      return std::optional<std::string>{};
    }
    auto s = str(max_len);
    if (!s) {
      return fail(std::move(s).error());
    }
    return std::optional<std::string>{std::move(*s)};
  }
  Result<Sha256Digest> digest() {
    if (auto r = need(kSha256DigestSize); !r) {
      return fail(std::move(r).error());
    }
    Sha256Digest::Bytes b{};
    for (auto& x : b) {
      x = std::to_integer<std::uint8_t>(data_[pos_++]);
    }
    return Sha256Digest{b};
  }
  // Reads an enumerator whose valid wire values are [lo, hi].
  template <typename E>
  Result<E> enumeration(std::uint8_t lo, std::uint8_t hi, std::string_view name) {
    auto v = u8();
    if (!v) {
      return fail(std::move(v).error());
    }
    if (*v < lo || *v > hi) {
      return bad(std::string(name) + " out of range");
    }
    return static_cast<E>(*v);
  }
  Result<std::uint32_t> count(std::size_t max, std::string_view name) {
    auto n = u32();
    if (!n) {
      return fail(std::move(n).error());
    }
    if (*n > max) {
      return bad(std::string(name) + " count exceeds " + std::to_string(max));
    }
    return n;
  }
  Result<std::vector<std::uint32_t>> indices(std::size_t max, std::string_view name) {
    auto n = count(max, name);
    if (!n) {
      return fail(std::move(n).error());
    }
    std::vector<std::uint32_t> v;
    v.reserve(*n);
    for (std::uint32_t i = 0; i < *n; ++i) {
      auto x = u32();
      if (!x) {
        return fail(std::move(x).error());
      }
      v.push_back(*x);
    }
    return v;
  }
  Result<void> expect_end() {
    if (pos_ != data_.size()) {
      return bad("trailing bytes after the message");
    }
    return ok();
  }

  [[nodiscard]] Unexpected<Error> bad(std::string what) const {
    return fail(ErrorCode::InternalProtocol,
                "IPC protocol violation: malformed " + std::string(what_) + ": " + what);
  }

 private:
  Result<void> need(std::size_t n) const {
    if (n > data_.size() - pos_) {
      return bad("truncated message");
    }
    return ok();
  }
  Result<std::uint64_t> little_endian(int bytes) {
    if (auto r = need(static_cast<std::size_t>(bytes)); !r) {
      return fail(std::move(r).error());
    }
    std::uint64_t v = 0;
    for (int i = 0; i < bytes; ++i) {
      v |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(data_[pos_++])) << (8 * i);
    }
    return v;
  }

  std::span<const std::byte> data_;
  std::string_view what_;
  std::size_t pos_{0};
};

// Monadic helper: evaluates `expr` (a Result) and assigns or returns on error.
#define PG_TRY_ASSIGN(lhs, expr)               \
  do {                                         \
    auto pg_tmp_ = (expr);                     \
    if (!pg_tmp_) {                            \
      return fail(std::move(pg_tmp_).error()); \
    }                                          \
    (lhs) = std::move(*pg_tmp_);               \
  } while (false)

constexpr auto kArtifactKindMax = static_cast<std::uint8_t>(ArtifactKind::PackageDiff);
constexpr auto kErrorCodeMax = static_cast<std::uint8_t>(ErrorCode::InternalAnalyzerUnavailable);

void write_error(ByteWriter& w, const Error& e) {
  w.u8(static_cast<std::uint8_t>(e.code));
  w.str(e.message.size() > kMaxErrorMessageBytes
            ? std::string_view(e.message).substr(0, kMaxErrorMessageBytes)
            : std::string_view(e.message));
}

Result<Error> read_error(ByteReader& r) {
  Error e;
  std::uint8_t code = 0;
  PG_TRY_ASSIGN(code, r.u8());
  const auto parsed = error_code_from_wire(code);
  if (!parsed.has_value()) {
    return r.bad("error code out of range");
  }
  e.code = *parsed;
  PG_TRY_ASSIGN(e.message, r.str(kMaxErrorMessageBytes));
  return e;
}

void write_finding(ByteWriter& w, const Finding& f) {
  w.str(f.rule_id);
  w.u8(static_cast<std::uint8_t>(f.category));
  w.u8(static_cast<std::uint8_t>(f.severity));
  w.u8(static_cast<std::uint8_t>(f.confidence));
  w.f64(f.score_weight);
  w.str(f.artifact_path);
  w.boolean(f.location.has_value());
  if (f.location.has_value()) {
    w.u32(f.location->line);
    w.u32(f.location->column);
  }
  w.str(f.evidence);
  w.str(f.rationale);
  w.str(f.remediation);
  w.digest(f.artifact_sha256);
}

Result<Finding> read_finding(ByteReader& r) {
  Finding f;
  PG_TRY_ASSIGN(f.rule_id, r.str(kMaxRuleIdLength));
  PG_TRY_ASSIGN(f.category, r.enumeration<Category>(0, static_cast<std::uint8_t>(Category::Diff),
                                                    "finding category"));
  PG_TRY_ASSIGN(f.severity,
                r.enumeration<Severity>(0, static_cast<std::uint8_t>(Severity::Critical),
                                        "finding severity"));
  PG_TRY_ASSIGN(f.confidence,
                r.enumeration<Confidence>(0, static_cast<std::uint8_t>(Confidence::High),
                                          "finding confidence"));
  PG_TRY_ASSIGN(f.score_weight, r.f64());
  PG_TRY_ASSIGN(f.artifact_path, r.str(kMaxArtifactPathLength));
  bool has_location = false;
  PG_TRY_ASSIGN(has_location, r.boolean());
  if (has_location) {
    SourceLocation loc;
    PG_TRY_ASSIGN(loc.line, r.u32());
    PG_TRY_ASSIGN(loc.column, r.u32());
    f.location = loc;
  }
  PG_TRY_ASSIGN(f.evidence, r.str(kMaxEvidenceLength));
  PG_TRY_ASSIGN(f.rationale, r.str(kMaxRationaleLength));
  PG_TRY_ASSIGN(f.remediation, r.str(kMaxRemediationLength));
  PG_TRY_ASSIGN(f.artifact_sha256, r.digest());
  return f;
}

void write_entry(ByteWriter& w, const ManifestEntry& e) {
  w.u8(static_cast<std::uint8_t>(e.stream));
  w.u8(static_cast<std::uint8_t>(e.type));
  w.str(e.path);
  w.str(e.link_target);
  w.u32(e.mode);
  w.u32(e.uid);
  w.u32(e.gid);
  w.u64(e.size);
  w.u32(e.device_major);
  w.u32(e.device_minor);
  w.u8(static_cast<std::uint8_t>(e.content));
  w.boolean(e.sha256.has_value());
  if (e.sha256.has_value()) {
    w.digest(*e.sha256);
  }
  w.boolean(e.has_blob);
  w.boolean(e.capability.has_value());
  if (e.capability.has_value()) {
    const ingestion::FileCapability& c = *e.capability;
    w.boolean(c.well_formed);
    w.u32(c.magic_etc);
    w.u32(c.raw_size);
    w.boolean(c.effective);
    w.u64(c.permitted);
    w.u64(c.inheritable);
    w.boolean(c.rootid.has_value());
    if (c.rootid.has_value()) {
      w.u32(*c.rootid);
    }
  }
}

Result<ManifestEntry> read_entry(ByteReader& r) {
  using namespace ingestion;
  ManifestEntry e;
  PG_TRY_ASSIGN(e.stream,
                r.enumeration<EntryStream>(static_cast<std::uint8_t>(EntryStream::DebControl),
                                           static_cast<std::uint8_t>(EntryStream::BuildDirectory),
                                           "entry stream"));
  PG_TRY_ASSIGN(e.type, r.enumeration<EntryType>(0, static_cast<std::uint8_t>(EntryType::Socket),
                                                 "entry type"));
  PG_TRY_ASSIGN(e.path, r.str(kMaxEntryPathBytes));
  PG_TRY_ASSIGN(e.link_target, r.str(kMaxLinkTargetBytes));
  PG_TRY_ASSIGN(e.mode, r.u32());
  PG_TRY_ASSIGN(e.uid, r.u32());
  PG_TRY_ASSIGN(e.gid, r.u32());
  PG_TRY_ASSIGN(e.size, r.u64());
  PG_TRY_ASSIGN(e.device_major, r.u32());
  PG_TRY_ASSIGN(e.device_minor, r.u32());
  PG_TRY_ASSIGN(e.content, r.enumeration<ContentKind>(
                               0, static_cast<std::uint8_t>(ContentKind::Data), "content kind"));
  bool has_sha = false;
  PG_TRY_ASSIGN(has_sha, r.boolean());
  if (has_sha) {
    Sha256Digest d;
    PG_TRY_ASSIGN(d, r.digest());
    e.sha256 = d;
  }
  PG_TRY_ASSIGN(e.has_blob, r.boolean());
  bool has_capability = false;
  PG_TRY_ASSIGN(has_capability, r.boolean());
  if (has_capability) {
    FileCapability c;
    PG_TRY_ASSIGN(c.well_formed, r.boolean());
    PG_TRY_ASSIGN(c.magic_etc, r.u32());
    PG_TRY_ASSIGN(c.raw_size, r.u32());
    PG_TRY_ASSIGN(c.effective, r.boolean());
    PG_TRY_ASSIGN(c.permitted, r.u64());
    PG_TRY_ASSIGN(c.inheritable, r.u64());
    bool has_rootid = false;
    PG_TRY_ASSIGN(has_rootid, r.boolean());
    if (has_rootid) {
      std::uint32_t rootid = 0;
      PG_TRY_ASSIGN(rootid, r.u32());
      c.rootid = rootid;
    }
    e.capability = c;
  }
  return e;
}

}  // namespace

std::optional<ErrorCode> error_code_from_wire(std::uint8_t value) noexcept {
  if (value > kErrorCodeMax) {
    return std::nullopt;
  }
  return static_cast<ErrorCode>(value);
}

std::string_view to_string(WorkerRole role) noexcept {
  switch (role) {
    case WorkerRole::Ingestion:
      return "ingestion worker";
    case WorkerRole::StaticAnalysis:
      return "static-analysis worker";
  }
  return "invalid worker";
}

// --- WorkerRequest -------------------------------------------------------------------

std::vector<std::byte> encode(const WorkerRequest& m) {
  ByteWriter w;
  w.u8(static_cast<std::uint8_t>(m.role));
  w.u8(static_cast<std::uint8_t>(m.artifact_kind));
  w.boolean(m.artifact_is_directory);
  w.str(m.artifact_name);
  w.str(m.build_root);
  w.digest(m.artifact_sha256);
  w.u64(m.limits.max_extracted_bytes);
  w.u32(m.limits.max_compression_ratio);
  w.u32(m.limits.worker_timeout_sec);
  w.u32(m.limits.max_memory_mb);
  return w.take();
}

Result<WorkerRequest> decode_worker_request(std::span<const std::byte> payload) {
  ByteReader r(payload, "worker request");
  WorkerRequest m;
  PG_TRY_ASSIGN(m.role, r.enumeration<WorkerRole>(1, 2, "worker role"));
  PG_TRY_ASSIGN(m.artifact_kind, r.enumeration<ArtifactKind>(0, kArtifactKindMax, "artifact kind"));
  if (m.artifact_kind == ArtifactKind::PackageDiff) {
    return r.bad("a worker never analyses a diff directly");
  }
  PG_TRY_ASSIGN(m.artifact_is_directory, r.boolean());
  PG_TRY_ASSIGN(m.artifact_name, r.str(ingestion::kMaxArtifactNameBytes));
  PG_TRY_ASSIGN(m.build_root, r.str(4096));
  PG_TRY_ASSIGN(m.artifact_sha256, r.digest());
  PG_TRY_ASSIGN(m.limits.max_extracted_bytes, r.u64());
  PG_TRY_ASSIGN(m.limits.max_compression_ratio, r.u32());
  PG_TRY_ASSIGN(m.limits.worker_timeout_sec, r.u32());
  PG_TRY_ASSIGN(m.limits.max_memory_mb, r.u32());
  if (auto e = r.expect_end(); !e) {
    return fail(std::move(e).error());
  }
  if (!rules::kMaxExtractedBytesBounds.contains(m.limits.max_extracted_bytes) ||
      !rules::kMaxCompressionRatioBounds.contains(m.limits.max_compression_ratio) ||
      !rules::kWorkerTimeoutSecBounds.contains(m.limits.worker_timeout_sec) ||
      !rules::kMaxMemoryMbBounds.contains(m.limits.max_memory_mb)) {
    return r.bad("limits out of range");
  }
  return m;
}

// --- SandboxReport -------------------------------------------------------------------

std::vector<std::byte> encode(const SandboxReport& m) {
  ByteWriter w;
  w.boolean(m.privileges_dropped);
  w.u32(m.uid);
  w.u32(m.gid);
  w.boolean(m.namespaces_isolated);
  w.u32(m.landlock_abi);
  w.boolean(m.seccomp_enforced);
  w.boolean(m.address_space_limited);
  const std::size_t n = std::min(m.degradations.size(), kMaxDegradations);
  w.u32(static_cast<std::uint32_t>(n));
  for (std::size_t i = 0; i < n; ++i) {
    w.str(std::string_view(m.degradations[i]).substr(0, kMaxDegradationBytes));
  }
  return w.take();
}

Result<SandboxReport> decode_sandbox_report(std::span<const std::byte> payload) {
  ByteReader r(payload, "sandbox report");
  SandboxReport m;
  PG_TRY_ASSIGN(m.privileges_dropped, r.boolean());
  PG_TRY_ASSIGN(m.uid, r.u32());
  PG_TRY_ASSIGN(m.gid, r.u32());
  PG_TRY_ASSIGN(m.namespaces_isolated, r.boolean());
  PG_TRY_ASSIGN(m.landlock_abi, r.u32());
  PG_TRY_ASSIGN(m.seccomp_enforced, r.boolean());
  PG_TRY_ASSIGN(m.address_space_limited, r.boolean());
  std::uint32_t n = 0;
  PG_TRY_ASSIGN(n, r.count(kMaxDegradations, "degradation"));
  for (std::uint32_t i = 0; i < n; ++i) {
    std::string s;
    PG_TRY_ASSIGN(s, r.str(kMaxDegradationBytes));
    m.degradations.push_back(std::move(s));
  }
  if (auto e = r.expect_end(); !e) {
    return fail(std::move(e).error());
  }
  return m;
}

// --- WorkerResponse ------------------------------------------------------------------

std::vector<std::byte> encode(const WorkerResponse& m) {
  ByteWriter w;
  w.boolean(m.error.has_value());
  if (m.error.has_value()) {
    write_error(w, *m.error);
  }
  w.u32(static_cast<std::uint32_t>(m.findings.size()));
  for (const Finding& f : m.findings) {
    write_finding(w, f);
  }
  w.u32(m.batched_findings);
  w.u32(static_cast<std::uint32_t>(m.script_coverage.size()));
  for (const analyzers::ScriptCoverage& c : m.script_coverage) {
    w.u32(c.entry_index);
    w.u8(static_cast<std::uint8_t>(c.status));
    w.str(std::string_view(c.detail).substr(0, analyzers::kMaxCoverageDetailBytes));
    w.u8(static_cast<std::uint8_t>(c.analyzer));  // Phase 4B
  }
  // Phase 4C: one ELF summary per elf_candidates entry.
  w.u32(static_cast<std::uint32_t>(m.elf_summaries.size()));
  for (const analyzers::ElfSummaryRecord& e : m.elf_summaries) {
    w.u32(e.entry_index);
    w.u8(static_cast<std::uint8_t>(e.kind));
    w.boolean(e.userland);
    w.boolean(e.go);
    w.u32(e.weaknesses);
  }
  return w.take();
}

Result<WorkerResponse> decode_worker_response(std::span<const std::byte> payload) {
  ByteReader r(payload, "worker response");
  WorkerResponse m;
  bool has_error = false;
  PG_TRY_ASSIGN(has_error, r.boolean());
  if (has_error) {
    Error e;
    PG_TRY_ASSIGN(e, read_error(r));
    m.error = std::move(e);
  }
  std::uint32_t n = 0;
  PG_TRY_ASSIGN(n, r.count(rules::kMaxFindingsPerArtifact, "finding"));
  if (has_error && n != 0) {
    return r.bad("an error response must not carry findings");
  }
  m.findings.reserve(std::min<std::size_t>(n, 4096));
  for (std::uint32_t i = 0; i < n; ++i) {
    Finding f;
    PG_TRY_ASSIGN(f, read_finding(r));
    m.findings.push_back(std::move(f));
  }
  PG_TRY_ASSIGN(m.batched_findings, r.count(kMaxWorkerFindings, "batched finding"));
  std::uint32_t coverage = 0;
  PG_TRY_ASSIGN(coverage, r.count(ingestion::kMaxManifestEntries, "script coverage"));
  for (std::uint32_t i = 0; i < coverage; ++i) {
    analyzers::ScriptCoverage c;
    PG_TRY_ASSIGN(c.entry_index, r.u32());
    PG_TRY_ASSIGN(c.status, r.enumeration<analyzers::CoverageStatus>(1, 2, "coverage status"));
    PG_TRY_ASSIGN(c.detail, r.str(analyzers::kMaxCoverageDetailBytes));
    PG_TRY_ASSIGN(c.analyzer,
                  r.enumeration<analyzers::ScriptAnalyzer>(0, 1, "coverage analyzer"));
    m.script_coverage.push_back(std::move(c));
  }
  std::uint32_t summaries = 0;
  PG_TRY_ASSIGN(summaries, r.count(ingestion::kMaxManifestEntries, "ELF summary"));
  m.elf_summaries.reserve(std::min<std::size_t>(summaries, 65536));
  for (std::uint32_t i = 0; i < summaries; ++i) {
    analyzers::ElfSummaryRecord e;
    PG_TRY_ASSIGN(e.entry_index, r.u32());
    PG_TRY_ASSIGN(e.kind, r.enumeration<analyzers::ElfObjectKind>(0, analyzers::kElfObjectKindMax,
                                                                   "ELF object kind"));
    PG_TRY_ASSIGN(e.userland, r.boolean());
    PG_TRY_ASSIGN(e.go, r.boolean());
    PG_TRY_ASSIGN(e.weaknesses, r.u32());
    if ((e.weaknesses & ~analyzers::kAllElfWeaknesses) != 0) {
      return r.bad("unknown ELF weakness bits");
    }
    m.elf_summaries.push_back(e);
  }
  if (has_error &&
      (m.batched_findings != 0 || !m.script_coverage.empty() || !m.elf_summaries.empty())) {
    return r.bad("an error response must not carry findings, coverage or ELF summaries");
  }
  if (auto e = r.expect_end(); !e) {
    return fail(std::move(e).error());
  }
  return m;
}

// --- RulePack ------------------------------------------------------------------------

namespace {

void write_list(ByteWriter& w, const std::vector<std::string>& list) {
  w.u32(static_cast<std::uint32_t>(list.size()));
  for (const std::string& s : list) {
    w.str(s);
  }
}

Result<std::vector<std::string>> read_list(ByteReader& r, std::string_view name) {
  std::uint32_t n = 0;
  PG_TRY_ASSIGN(n, r.count(rules::kMaxRuleListItems, name));
  std::vector<std::string> out;
  out.reserve(n);
  for (std::uint32_t i = 0; i < n; ++i) {
    std::string s;
    PG_TRY_ASSIGN(s, r.str(rules::kMaxRuleListItemBytes));
    out.push_back(std::move(s));
  }
  return out;
}

}  // namespace

std::vector<std::byte> encode(const rules::RulePack& pack) {
  ByteWriter w;
  w.u32(kRulePackWireVersion);
  write_list(w, pack.sources);
  w.u32(static_cast<std::uint32_t>(pack.rules.size()));
  for (const rules::ScriptRule& rule : pack.rules) {
    w.str(rule.id);
    w.str(rule.title);
    w.u8(static_cast<std::uint8_t>(rule.severity));
    w.u8(static_cast<std::uint8_t>(rule.confidence));
    w.f64(rule.score_weight);
    w.u8(rule.scopes);
    w.u16(rule.contexts);
    w.str(rule.rationale);
    w.str(rule.remediation);
    w.u8(static_cast<std::uint8_t>(rule.on));
    write_list(w, rule.commands);
    write_list(w, rule.args_any);
    write_list(w, rule.args_prefix);
    write_list(w, rule.args_contains);
    w.str(rule.args_regex);
    w.str(rule.line_regex);
    write_list(w, rule.piped_to);
    w.u8(rule.operations);
    write_list(w, rule.path_exact);
    write_list(w, rule.path_prefix);
    w.str(rule.path_regex);
    w.str(rule.content_regex);
    w.boolean(rule.include_staged);
    w.str(rule.regex);
    write_list(w, rule.contains);
    w.boolean(rule.skip_own_package);
    w.str(rule.source);
  }
  return w.take();
}

Result<rules::RulePack> decode_rule_pack(std::span<const std::byte> payload) {
  ByteReader r(payload, "rule pack");
  if (payload.size() > kMaxRulePackWireBytes) {
    return r.bad("larger than " + std::to_string(kMaxRulePackWireBytes) + " bytes");
  }
  std::uint32_t version = 0;
  PG_TRY_ASSIGN(version, r.u32());
  if (version != kRulePackWireVersion) {
    return r.bad("unsupported rule pack version");
  }
  rules::RulePack pack;
  {
    std::uint32_t n = 0;
    PG_TRY_ASSIGN(n, r.count(rules::kMaxRulePackFiles + 1, "rule pack source"));
    for (std::uint32_t i = 0; i < n; ++i) {
      std::string s;
      PG_TRY_ASSIGN(s, r.str(rules::kMaxRuleSourceBytes));
      pack.sources.push_back(std::move(s));
    }
  }
  std::uint32_t count = 0;
  PG_TRY_ASSIGN(count, r.count(rules::kMaxScriptRules, "rule"));
  pack.rules.reserve(count);
  for (std::uint32_t i = 0; i < count; ++i) {
    rules::ScriptRule rule;
    PG_TRY_ASSIGN(rule.id, r.str(kMaxRuleIdLength));
    PG_TRY_ASSIGN(rule.title, r.str(rules::kMaxRuleTitleBytes));
    PG_TRY_ASSIGN(
        rule.severity,
        r.enumeration<Severity>(0, static_cast<std::uint8_t>(Severity::Critical), "rule severity"));
    PG_TRY_ASSIGN(rule.confidence,
                  r.enumeration<Confidence>(0, static_cast<std::uint8_t>(Confidence::High),
                                            "rule confidence"));
    PG_TRY_ASSIGN(rule.score_weight, r.f64());
    PG_TRY_ASSIGN(rule.scopes, r.u8());
    PG_TRY_ASSIGN(rule.contexts, r.u16());
    PG_TRY_ASSIGN(rule.rationale, r.str(rules::kMaxRuleTextBytes));
    PG_TRY_ASSIGN(rule.remediation, r.str(rules::kMaxRuleTextBytes));
    PG_TRY_ASSIGN(rule.on, r.enumeration<rules::MatchOn>(1, 3, "rule matcher"));
    PG_TRY_ASSIGN(rule.commands, read_list(r, "rule commands"));
    PG_TRY_ASSIGN(rule.args_any, read_list(r, "rule args_any"));
    PG_TRY_ASSIGN(rule.args_prefix, read_list(r, "rule args_prefix"));
    PG_TRY_ASSIGN(rule.args_contains, read_list(r, "rule args_contains"));
    PG_TRY_ASSIGN(rule.args_regex, r.str(rules::kMaxRulePatternBytes));
    PG_TRY_ASSIGN(rule.line_regex, r.str(rules::kMaxRulePatternBytes));
    PG_TRY_ASSIGN(rule.piped_to, read_list(r, "rule piped_to"));
    PG_TRY_ASSIGN(rule.operations, r.u8());
    PG_TRY_ASSIGN(rule.path_exact, read_list(r, "rule path_exact"));
    PG_TRY_ASSIGN(rule.path_prefix, read_list(r, "rule path_prefix"));
    PG_TRY_ASSIGN(rule.path_regex, r.str(rules::kMaxRulePatternBytes));
    PG_TRY_ASSIGN(rule.content_regex, r.str(rules::kMaxRulePatternBytes));
    PG_TRY_ASSIGN(rule.include_staged, r.boolean());
    PG_TRY_ASSIGN(rule.regex, r.str(rules::kMaxRulePatternBytes));
    PG_TRY_ASSIGN(rule.contains, read_list(r, "rule contains"));
    PG_TRY_ASSIGN(rule.skip_own_package, r.boolean());
    PG_TRY_ASSIGN(rule.source, r.str(rules::kMaxRuleSourceBytes));
    pack.rules.push_back(std::move(rule));
  }
  if (auto e = r.expect_end(); !e) {
    return fail(std::move(e).error());
  }
  if (auto v = rules::validate_rule_pack(pack); !v) {
    return r.bad(v.error().message);
  }
  return pack;
}

// --- Findings batches ------------------------------------------------------------------

std::vector<Frame> encode_findings(const std::vector<Finding>& findings) {
  std::vector<Frame> frames;
  std::size_t i = 0;
  while (i < findings.size()) {
    ByteWriter body;
    std::uint32_t count = 0;
    while (i < findings.size() && (count == 0 || body.size() < kFindingsBatchBytes)) {
      write_finding(body, findings[i]);
      ++count;
      ++i;
    }
    ByteWriter head;
    head.u32(count);
    auto out = head.take();
    auto bytes = body.take();
    out.insert(out.end(), bytes.begin(), bytes.end());
    frames.push_back(Frame{FrameType::WorkerFindings, std::move(out)});
  }
  return frames;
}

Result<std::vector<Finding>> decode_findings_batch(std::span<const std::byte> payload,
                                                   std::size_t max_findings) {
  ByteReader r(payload, "findings batch");
  std::uint32_t n = 0;
  PG_TRY_ASSIGN(n, r.count(max_findings, "batched finding"));
  if (n == 0) {
    return r.bad("empty findings batch");
  }
  std::vector<Finding> out;
  out.reserve(std::min<std::size_t>(n, 4096));
  for (std::uint32_t i = 0; i < n; ++i) {
    Finding f;
    PG_TRY_ASSIGN(f, read_finding(r));
    out.push_back(std::move(f));
  }
  if (auto e = r.expect_end(); !e) {
    return fail(std::move(e).error());
  }
  return out;
}

// --- Manifest ---------------------------------------------------------------------------

std::vector<Frame> encode_manifest(const PackageManifest& m) {
  std::vector<Frame> frames;
  ByteWriter h;
  h.u32(kManifestWireVersion);
  h.u8(static_cast<std::uint8_t>(m.format));
  h.u8(static_cast<std::uint8_t>(m.compression));
  h.str(m.artifact_name);
  h.digest(m.artifact_sha256);
  h.str(m.deb_format_version);
  h.u32(static_cast<std::uint32_t>(m.members.size()));
  for (const ArMember& a : m.members) {
    h.str(a.name);
    h.u64(a.size);
    h.u8(static_cast<std::uint8_t>(a.role));
    h.u8(static_cast<std::uint8_t>(a.compression));
  }
  h.opt_str(m.metadata.name);
  h.opt_str(m.metadata.version);
  h.opt_str(m.metadata.architecture);
  // Phase 4C (wire version 3): package relations.
  h.u32(static_cast<std::uint32_t>(m.metadata.relations.size()));
  for (const ingestion::PackageRelation& rel : m.metadata.relations) {
    h.u8(static_cast<std::uint8_t>(rel.field));
    h.str(rel.text);
  }
  h.boolean(m.metadata.relations_truncated);
  h.indices(m.metadata_files);
  h.indices(m.script_entries);
  h.indices(m.elf_candidates);
  h.u32(static_cast<std::uint32_t>(m.entries.size()));
  h.u64(m.compressed_bytes);
  h.u64(m.uncompressed_bytes);
  frames.push_back(Frame{FrameType::ManifestHeader, h.take()});

  std::size_t i = 0;
  while (i < m.entries.size()) {
    ByteWriter batch;
    std::uint32_t count = 0;
    ByteWriter body;
    while (i < m.entries.size() && (count == 0 || body.size() < kManifestBatchBytes)) {
      write_entry(body, m.entries[i]);
      ++count;
      ++i;
    }
    batch.u32(count);
    auto bytes = body.take();
    auto out = batch.take();
    out.insert(out.end(), bytes.begin(), bytes.end());
    frames.push_back(Frame{FrameType::ManifestEntries, std::move(out)});
  }
  return frames;
}

Result<void> ManifestDecoder::feed(const Frame& frame) {
  using namespace ingestion;
  if (!have_header_) {
    if (frame.type != FrameType::ManifestHeader) {
      return fail(ErrorCode::InternalProtocol,
                  "IPC protocol violation: expected a manifest header, got " +
                      std::string(to_string(frame.type)));
    }
    ByteReader r(frame.payload, "manifest header");
    std::uint32_t version = 0;
    PG_TRY_ASSIGN(version, r.u32());
    if (version != kManifestWireVersion) {
      return r.bad("unsupported manifest version");
    }
    PackageManifest& m = manifest_;
    PG_TRY_ASSIGN(m.format, r.enumeration<PackageFormat>(1, 3, "package format"));
    PG_TRY_ASSIGN(m.compression,
                  r.enumeration<Compression>(0, static_cast<std::uint8_t>(Compression::Compress),
                                             "compression"));
    PG_TRY_ASSIGN(m.artifact_name, r.str(kMaxArtifactNameBytes));
    PG_TRY_ASSIGN(m.artifact_sha256, r.digest());
    PG_TRY_ASSIGN(m.deb_format_version, r.str(kMaxDebFormatVersionBytes));
    std::uint32_t members = 0;
    PG_TRY_ASSIGN(members, r.count(kMaxArMembers, "ar member"));
    for (std::uint32_t k = 0; k < members; ++k) {
      ArMember a;
      PG_TRY_ASSIGN(a.name, r.str(kMaxArMemberNameBytes));
      PG_TRY_ASSIGN(a.size, r.u64());
      PG_TRY_ASSIGN(a.role, r.enumeration<ArMemberRole>(0, 3, "ar member role"));
      PG_TRY_ASSIGN(a.compression,
                    r.enumeration<Compression>(0, static_cast<std::uint8_t>(Compression::Compress),
                                               "ar member compression"));
      m.members.push_back(std::move(a));
    }
    PG_TRY_ASSIGN(m.metadata.name, r.opt_str(kMaxMetadataValueBytes));
    PG_TRY_ASSIGN(m.metadata.version, r.opt_str(kMaxMetadataValueBytes));
    PG_TRY_ASSIGN(m.metadata.architecture, r.opt_str(kMaxMetadataValueBytes));
    std::uint32_t relations = 0;
    PG_TRY_ASSIGN(relations, r.count(kMaxPackageRelations, "package relation"));
    m.metadata.relations.reserve(relations);
    for (std::uint32_t k = 0; k < relations; ++k) {
      PackageRelation rel;
      PG_TRY_ASSIGN(rel.field,
                    r.enumeration<RelationField>(0, kRelationFieldMax, "relation field"));
      PG_TRY_ASSIGN(rel.text, r.str(kMaxRelationBytes));
      m.metadata.relations.push_back(std::move(rel));
    }
    PG_TRY_ASSIGN(m.metadata.relations_truncated, r.boolean());
    PG_TRY_ASSIGN(m.metadata_files, r.indices(kMaxManifestEntries, "metadata file"));
    PG_TRY_ASSIGN(m.script_entries, r.indices(kMaxManifestEntries, "script"));
    PG_TRY_ASSIGN(m.elf_candidates, r.indices(kMaxManifestEntries, "ELF candidate"));
    std::uint32_t entries = 0;
    PG_TRY_ASSIGN(entries, r.count(kMaxManifestEntries, "entry"));
    PG_TRY_ASSIGN(m.compressed_bytes, r.u64());
    PG_TRY_ASSIGN(m.uncompressed_bytes, r.u64());
    if (auto e = r.expect_end(); !e) {
      return e;
    }
    remaining_ = entries;
    m.entries.reserve(std::min<std::size_t>(entries, 65536));
    have_header_ = true;
    return ok();
  }
  if (frame.type != FrameType::ManifestEntries) {
    return fail(ErrorCode::InternalProtocol,
                "IPC protocol violation: expected manifest entries, got " +
                    std::string(to_string(frame.type)));
  }
  if (remaining_ == 0) {
    return fail(ErrorCode::InternalProtocol,
                "IPC protocol violation: more manifest entries than announced");
  }
  ByteReader r(frame.payload, "manifest entries");
  std::uint32_t count = 0;
  PG_TRY_ASSIGN(count, r.count(remaining_, "manifest batch entry"));
  if (count == 0) {
    return r.bad("empty manifest batch");
  }
  for (std::uint32_t k = 0; k < count; ++k) {
    ManifestEntry e;
    PG_TRY_ASSIGN(e, read_entry(r));
    manifest_.entries.push_back(std::move(e));
  }
  if (auto e = r.expect_end(); !e) {
    return e;
  }
  remaining_ -= count;
  return ok();
}

Result<PackageManifest> ManifestDecoder::take() {
  if (!complete()) {
    return fail(ErrorCode::InternalProtocol, "IPC protocol violation: incomplete manifest");
  }
  have_header_ = false;
  return std::move(manifest_);
}

#undef PG_TRY_ASSIGN

}  // namespace packguard::sandbox::ipc
