// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 4C plumbing: package relations (Worker A parser, manifest validation,
// manifest wire format v3), ELF summaries over IPC and their supervisor-side
// validation, the ban on worker-produced diff findings, and the pipeline's
// diff flow behind the AnalysisBackend boundary.

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/ingestion/ingest.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/sandbox/backend.hpp>
#include <packguard/sandbox/ipc.hpp>

#include "corpus_builder.hpp"
#include "diff_test_support.hpp"
#include "phase4_test_support.hpp"

using namespace packguard;
using analyzers::ElfObjectKind;
using analyzers::ElfWeakness;
using ingestion::PackageFormat;
using ingestion::PackageRelation;
using ingestion::RelationField;
using packguard::test::digest_of;
using packguard::test::elf_record;

namespace {

std::vector<std::string> texts(const ingestion::PackageMetadata& md, RelationField field) {
  std::vector<std::string> out;
  for (const PackageRelation& r : md.relations) {
    if (r.field == field) {
      out.push_back(r.text);
    }
  }
  return out;
}

}  // namespace

// --- Relations: parsing, normalisation, validation ----------------------------------------

TEST_CASE("Debian relation fields are recorded, folded and normalised", "[diff][relations]") {
  const std::string control =
      "Package: demo\nVersion: 2.0-1\nArchitecture: amd64\n"
      "Depends: libc6 (>= 2.36),\n libssl3t64   (>= 3.0.0), \tdebconf | debconf-2.0,\n"
      "Pre-Depends: dpkg (>= 1.20)\n"
      "Recommends: curl\nSuggests:\nConflicts: demo-old\nBreaks: demo-plugin (<< 2)\n"
      "Replaces: demo-old\nProvides: demo-api (= 2)\nEnhances: demo-host\n"
      "Description: test\n long description, with commas, that is not a relation\n";
  auto md = ingestion::parse_deb_control(control);
  REQUIRE(md.has_value());
  CHECK(texts(*md, RelationField::Depends) ==
        std::vector<std::string>{"libc6 (>= 2.36)", "libssl3t64 (>= 3.0.0)", "debconf | debconf-2.0"});
  CHECK(texts(*md, RelationField::PreDepends) == std::vector<std::string>{"dpkg (>= 1.20)"});
  CHECK(texts(*md, RelationField::Recommends) == std::vector<std::string>{"curl"});
  CHECK(texts(*md, RelationField::Suggests).empty());
  CHECK(texts(*md, RelationField::Conflicts) == std::vector<std::string>{"demo-old"});
  CHECK(texts(*md, RelationField::Breaks) == std::vector<std::string>{"demo-plugin (<< 2)"});
  CHECK(texts(*md, RelationField::Replaces) == std::vector<std::string>{"demo-old"});
  CHECK(texts(*md, RelationField::Provides) == std::vector<std::string>{"demo-api (= 2)"});
  CHECK(texts(*md, RelationField::Enhances) == std::vector<std::string>{"demo-host"});
  CHECK_FALSE(md->relations_truncated);
  CHECK(md->relations.size() == 10);
  // Package, Version and Architecture stay single-line fields.
  CHECK_FALSE(ingestion::parse_deb_control("Package: demo\nVersion: 1\n 2\nArchitecture: all\n")
                  .has_value());
}

TEST_CASE("Relation text is bounded printable ASCII", "[diff][relations]") {
  using ingestion::normalize_relation_text;
  CHECK(normalize_relation_text("  a   b\t(>= 1) ") == "a b (>= 1)");
  CHECK_FALSE(normalize_relation_text(" \t\n").has_value());
  CHECK(normalize_relation_text("caf\xc3\xa9") == "caf\\xc3\\xa9");
  CHECK(normalize_relation_text("a\\b") == "a\\\\b");
  CHECK(normalize_relation_text(std::string("x\x01y", 3)) == "x\\x01y");
  const auto long_text = normalize_relation_text(std::string(5000, 'a'));
  REQUIRE(long_text.has_value());
  CHECK(long_text->size() == ingestion::kMaxRelationBytes);
  CHECK(long_text->ends_with("..."));
  // Escapes count towards the bound.
  const auto escaped = normalize_relation_text(std::string(2000, '\xff'));
  REQUIRE(escaped.has_value());
  CHECK(escaped->size() <= ingestion::kMaxRelationBytes);
}

TEST_CASE("Relations beyond the limit are cut and flagged", "[diff][relations]") {
  std::string control = "Package: demo\nVersion: 1\nArchitecture: all\nDepends: ";
  for (std::size_t i = 0; i < ingestion::kMaxPackageRelations + 10; ++i) {
    control += (i == 0 ? "" : ", ") + std::string("p") + std::to_string(i);
  }
  control += "\n";
  auto md = ingestion::parse_deb_control(control);
  REQUIRE(md.has_value());
  CHECK(md->relations.size() == ingestion::kMaxPackageRelations);
  CHECK(md->relations_truncated);
}

TEST_CASE("Arch .PKGINFO relations are recorded", "[diff][relations]") {
  const std::string pkginfo =
      "pkgname = demo\npkgver = 1:2.0-1\narch = x86_64\n"
      "depend = glibc>=2.38\ndepend = bash\n"
      "optdepend = python: for the bindings\noptdepend = foo>=1:2.0\n"
      "conflict = demo-git\nprovides = demo-api=2\nreplaces = demo-old\n"
      "makedepend = cmake\ncheckdepend = catch2\n";
  auto md = ingestion::parse_pkginfo(pkginfo);
  REQUIRE(md.has_value());
  CHECK(texts(*md, RelationField::Depends) == std::vector<std::string>{"glibc>=2.38", "bash"});
  CHECK(texts(*md, RelationField::OptDepends) == std::vector<std::string>{"python", "foo>=1:2.0"});
  CHECK(texts(*md, RelationField::Conflicts) == std::vector<std::string>{"demo-git"});
  CHECK(texts(*md, RelationField::Provides) == std::vector<std::string>{"demo-api=2"});
  CHECK(texts(*md, RelationField::Replaces) == std::vector<std::string>{"demo-old"});
  CHECK(md->relations.size() == 7);  // build-time relations are not install-time ones
}

TEST_CASE("Manifest validation checks package relations", "[diff][relations][manifest]") {
  const std::uint64_t limit = rules::Limits{}.max_extracted_bytes;
  ingestion::PackageManifest m =
      test::minimal_manifest(PackageFormat::Deb, digest_of("deb"));
  m.metadata.relations = {PackageRelation{RelationField::Depends, "libc6 (>= 2.36)"}};
  REQUIRE(ingestion::validate_manifest(m, limit).has_value());
  for (const std::string& bad : {std::string(""), std::string(" lead"), std::string("trail "),
                                std::string("two  spaces"), std::string("tab\there"),
                                std::string("caf\xc3\xa9"), std::string(1025, 'a')}) {
    m.metadata.relations = {PackageRelation{RelationField::Depends, bad}};
    CHECK_FALSE(ingestion::validate_manifest(m, limit).has_value());
  }
  m.metadata.relations = {PackageRelation{static_cast<RelationField>(10), "x"}};
  CHECK_FALSE(ingestion::validate_manifest(m, limit).has_value());
  m.metadata.relations = {PackageRelation{RelationField::Depends, "x"}};
  m.metadata.relations_truncated = true;
  CHECK_FALSE(ingestion::validate_manifest(m, limit).has_value());
}

TEST_CASE("Manifest wire format v3 carries the relations", "[diff][relations][ipc]") {
  STATIC_REQUIRE(sandbox::ipc::kManifestWireVersion == 3);
  ingestion::PackageManifest m = test::minimal_manifest(PackageFormat::Arch, digest_of("pkg"));
  m.metadata.relations = {PackageRelation{RelationField::Depends, "glibc"},
                          PackageRelation{RelationField::OptDepends, "python"}};
  const auto frames = sandbox::ipc::encode_manifest(m);
  sandbox::ipc::ManifestDecoder decoder;
  for (const auto& f : frames) {
    REQUIRE(decoder.feed(f).has_value());
  }
  auto back = decoder.take();
  REQUIRE(back.has_value());
  CHECK(*back == m);

  // A version-2 header is a protocol error.
  auto old = frames;
  old[0].payload[0] = std::byte{2};
  sandbox::ipc::ManifestDecoder d2;
  CHECK_FALSE(d2.feed(old[0]).has_value());
}

// --- ELF summaries over IPC ---------------------------------------------------------------

TEST_CASE("ELF summaries travel in the worker response", "[diff][elf][ipc]") {
  using namespace sandbox::ipc;
  WorkerResponse r;
  r.batched_findings = 0;
  r.elf_summaries = {elf_record(3, ElfObjectKind::Executable,
                                bit(ElfWeakness::NoPie) | bit(ElfWeakness::ExecutableStack)),
                     elf_record(9, ElfObjectKind::Malformed, bit(ElfWeakness::Malformed))};
  r.elf_summaries[0].go = false;
  const auto encoded = encode(r);
  auto back = decode_worker_response(encoded);
  REQUIRE(back.has_value());
  CHECK(back->elf_summaries == r.elf_summaries);

  SECTION("unknown weakness bits") {
    WorkerResponse bad = r;
    bad.elf_summaries[0].weaknesses |= 1U << 30U;
    CHECK_FALSE(decode_worker_response(encode(bad)).has_value());
  }
  SECTION("an object kind out of range") {
    auto bytes = encoded;
    // The kind byte of the first record: after error flag, inline finding
    // count, batched count, coverage count, summary count and entry index.
    const std::size_t kind_at = 1 + 4 + 4 + 4 + 4 + 4;
    REQUIRE(bytes.size() > kind_at);
    bytes[kind_at] = std::byte{200};
    CHECK_FALSE(decode_worker_response(bytes).has_value());
  }
  SECTION("an error response carries none") {
    WorkerResponse err;
    err.error = Error{ErrorCode::ContainerMalformed, "x"};
    err.elf_summaries = r.elf_summaries;
    CHECK_FALSE(decode_worker_response(encode(err)).has_value());
  }
}

TEST_CASE("The supervisor validates the ELF summaries", "[diff][elf][backend]") {
  test::Phase4Manifest b;
  b.file("./usr/bin/a", corpus::minimal_elf(), 0755);
  b.file("./usr/share/doc/x", "text");
  b.file("./usr/bin/b", corpus::minimal_elf(), 0755);
  const ingestion::PackageManifest& m = b.done();
  REQUIRE(m.elf_candidates == std::vector<std::uint32_t>{0, 2});
  using sandbox::validate_elf_summaries;
  const auto ok_records = std::vector<analyzers::ElfSummaryRecord>{
      elf_record(0, ElfObjectKind::PieExecutable), elf_record(2, ElfObjectKind::SharedObject)};
  CHECK(validate_elf_summaries(m, ok_records).has_value());
  CHECK_FALSE(validate_elf_summaries(m, {ok_records[0]}).has_value());
  CHECK_FALSE(validate_elf_summaries(m, {ok_records[1], ok_records[0]}).has_value());
  auto inconsistent = ok_records;
  inconsistent[1].weaknesses = bit(ElfWeakness::NoPie);
  const auto r = validate_elf_summaries(m, inconsistent);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::InternalProtocol);
  CHECK(r.error().message.find("data/usr/bin/b") != std::string::npos);
}

TEST_CASE("Workers never produce diff findings", "[diff][backend]") {
  test::Phase4Manifest b;
  const ingestion::PackageManifest& m = b.done();
  Finding f = test::finding_at("DIFF-ELF-001", Category::Diff, Severity::High, "data/x", "e",
                               test::phase4_artifact());
  const auto r = sandbox::validate_worker_findings({f}, m, test::phase4_artifact());
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::InternalProtocol);
  CHECK(r.error().message.find("diff finding") != std::string::npos);
}

// --- The pipeline's diff flow -------------------------------------------------------------

namespace {

class ScriptedBackend final : public orchestrator::AnalysisBackend {
 public:
  explicit ScriptedBackend(Result<orchestrator::AnalysisOutput>&& reply)
      : reply_(std::move(reply)) {}
  Result<orchestrator::AnalysisOutput> analyze(const orchestrator::ArtifactDescriptor& artifact,
                                               const rules::Limits& /*limits*/) override {
    seen = artifact;
    return reply_;
  }
  orchestrator::ArtifactDescriptor seen;

 private:
  Result<orchestrator::AnalysisOutput> reply_;
};

struct DiffHarness {
  test::TempDir dir;
  std::filesystem::path old_path;
  std::filesystem::path new_path;
  DiffHarness() {
    old_path = dir / "demo_1.0-1_amd64.deb";
    new_path = dir / "demo_2.0-1_amd64.deb";
    test::write_file(old_path, "old bytes");
    test::write_file(new_path, "new bytes");
  }
  orchestrator::ScanResult run(Result<orchestrator::AnalysisOutput> reply, rules::Policy policy = {}) {
    orchestrator::Pipeline p{std::move(policy), std::make_unique<ScriptedBackend>(std::move(reply))};
    return p.diff(old_path, new_path, {});
  }
};

}  // namespace

TEST_CASE("The pipeline compares validated snapshots", "[diff][pipeline]") {
  DiffHarness h;
  const Sha256Digest old_digest = digest_of("old bytes");
  const Sha256Digest new_digest = digest_of("new bytes");

  SECTION("a clean upgrade") {
    auto out = test::diff_output(old_digest, new_digest);
    auto r = h.run(std::move(out));
    REQUIRE(r.has_value());
    REQUIRE(r->diff.has_value());
    CHECK(r->assessment.exit_code == ExitCode::Clean);
    CHECK(r->diff->metadata.order == diff::VersionOrder::Newer);
    CHECK(r->target.kind == ArtifactKind::PackageDiff);
    CHECK(r->target.baseline_sha256 == old_digest);
    CHECK(r->target.package_name == "demo");
  }
  SECTION("introduced findings decide; pre-existing ones are reported") {
    auto out = test::diff_output(old_digest, new_digest);
    auto& pair = *out.diff;
    pair.baseline.findings = {test::finding_at("CONT-MAGIC-001", Category::Container, Severity::High,
                                               pair.baseline.manifest.artifact_name, "named .xz",
                                               old_digest)};
    pair.candidate.findings = {
        test::finding_at("CONT-MAGIC-001", Category::Container, Severity::High,
                         pair.candidate.manifest.artifact_name, "named .xz", new_digest),
        test::finding_at("CONT-DEV-001", Category::Container, Severity::Critical, "data/dev/x",
                         "device", new_digest)};
    auto r = h.run(std::move(out));
    REQUIRE(r.has_value());
    CHECK(r->assessment.exit_code == ExitCode::Critical);
    CHECK(r->diff->counts == rules::DeltaCounts{1, 0, 1, 0, 0});
    REQUIRE(r->assessment.findings.size() == 2);
    CHECK(r->assessment.findings[0].finding.rule_id == "CONT-DEV-001");
    CHECK(r->assessment.findings[1].delta->kind == rules::DeltaKind::Unchanged);
  }
  SECTION("a reply without both analyses fails closed") {
    orchestrator::AnalysisOutput out;
    out.package_name = "demo";
    auto r = h.run(std::move(out));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("findings outside the snapshots fail closed") {
    auto out = test::diff_output(old_digest, new_digest);
    out.findings.push_back(test::finding_at("CONT-DEV-001", Category::Container, Severity::Low,
                                            "x", "e", new_digest));
    auto r = h.run(std::move(out));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("a snapshot of another artifact fails closed") {
    auto r = h.run(test::diff_output(digest_of("something else"), new_digest));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
    CHECK(r.error().error.message.find("baseline (old) package") != std::string::npos);
  }
  SECTION("snapshots of another package format fail closed") {
    auto r = h.run(test::diff_output(old_digest, new_digest, PackageFormat::Arch));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("a package name that is not the candidate's fails closed") {
    auto out = test::diff_output(old_digest, new_digest);
    out.package_name = "other";
    auto r = h.run(std::move(out));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("backend errors keep failing closed") {
    auto r = h.run(fail(ErrorCode::InternalAnalyzerUnavailable, "candidate (new) package: gap"));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(r.error().target.has_value());
    CHECK(r.error().target->baseline_path.has_value());
  }
}

TEST_CASE("A scan never accepts diff data from the backend", "[diff][pipeline]") {
  test::TempDir dir;
  test::write_file(dir / "p.deb", "x");
  orchestrator::Pipeline p{rules::Policy{},
                           std::make_unique<ScriptedBackend>(
                               test::diff_output(digest_of("a"), digest_of("x")))};
  const auto r = p.scan_package(dir / "p.deb", {});
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().error.code == ErrorCode::InternalProtocol);
}
