// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// End-to-end: the sandboxed backend (Worker A + Worker B) over the
// adversarial corpus, through the coverage gate and the Phase 1 pipeline.

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/backend.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
namespace fs = std::filesystem;

namespace {

const fs::path& corpus_dir() {
  static test::TempDir dir;
  static const bool written = [] {
    test::write_corpus(dir.path());
    const fs::path clean = dir / "pkgbuild-clean";
    fs::create_directory(clean);
    test::write_file(clean / "PKGBUILD", "pkgname=packguard-fixture\npkgver=1.0\n");
    test::write_file(clean / "fix.patch", "--- a\n+++ b\n");
    const fs::path escape = dir / "pkgbuild-escape";
    fs::create_directory(escape);
    test::write_file(escape / "PKGBUILD", "pkgname=packguard-fixture\n");
    fs::create_symlink("/etc/shadow", escape / "fix.patch");
    const fs::path linked = dir / "pkgbuild-symlinked";
    fs::create_directory(linked);
    test::write_file(linked / "real", "pkgname=x\n");
    fs::create_symlink("real", linked / "PKGBUILD");
    const fs::path unparsable = dir / "pkgbuild-unparsable";
    fs::create_directory(unparsable);
    test::write_file(unparsable / "PKGBUILD", corpus::scripts::unparsable_pkgbuild());
    const fs::path curl = dir / "pkgbuild-curl";
    fs::create_directory(curl);
    test::write_file(curl / "PKGBUILD", corpus::scripts::curl_pkgbuild());
    for (const auto& d : {dir.path(), clean, escape, linked, unparsable, curl}) {
      fs::permissions(d, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                             fs::perms::others_read | fs::perms::others_exec);
    }
    return true;
  }();
  static_cast<void>(written);
  return dir.path();
}

struct Backend {
  explicit Backend(rules::Profile profile = rules::Profile::Balanced,
                   std::shared_ptr<const rules::RulePack> rule_pack = nullptr) {
    BackendConfig config;
    config.profile = profile;
    config.rules = std::move(rule_pack);
    config.sandbox = test::test_sandbox_settings();
    config.workspace_base = workspaces.path();
    backend = std::make_unique<SandboxedAnalysisBackend>(
        std::move(config), [this](std::string_view w) { warnings.emplace_back(w); });
  }

  Result<ContainerRun> run(const std::string& name, ArtifactKind kind) {
    const fs::path path = corpus_dir() / name;
    const Sha256Digest digest =
        kind == ArtifactKind::Pkgbuild
            ? sha256_file(fs::is_directory(path) ? path / "PKGBUILD" : path).value()
            : sha256_file(path).value();
    return backend->run_container_analysis(kind, path, digest, rules::Limits{});
  }

  [[nodiscard]] bool workspaces_empty() const { return fs::is_empty(workspaces.path()); }

  test::TempDir workspaces;
  std::vector<std::string> warnings;
  std::unique_ptr<SandboxedAnalysisBackend> backend;
};

std::map<std::string, std::size_t> rule_counts(const std::vector<Finding>& findings) {
  std::map<std::string, std::size_t> out;
  for (const Finding& f : findings) {
    ++out[f.rule_id];
  }
  return out;
}

ArtifactKind kind_of(const std::string& name) {
  return name.ends_with(".deb") ? ArtifactKind::DebPackage : ArtifactKind::ArchPackage;
}

// For tests that are not about time: a large script with sanitizers on a busy
// machine can take longer than the default allows.
rules::Limits patient() {
  rules::Limits limits;
  limits.worker_timeout_sec = 280;
  return limits;
}

}  // namespace

TEST_CASE("Every container threat class is detected through the sandbox", "[backend][corpus]") {
  const std::map<std::string, std::map<std::string, std::size_t>> expected = {
      {"clean.deb", {}},
      {"clean-zstd.deb", {}},
      {"clean-gzip.deb", {}},
      {"zipslip.deb", {{"CONT-ZIPSLIP-001", 4}}},
      {"shadow.deb", {{"CONT-SHADOW-001", 1}}},
      {"device.deb", {{"CONT-DEV-001", 3}}},
      {"disguised-elf.deb", {{"CONT-MAGIC-001", 1}}},
      {"polyglot.deb", {{"CONT-POLYGLOT-001", 2}}},
      {"clean.pkg.tar.zst", {}},
      {"clean.pkg.tar.xz", {}},
      {"clean.pkg.tar.gz", {}},
      {"clean.pkg.tar", {}},
      {"zipslip.pkg.tar.zst", {{"CONT-ZIPSLIP-001", 4}}},
      {"shadow.pkg.tar.zst", {{"CONT-SHADOW-001", 1}}},
      {"device.pkg.tar.zst", {{"CONT-DEV-001", 3}}},
      {"disguised-elf.pkg.tar.zst", {{"CONT-MAGIC-001", 1}}},
      {"mislabeled.pkg.tar.zst", {{"CONT-MAGIC-001", 1}}},
  };
  Backend b;
  for (const auto& [name, rules] : expected) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE(run.has_value());
    CHECK(rule_counts(run->findings) == rules);
    CHECK(run->manifest.metadata.name == "packguard-fixture");
    for (const Finding& f : run->findings) {
      CHECK(f.artifact_sha256 == sha256_file(corpus_dir() / name).value());
    }
    CHECK(b.workspaces_empty());
  }
}

TEST_CASE("Decompression bombs abort the scan with exit code 2", "[backend][bomb][failclosed]") {
  Backend b;
  for (const char* name : {"bomb.deb", "bomb.pkg.tar.zst"}) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE_FALSE(run.has_value());
    CHECK(run.error().code == ErrorCode::ContainerDecompressionBomb);
    CHECK(run.error().message.find("CONT-BOMB-001") != std::string::npos);
    CHECK(exit_code_for(run.error()) == ExitCode::SecurityAbort);
    CHECK(b.workspaces_empty());
  }
  auto elf = b.run("elf-named.deb", ArtifactKind::DebPackage);
  REQUIRE_FALSE(elf.has_value());
  CHECK(elf.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("PKGBUILD directories are ingested and analysed in the sandbox", "[backend][pkgbuild]") {
  Backend b;
  auto clean = b.run("pkgbuild-clean", ArtifactKind::Pkgbuild);
  REQUIRE(clean.has_value());
  CHECK(clean->findings.empty());
  CHECK(clean->manifest.metadata.name == "packguard-fixture");
  auto escape = b.run("pkgbuild-escape", ArtifactKind::Pkgbuild);
  REQUIRE(escape.has_value());
  CHECK(rule_counts(escape->findings) ==
        std::map<std::string, std::size_t>{{"CONT-ZIPSLIP-001", 1}});
  auto linked =
      b.backend->run_container_analysis(ArtifactKind::Pkgbuild, corpus_dir() / "pkgbuild-symlinked",
                                        test::digest_of("pkgname=x\n"), rules::Limits{});
  REQUIRE_FALSE(linked.has_value());
  CHECK(linked.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("A swapped artifact (digest mismatch) fails closed", "[backend][failclosed]") {
  Backend b;
  auto r = b.backend->run_container_analysis(ArtifactKind::DebPackage, corpus_dir() / "clean.deb",
                                             test::digest_of("not the file"), rules::Limits{});
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("The coverage gate never reports unanalysed scripts as clean",
          "[backend][coverage][failclosed]") {
  Backend b;
  const auto analyze = [&](const std::string& name, ArtifactKind kind) {
    orchestrator::ArtifactDescriptor d;
    d.kind = kind;
    d.path = corpus_dir() / name;
    d.sha256 = sha256_file(kind == ArtifactKind::Pkgbuild ? d.path / "PKGBUILD" : d.path).value();
    return b.backend->analyze(d, rules::Limits{});
  };
  auto clean = analyze("clean.deb", ArtifactKind::DebPackage);
  REQUIRE(clean.has_value());
  CHECK(clean->findings.empty());
  CHECK(clean->package_name == "packguard-fixture");

  // Phase 3: install-time scripts the AST analyzer covers are no longer gaps.
  for (const auto& [name, kind] : {std::tuple{"postinst.deb", ArtifactKind::DebPackage},
                                   std::tuple{"install.pkg.tar.zst", ArtifactKind::ArchPackage},
                                   std::tuple{"pkgbuild-clean", ArtifactKind::Pkgbuild}}) {
    INFO(name);
    auto r = analyze(name, kind);
    REQUIRE(r.has_value());
    CHECK(r->findings.empty());
  }
  // Content the analyzer cannot verify still trips the gate: a Perl
  // maintainer script, a symlinked .INSTALL, a PKGBUILD that does not parse.
  for (const auto& [name, kind, gap] :
       {std::tuple{"postinst-perl.deb", ArtifactKind::DebPackage, "control/postinst"},
        std::tuple{"install-symlink.pkg.tar.zst", ArtifactKind::ArchPackage, ".INSTALL"},
        std::tuple{"pkgbuild-unparsable", ArtifactKind::Pkgbuild, "PKGBUILD"}}) {
    INFO(name);
    auto r = analyze(name, kind);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(r.error().message.find(gap) != std::string::npos);
    CHECK(r.error().message.find("NOT fully verified") != std::string::npos);
  }

  orchestrator::ArtifactDescriptor diff;
  diff.kind = ArtifactKind::PackageDiff;
  diff.package_kind = ArtifactKind::DebPackage;
  diff.path = corpus_dir() / "zipslip.deb";
  diff.sha256 = sha256_file(diff.path).value();
  diff.baseline_path = corpus_dir() / "postinst-perl.deb";  // Phase 4C: a gap in the baseline
  diff.baseline_sha256 = sha256_file(*diff.baseline_path).value();
  auto d = b.backend->analyze(diff, rules::Limits{});
  REQUIRE_FALSE(d.has_value());
  CHECK(d.error().code == ErrorCode::InternalAnalyzerUnavailable);
  CHECK(d.error().message.find("CONT-ZIPSLIP-001") != std::string::npos);
  CHECK(b.workspaces_empty());
}

TEST_CASE("The pipeline runs end-to-end with exact exit codes", "[backend][pipeline]") {
  const auto scan = [](const std::string& name, rules::Policy policy = {}) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    orchestrator::Pipeline pipeline{policy, std::make_unique<SandboxedAnalysisBackend>(config)};
    return pipeline.scan_package(corpus_dir() / name, orchestrator::ScanOptions{});
  };
  const std::map<std::string, ExitCode> expected = {
      {"clean.deb", ExitCode::Clean},
      {"clean.pkg.tar.zst", ExitCode::Clean},
      {"zipslip.deb", ExitCode::Critical},
      {"shadow.pkg.tar.zst", ExitCode::Critical},
      {"device.deb", ExitCode::Critical},
      {"disguised-elf.deb", ExitCode::High},
      {"polyglot.deb", ExitCode::High},
      {"bomb.deb", ExitCode::SecurityAbort},
      {"elf-named.deb", ExitCode::SecurityAbort},
      // Phase 3: scripts are analysed; unanalysable ones still fail closed.
      {"postinst.deb", ExitCode::Clean},
      {"install.pkg.tar.zst", ExitCode::Clean},
      {"postinst-benign.deb", ExitCode::Clean},
      {"install-benign.pkg.tar.zst", ExitCode::Clean},
      {"postinst-varsplit.deb", ExitCode::Critical},
      {"postinst-base64.deb", ExitCode::Critical},
      {"postinst-bidi.deb", ExitCode::Critical},
      {"install-cron.pkg.tar.zst", ExitCode::High},
      {"postinst-perl.deb", ExitCode::SecurityAbort},
      {"install-symlink.pkg.tar.zst", ExitCode::SecurityAbort},
  };
  for (const auto& [name, code] : expected) {
    INFO(name);
    auto r = scan(name);
    const ExitCode got = r.has_value() ? r->assessment.exit_code : r.error().exit_code();
    CHECK(got == code);
  }

  // Strict profile: the host's isolation is complete or the scan fails closed.
  rules::Policy strict;
  strict.profile = rules::Profile::Strict;
  auto s = scan("zipslip.deb", strict);
  const auto probe = test::probe_userns();
  INFO("host probe: " << probe.detail << "; Landlock ABI " << landlock_abi_version());
  if (probe.supported && test::host_supports_landlock()) {
    REQUIRE(s.has_value());
    CHECK(s->assessment.verdict == rules::Verdict::Block);
  } else {
    REQUIRE_FALSE(s.has_value());
    CHECK(s.error().exit_code() == ExitCode::SecurityAbort);
  }

  // Hash-pinned allowlist entries suppress container findings.
  rules::Policy allow;
  allow.allowlist.push_back(rules::AllowlistEntry{
      "CONT-MAGIC-001", sha256_file(corpus_dir() / "disguised-elf.deb").value(),
      std::string("packguard-fixture"), "reviewed"});
  auto suppressed = scan("disguised-elf.deb", allow);
  REQUIRE(suppressed.has_value());
  CHECK(suppressed->assessment.exit_code == ExitCode::Clean);
  CHECK(suppressed->assessment.counts.suppressed == 1);
  CHECK(suppressed->target.package_name == "packguard-fixture");
}

TEST_CASE("Script threats are detected inside Worker B and bound to the member digest",
          "[backend][scripts]") {
  Backend b;
  const std::vector<std::tuple<std::string, std::string, Severity>> cases = {
      {"postinst-varsplit.deb", "AST-NET-001", Severity::Critical},
      {"postinst-ansic.deb", "AST-NET-001", Severity::Critical},
      {"postinst-base64.deb", "AST-OBF-001", Severity::Critical},
      {"postinst-bidi.deb", "AST-UNI-001", Severity::Critical},
      {"postinst-preload.deb", "AST-PERSIST-001", Severity::Critical},
      {"postinst-sshkey.deb", "AST-PERSIST-009", Severity::Critical},
      {"install-cron.pkg.tar.zst", "AST-PERSIST-003", Severity::High},
  };
  for (const auto& [name, rule, severity] : cases) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE(run.has_value());
    REQUIRE_FALSE(run->manifest.script_entries.empty());
    REQUIRE(run->script_coverage.size() == run->manifest.script_entries.size());
    CHECK(run->script_coverage.front().status == analyzers::CoverageStatus::Analyzed);
    const auto& entry = run->manifest.entries[run->manifest.script_entries.front()];
    std::optional<Severity> worst;
    for (const Finding& f : run->findings) {
      if (f.category != Category::Script) {
        continue;
      }
      // Bound to the script member, not to the package file.
      CHECK(f.artifact_sha256 == *entry.sha256);
      CHECK(f.artifact_sha256 != sha256_file(corpus_dir() / name).value());
      CHECK(f.location.has_value());
      if (f.rule_id == rule && (!worst.has_value() || f.severity > *worst)) {
        worst = f.severity;
      }
    }
    CHECK(worst == std::optional<Severity>(severity));
  }
  // PKGBUILD analysis distinguishes function scope.
  auto pkgbuild = b.run("pkgbuild-curl", ArtifactKind::Pkgbuild);
  REQUIRE(pkgbuild.has_value());
  REQUIRE(rule_counts(pkgbuild->findings).count("AST-NET-001") == 1);
  CHECK(b.workspaces_empty());
}

TEST_CASE("Member-digest allowlist entries survive repackaging but not script edits",
          "[backend][scripts][allowlist]") {
  const auto scan = [](const std::string& name, rules::Policy policy) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    orchestrator::Pipeline pipeline{policy, std::make_unique<SandboxedAnalysisBackend>(config)};
    return pipeline.scan_package(corpus_dir() / name, orchestrator::ScanOptions{});
  };
  const Sha256Digest member = test::digest_of(corpus::scripts::preload_postinst());
  rules::Policy pinned;
  pinned.allowlist.push_back(rules::AllowlistEntry{"AST-PERSIST-001", member,
                                                   std::string("packguard-fixture"), "reviewed"});
  auto ok = scan("postinst-preload.deb", pinned);
  REQUIRE(ok.has_value());
  CHECK(ok->assessment.counts.suppressed >= 1);
  CHECK(ok->assessment.exit_code == ExitCode::Clean);

  // Pinning the .deb digest does not suppress a script finding.
  rules::Policy wrong;
  wrong.allowlist.push_back(rules::AllowlistEntry{
      "AST-PERSIST-001", sha256_file(corpus_dir() / "postinst-preload.deb").value(),
      std::string("packguard-fixture"), "reviewed"});
  auto blocked = scan("postinst-preload.deb", wrong);
  REQUIRE(blocked.has_value());
  CHECK(blocked->assessment.exit_code == ExitCode::Critical);

  // A single changed byte in the script invalidates the pin.
  rules::Policy edited;
  std::string changed = corpus::scripts::preload_postinst();
  changed.back() = changed.back() == '\n' ? ' ' : '\n';
  edited.allowlist.push_back(rules::AllowlistEntry{"AST-PERSIST-001", test::digest_of(changed),
                                                   std::string("packguard-fixture"), "reviewed"});
  auto stale = scan("postinst-preload.deb", edited);
  REQUIRE(stale.has_value());
  CHECK(stale->assessment.exit_code == ExitCode::Critical);
}

TEST_CASE("Rule packs cross the sandbox boundary over IPC", "[backend][scripts][rules]") {
  auto pack = rules::load_default_rule_pack();
  REQUIRE(pack.has_value());
  auto extra = rules::parse_rule_pack(R"(
schema_version = 1
[[rule]]
id = "ORG-EXIT-001"
title = "Maintainer script calls exit"
severity = "medium"
confidence = "high"
rationale = "test rule"
[rule.match]
on = "command"
commands = "exit"
)",
                                      "org.toml");
  REQUIRE(extra.has_value());
  pack->rules.insert(pack->rules.end(), extra->begin(), extra->end());
  pack->sources.emplace_back("org.toml");
  Backend custom(rules::Profile::Balanced,
                 std::make_shared<const rules::RulePack>(std::move(*pack)));
  auto run = custom.run("postinst.deb", ArtifactKind::DebPackage);
  REQUIRE(run.has_value());
  CHECK(rule_counts(run->findings) == std::map<std::string, std::size_t>{{"ORG-EXIT-001", 1}});

  // An invalid pack is refused by the parent before any worker starts.
  rules::RulePack invalid = *rules::load_default_rule_pack();
  invalid.rules.front().score_weight = 42.0;
  Backend bad(rules::Profile::Balanced, std::make_shared<const rules::RulePack>(invalid));
  auto refused = bad.run("postinst.deb", ArtifactKind::DebPackage);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().code == ErrorCode::PolicyInvalidValue);
  CHECK(exit_code_for(refused.error()) == ExitCode::OperationalError);
  CHECK(bad.workspaces_empty());
}

TEST_CASE("Noisy scripts stay within the finding caps without protocol errors",
          "[backend][scripts][caps]") {
  // 20000 network commands: per-rule and total caps bound the IPC traffic.
  std::string script = "#!/bin/sh\n";
  for (int i = 0; i < 20000; ++i) {
    script += "curl -s http://192.0.2.1/" + std::to_string(i) + "\n";
  }
  test::TempDir dir;
  const fs::path deb = dir / "noisy.deb";
  corpus::DebSpec spec;
  spec.control = {corpus::file("./control", corpus::control_file("packguard-fixture")),
                  corpus::file("./postinst", script, 0755)};
  spec.data = {corpus::dir("./usr/", 0755)};
  test::write_file(deb, corpus::build_deb(spec));
  fs::permissions(dir.path(), fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                                  fs::perms::others_read | fs::perms::others_exec);
  Backend b;
  auto run = b.backend->run_container_analysis(ArtifactKind::DebPackage, deb,
                                               sha256_file(deb).value(), patient());
  REQUIRE(run.has_value());
  const auto counts = rule_counts(run->findings);
  CHECK(counts.at("AST-NET-001") <= analyzers::kMaxScriptFindingsPerRulePerScript);
  CHECK(run->findings.size() <= sandbox::ipc::kMaxWorkerFindings);
}

// --- Phase 4A: ELF, filesystem, capability and supply-chain analyzers ---------------

TEST_CASE("ELF, filesystem and supply-chain threats are detected inside Worker B",
          "[backend][phase4]") {
  const std::map<std::string, std::map<std::string, std::size_t>> expected = {
      {"elf-execstack.deb", {{"ELF-HARD-001", 1}}},
      {"elf-rpath.deb", {{"ELF-HARD-002", 1}}},
      {"elf-nopie.deb", {{"ELF-HARD-003", 1}}},
      {"elf-upx.deb", {{"ELF-PACK-001", 1}, {"ELF-HARD-001", 1}}},
      {"elf-truncated.deb", {{"ELF-MALFORM-001", 1}}},
      {"elf-go.deb", {}},
      {"setuid-weak.deb", {{"FS-PERM-001", 1}, {"ELF-HARD-003", 1}}},
      {"world-writable.deb", {{"FS-PERM-002", 2}}},
      {"owner.deb", {{"FS-PERM-003", 1}}},
      {"preload.deb", {{"FS-PATH-001", 1}}},
      {"cron-own.deb", {}},
      {"takeover.deb", {{"SUP-META-001", 3}}},
      {"capability.pkg.tar.zst", {{"FS-CAP-001", 1}}},
      {"pacman-hook.pkg.tar.zst", {{"FS-PATH-001", 1}}},
      {"takeover.pkg.tar.zst", {{"SUP-META-001", 2}}},
  };
  Backend b;
  for (const auto& [name, rules] : expected) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE(run.has_value());
    CHECK(rule_counts(run->findings) == rules);
    const Sha256Digest artifact = sha256_file(corpus_dir() / name).value();
    for (const Finding& f : run->findings) {
      INFO(f.rule_id << " " << f.artifact_path);
      const auto entry = std::find_if(run->manifest.entries.begin(), run->manifest.entries.end(),
                                      [&](const ingestion::ManifestEntry& e) {
                                        return ingestion::display_path(e) == f.artifact_path;
                                      });
      REQUIRE(entry != run->manifest.entries.end());
      if (f.category == Category::Elf ||
          (f.category == Category::Filesystem && entry->type == ingestion::EntryType::Regular)) {
        CHECK(f.artifact_sha256 == *entry->sha256);  // blob-specific: the member digest
        CHECK(f.artifact_sha256 != artifact);
      } else {
        CHECK(f.artifact_sha256 == artifact);  // package-level
      }
    }
  }
  // Capabilities decoded by Worker A crossed the IPC boundary intact.
  auto caps = b.run("capability.pkg.tar.zst", ArtifactKind::ArchPackage);
  REQUIRE(caps.has_value());
  const auto hello =
      std::find_if(caps->manifest.entries.begin(), caps->manifest.entries.end(),
                   [](const ingestion::ManifestEntry& e) { return e.path == "usr/bin/hello"; });
  REQUIRE(hello != caps->manifest.entries.end());
  REQUIRE(hello->capability.has_value());
  CHECK(hello->capability->permitted == ((1ULL << 6U) | (1ULL << 7U)));
  // PKGBUILD supply-chain checks run on the PKGBUILD member.
  test::TempDir dir;
  const fs::path insecure = dir / "insecure";
  fs::create_directory(insecure);
  test::write_file(insecure / "PKGBUILD", corpus::scripts::insecure_source_pkgbuild());
  test::write_file(insecure / "local.patch", "--- a\n+++ b\n");
  for (const auto& d : {dir.path(), insecure}) {
    fs::permissions(d, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                           fs::perms::others_read | fs::perms::others_exec);
  }
  auto src = b.backend->run_container_analysis(ArtifactKind::Pkgbuild, insecure,
                                               sha256_file(insecure / "PKGBUILD").value(),
                                               rules::Limits{});
  REQUIRE(src.has_value());
  CHECK(rule_counts(src->findings) == std::map<std::string, std::size_t>{{"SUP-SRC-001", 4}});
  CHECK(b.workspaces_empty());
}

TEST_CASE("Phase 4A findings drive exact exit codes and member-digest allowlisting",
          "[backend][phase4][pipeline]") {
  const auto scan = [](const std::string& name, rules::Policy policy = {}) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    orchestrator::Pipeline pipeline{policy, std::make_unique<SandboxedAnalysisBackend>(config)};
    return pipeline.scan_package(corpus_dir() / name, orchestrator::ScanOptions{});
  };
  const std::map<std::string, ExitCode> expected = {
      {"elf-execstack.deb", ExitCode::Medium},
      {"elf-rpath.deb", ExitCode::High},
      {"elf-nopie.deb", ExitCode::Clean},
      {"elf-upx.deb", ExitCode::High},
      {"elf-truncated.deb", ExitCode::High},
      {"setuid.deb", ExitCode::High},
      {"setuid-weak.deb", ExitCode::Critical},
      {"sudoers.deb", ExitCode::Critical},
      {"cron-backdoor.deb", ExitCode::Critical},
      {"capability.pkg.tar.zst", ExitCode::Critical},
      {"capability-netraw.pkg.tar.zst", ExitCode::High},
  };
  for (const auto& [name, code] : expected) {
    INFO(name);
    auto r = scan(name);
    REQUIRE(r.has_value());
    CHECK(r->assessment.exit_code == code);
  }
  // A Low hygiene finding is reported but does not move the verdict.
  auto nopie = scan("elf-nopie.deb");
  REQUIRE(nopie.has_value());
  CHECK(nopie->assessment.verdict == rules::Verdict::Allow);
  CHECK(nopie->assessment.risk_score == 0);
  CHECK(nopie->assessment.counts.of(Severity::Low) == 1);

  // ELF findings are pinned to the binary's digest, not to the package.
  const Sha256Digest binary = test::digest_of(corpus::elf_fixtures::exec_stack());
  rules::Policy pinned;
  pinned.allowlist.push_back(
      rules::AllowlistEntry{"ELF-HARD-001", binary, std::string("packguard-fixture"), "reviewed"});
  auto ok = scan("elf-execstack.deb", pinned);
  REQUIRE(ok.has_value());
  CHECK(ok->assessment.exit_code == ExitCode::Clean);
  CHECK(ok->assessment.counts.suppressed == 1);
  rules::Policy wrong;
  wrong.allowlist.push_back(
      rules::AllowlistEntry{"ELF-HARD-001", sha256_file(corpus_dir() / "elf-execstack.deb").value(),
                            std::string("packguard-fixture"), "reviewed"});
  auto blocked = scan("elf-execstack.deb", wrong);
  REQUIRE(blocked.has_value());
  CHECK(blocked->assessment.exit_code == ExitCode::Medium);
}

TEST_CASE("Noisy packages stay within the Phase 4A finding caps", "[backend][phase4][caps]") {
  // 1500 setuid, world-writable, user-owned executables with executable stacks:
  // every analyzer saturates its share and the scan still completes.
  std::vector<corpus::Member> data = {corpus::dir("./", 0755), corpus::dir("./usr/", 0755),
                                      corpus::dir("./usr/bin/", 0755)};
  const std::string stack = corpus::elf_fixtures::exec_stack();
  for (int i = 0; i < 1500; ++i) {
    // Random tails (outside every segment) keep the archive's compression
    // ratio far below the bomb guard.
    corpus::Member m =
        corpus::file("./usr/bin/t" + std::to_string(i),
                     stack + corpus::pseudo_random(256, static_cast<std::uint64_t>(i) + 1), 04777);
    m.uid = 1000;
    data.push_back(std::move(m));
  }
  test::TempDir dir;
  const fs::path deb = dir / "noisy-fs.deb";
  corpus::DebSpec spec;
  spec.control = {corpus::file("./control", corpus::control_file("packguard-fixture"))};
  spec.data = std::move(data);
  test::write_file(deb, corpus::build_deb(spec));
  fs::permissions(dir.path(), fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                                  fs::perms::others_read | fs::perms::others_exec);
  Backend b;
  auto run = b.backend->run_container_analysis(ArtifactKind::DebPackage, deb,
                                               sha256_file(deb).value(), rules::Limits{});
  REQUIRE(run.has_value());
  const auto counts = rule_counts(run->findings);
  CHECK(counts.at("ELF-HARD-001") == analyzers::kMaxElfFindingsPerRule);
  CHECK(counts.at("FS-PERM-001") == analyzers::kMaxFsFindingsPerRule);
  CHECK(counts.at("FS-PERM-002") == analyzers::kMaxFsFindingsPerRule);
  CHECK(counts.at("FS-PERM-003") == analyzers::kMaxFsFindingsPerRule);
  CHECK(run->findings.size() <= sandbox::ipc::kMaxWorkerFindings);
  CHECK(b.workspaces_empty());
}

// --- Phase 4B: Perl maintainer scripts ----------------------------------------------

TEST_CASE("Perl maintainer scripts are analysed inside Worker B with member-digest binding",
          "[backend][perl]") {
  Backend b;
  // A debconf config script and a Perl postinst: both certified by the Perl analyzer.
  auto clean = b.run("config-perl.deb", ArtifactKind::DebPackage);
  REQUIRE(clean.has_value());
  CHECK(clean->findings.empty());
  REQUIRE(clean->script_coverage.size() == 2);
  for (const analyzers::ScriptCoverage& c : clean->script_coverage) {
    CHECK(c.status == analyzers::CoverageStatus::Analyzed);
    CHECK(c.analyzer == analyzers::ScriptAnalyzer::Perl);
  }

  const std::vector<std::tuple<std::string, std::string, Severity>> cases = {
      {"postinst-perl-socket.deb", "PERL-NET-001", Severity::Critical},
      {"postinst-perl-socket.deb", "PERL-EXEC-001", Severity::Critical},
      {"postinst-perl-preload.deb", "AST-PERSIST-001", Severity::Critical},
      {"postinst-perl-curl.deb", "AST-NET-001", Severity::Critical},
      {"postinst-perl-bidi.deb", "AST-UNI-001", Severity::Critical},
  };
  for (const auto& [name, rule, severity] : cases) {
    INFO(name << " " << rule);
    auto run = b.run(name, ArtifactKind::DebPackage);
    REQUIRE(run.has_value());
    REQUIRE(run->script_coverage.size() == 1);
    CHECK(run->script_coverage.front().status == analyzers::CoverageStatus::Analyzed);
    CHECK(run->script_coverage.front().analyzer == analyzers::ScriptAnalyzer::Perl);
    const auto& entry = run->manifest.entries[run->manifest.script_entries.front()];
    std::optional<Severity> worst;
    for (const Finding& f : run->findings) {
      CHECK(f.category == Category::Script);
      CHECK(f.artifact_path == "control/postinst");
      CHECK(f.artifact_sha256 == *entry.sha256);
      CHECK(f.location.has_value());
      if (f.rule_id == rule && (!worst.has_value() || f.severity > *worst)) {
        worst = f.severity;
      }
    }
    CHECK(worst == std::optional<Severity>(severity));
  }

  // Unverifiable Perl: the worker reports the gap, the gate fails the scan closed.
  const auto analyze = [&](const std::string& name) {
    orchestrator::ArtifactDescriptor d;
    d.kind = ArtifactKind::DebPackage;
    d.path = corpus_dir() / name;
    d.sha256 = sha256_file(d.path).value();
    return b.backend->analyze(d, rules::Limits{});
  };
  for (const auto& [name, reason] :
       {std::pair{"postinst-perl.deb", "eval of decoded or packed data"},
        std::pair{"postinst-perl-filter.deb", "Filter::cpp"}}) {
    INFO(name);
    auto run = b.run(name, ArtifactKind::DebPackage);
    REQUIRE(run.has_value());
    REQUIRE(run->script_coverage.size() == 1);
    CHECK(run->script_coverage.front().status == analyzers::CoverageStatus::Unanalyzable);
    CHECK(run->script_coverage.front().analyzer == analyzers::ScriptAnalyzer::Perl);
    CHECK(run->script_coverage.front().detail.find(reason) != std::string::npos);
    auto gated = analyze(name);
    REQUIRE_FALSE(gated.has_value());
    CHECK(gated.error().code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(gated.error().message.find("control/postinst (maintainer script: perl script not "
                                     "verifiable") != std::string::npos);
    CHECK(gated.error().message.find("NOT fully verified") != std::string::npos);
  }
  auto packed = analyze("postinst-perl.deb");
  REQUIRE_FALSE(packed.has_value());
  CHECK(packed.error().message.find("critical PERL-OBF-001") != std::string::npos);
  CHECK(b.workspaces_empty());
}

TEST_CASE("Perl maintainer scripts drive exact exit codes and member-digest allowlisting",
          "[backend][perl][pipeline]") {
  const auto scan = [](const std::string& name, rules::Policy policy = {}) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    orchestrator::Pipeline pipeline{policy, std::make_unique<SandboxedAnalysisBackend>(config)};
    return pipeline.scan_package(corpus_dir() / name, orchestrator::ScanOptions{});
  };
  const std::map<std::string, ExitCode> expected = {
      {"config-perl.deb", ExitCode::Clean},
      {"postinst-perl-socket.deb", ExitCode::Critical},
      {"postinst-perl-preload.deb", ExitCode::Critical},
      {"postinst-perl-curl.deb", ExitCode::Critical},
      {"postinst-perl-bidi.deb", ExitCode::Critical},
      {"postinst-perl.deb", ExitCode::SecurityAbort},
      {"postinst-perl-filter.deb", ExitCode::SecurityAbort},
  };
  for (const auto& [name, code] : expected) {
    INFO(name);
    auto r = scan(name);
    const ExitCode got = r.has_value() ? r->assessment.exit_code : r.error().exit_code();
    CHECK(got == code);
  }
  // AST-PERSIST-001 reported for the Perl postinst is pinned to that member.
  const Sha256Digest member = test::digest_of(corpus::scripts::perl_preload_postinst());
  rules::Policy pinned;
  pinned.allowlist.push_back(rules::AllowlistEntry{"AST-PERSIST-001", member,
                                                   std::string("packguard-fixture"), "reviewed"});
  auto ok = scan("postinst-perl-preload.deb", pinned);
  REQUIRE(ok.has_value());
  CHECK(ok->assessment.exit_code == ExitCode::Clean);
  CHECK(ok->assessment.counts.suppressed == 1);
  rules::Policy wrong;
  wrong.allowlist.push_back(rules::AllowlistEntry{
      "AST-PERSIST-001", sha256_file(corpus_dir() / "postinst-perl-preload.deb").value(),
      std::string("packguard-fixture"), "reviewed"});
  auto blocked = scan("postinst-perl-preload.deb", wrong);
  REQUIRE(blocked.has_value());
  CHECK(blocked->assessment.exit_code == ExitCode::Critical);
}

TEST_CASE("Noisy Perl scripts stay within the finding caps without protocol errors",
          "[backend][perl][caps]") {
  // 9000 computed commands and 9000 downloads: the Perl analyzer's own caps
  // and the shell analyzer's caps on the rendered commands bound the output.
  std::string script = "#!/usr/bin/perl\nuse strict;\n";
  for (int i = 0; i < 9000; ++i) {
    script += "system($c" + std::to_string(i) + ");\nmy $o" + std::to_string(i) +
              " = qx(curl -s http://192.0.2.1/" + std::to_string(i) + ");\n";
  }
  test::TempDir dir;
  const fs::path deb = dir / "noisy-perl.deb";
  corpus::DebSpec spec;
  spec.control = {corpus::file("./control", corpus::control_file("packguard-fixture")),
                  corpus::file("./postinst", script, 0755)};
  spec.data = {corpus::dir("./usr/", 0755)};
  test::write_file(deb, corpus::build_deb(spec));
  fs::permissions(dir.path(), fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                                  fs::perms::others_read | fs::perms::others_exec);
  Backend b;
  auto run = b.backend->run_container_analysis(ArtifactKind::DebPackage, deb,
                                               sha256_file(deb).value(), patient());
  REQUIRE(run.has_value());
  REQUIRE(run->script_coverage.size() == 1);
  CHECK(run->script_coverage.front().status == analyzers::CoverageStatus::Analyzed);
  const auto counts = rule_counts(run->findings);
  CHECK(counts.at("PERL-EXEC-002") == analyzers::kMaxScriptFindingsPerRulePerScript);
  CHECK(counts.at("AST-NET-001") == analyzers::kMaxScriptFindingsPerRulePerScript);
  CHECK(run->findings.size() <= sandbox::ipc::kMaxWorkerFindings);
}
