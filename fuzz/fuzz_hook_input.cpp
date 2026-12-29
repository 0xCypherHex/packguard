// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the APT and pacman hook-input parsers. Every accepted file target
// must be an absolute, control-character-free path of the expected kind.
//
// Phase 5A: structured APT v2/v3 records and the configuration dump (field
// invariants, an absolute archive directory without "..")), the package-
// cache name codecs (APT archive names round-trip through QuoteString,
// pacman file and database names), pacman -U operand extraction, and the
// worker-stderr renderer (printable ASCII only, bounded).

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/artifact.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/orchestrator/package_cache.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/sandbox/worker_stderr.hpp>

namespace {

using namespace packguard::orchestrator;

void require(bool condition) {
  if (!condition) {
    __builtin_trap();
  }
}

bool printable_ascii(std::string_view s) {
  for (const char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20U || u >= 0x7FU) {
      return false;
    }
  }
  return true;
}

void check_record(const AptRecord& r, unsigned protocol) {
  require(packguard::rules::is_valid_package_name(r.package));
  require(!r.qualifier.has_value() || is_valid_hook_architecture(*r.qualifier));
  require(r.comparison == '<' || r.comparison == '=' || r.comparison == '>');
  for (const auto* v : {&r.old_version, &r.new_version}) {
    require(!v->has_value() || is_valid_hook_version(**v));
  }
  require(r.action == AptAction::Install);  // only install actions become targets
  require(r.new_version.has_value());
  if (protocol == 2) {
    require(!r.old_architecture.has_value() && !r.new_architecture.has_value());
  } else {
    require(r.old_version.has_value() == r.old_architecture.has_value());
    require(r.new_version.has_value() == r.new_architecture.has_value());
    require(r.old_version.has_value() == r.old_multiarch.has_value());
  }
}

void check(std::string_view text, HookFlavor flavor, packguard::ArtifactKind expected) {
  const auto tx = parse_hook_transaction(text, flavor);
  if (!tx) {
    return;
  }
  for (const auto& t : tx->targets) {
    for (const char c : t.raw) {
      const auto u = static_cast<unsigned char>(c);
      require(u >= 0x20U && u != 0x7FU);
    }
    if (t.package_path.has_value()) {
      require(!t.raw.empty() && t.raw.front() == '/');
      const auto kind = packguard::classify_package_filename(t.package_path->filename().string());
      require(kind.has_value() && *kind == expected);
    } else {
      require(flavor == HookFlavor::Pacman);  // APT targets are always files
      require(t.package_name.has_value() &&
              packguard::rules::is_valid_package_name(*t.package_name));
    }
    if (t.apt.has_value()) {
      require(flavor == HookFlavor::Apt && tx->apt_protocol >= 2);
      check_record(*t.apt, tx->apt_protocol);
    }
  }
  if (tx->apt_archive_dir.has_value()) {
    const std::string dir = tx->apt_archive_dir->string();
    require(!dir.empty() && dir.front() == '/' && dir.find("..") == std::string::npos);
  }
  if (tx->apt_native_architecture.has_value()) {
    require(is_valid_hook_architecture(*tx->apt_native_architecture));
  }
  // 1.0.2: the DPkg::Pre-Install-Pkgs order check. Only APT dumps fill the
  // list; the check passes exactly when the list is empty or PackGuard's
  // command comes first, and its message never echoes control characters.
  require(tx->apt_pre_install_commands.size() <= kMaxAptPreInstallCommands);
  require(flavor == HookFlavor::Apt || tx->apt_pre_install_commands.empty());
  const auto order = check_apt_hook_order(*tx);
  const AptHookPosition position = apt_hook_position(tx->apt_pre_install_commands);
  const bool first =
      tx->apt_pre_install_commands.empty() || position.own_index == std::optional<std::size_t>(0);
  require(order.has_value() == first);
  if (!order) {
    require(printable_ascii(order.error().message));
  }
}

void check_names(std::string_view text) {
  std::size_t start = 0;
  while (start <= text.size()) {
    const auto nl = text.find('\n', start);
    const std::string_view line =
        text.substr(start, nl == std::string_view::npos ? std::string_view::npos : nl - start);
    if (const auto apt = parse_apt_archive_filename(line); apt.has_value()) {
      // The canonical name parses back to the same identity.
      const auto again = parse_apt_archive_filename(
          apt_archive_filename(apt->package, apt->version, apt->architecture));
      require(again.has_value() && *again == *apt);
    }
    if (const auto pac = parse_pacman_filename(line); pac.has_value()) {
      require(packguard::rules::is_valid_package_name(pac->package));
      require(pac->version.find('-') != std::string::npos);
      require(is_valid_hook_architecture(pac->architecture));
    }
    if (const auto db = parse_pacman_db_entry(line); db.has_value()) {
      require(packguard::rules::is_valid_package_name(db->first));
    }
    if (const auto unquoted = apt_unquote(line); unquoted.has_value()) {
      require(unquoted->size() <= line.size());
    }
    if (nl == std::string_view::npos) {
      break;
    }
    start = nl + 1;
  }
  // The text as a NUL-separated command line.
  std::vector<std::string> argv;
  std::size_t pos = 0;
  while (pos <= text.size() && argv.size() < 512) {
    const auto nul = text.find('\0', pos);
    argv.emplace_back(
        text.substr(pos, nul == std::string_view::npos ? std::string_view::npos : nul - pos));
    if (nul == std::string_view::npos) {
      break;
    }
    pos = nul + 1;
  }
  for (const std::string& operand : pacman_file_operands(argv)) {
    require(operand.find("://") == std::string::npos);
    const auto slash = operand.rfind('/');
    const auto kind = packguard::classify_package_filename(
        slash == std::string::npos ? operand : operand.substr(slash + 1));
    require(kind.has_value() && *kind == packguard::ArtifactKind::ArchPackage);
  }
}

void check_stderr(std::string_view text) {
  packguard::sandbox::StderrCapture capture;
  // Feed in uneven chunks, as reads from a pipe arrive.
  std::size_t chunk = 1;
  for (std::size_t off = 0; off < text.size(); off += chunk, chunk = chunk * 3 + 1) {
    capture.append(text.substr(off, chunk));
  }
  require(capture.total_bytes() == text.size());
  const std::string rendered = capture.render();
  require(printable_ascii(rendered));
  require(rendered.size() <= 3 * (packguard::sandbox::kWorkerStderrHeadBytes +
                                  packguard::sandbox::kWorkerStderrTailBytes) +
                                 64);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  check(text, HookFlavor::Apt, packguard::ArtifactKind::DebPackage);
  check(text, HookFlavor::Pacman, packguard::ArtifactKind::ArchPackage);
  if (size <= 64 * 1024) {
    check_names(text);
    check_stderr(text);
  }
  return 0;
}
