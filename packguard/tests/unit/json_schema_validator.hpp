// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// A small JSON Schema validator covering exactly the keywords used by
// schema/report-1.0.schema.json: type, enum, const, required, properties,
// additionalProperties (boolean false), items, minimum, maximum, pattern,
// oneOf and local $ref ("#/$defs/..."). Unsupported keywords are reported as
// errors so the schema cannot silently drift beyond what is validated.
#pragma once

#include <regex>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace packguard::test {

class JsonSchemaValidator {
 public:
  explicit JsonSchemaValidator(nlohmann::json schema) : root_(std::move(schema)) {}

  // Returns the list of violations (empty when valid).
  [[nodiscard]] std::vector<std::string> validate(const nlohmann::json& instance) const {
    std::vector<std::string> errors;
    check(root_, instance, "$", errors);
    return errors;
  }

 private:
  static bool type_matches(const std::string& type, const nlohmann::json& v) {
    if (type == "object") {
      return v.is_object();
    }
    if (type == "array") {
      return v.is_array();
    }
    if (type == "string") {
      return v.is_string();
    }
    if (type == "boolean") {
      return v.is_boolean();
    }
    if (type == "null") {
      return v.is_null();
    }
    if (type == "integer") {
      return v.is_number_integer();
    }
    if (type == "number") {
      return v.is_number();
    }
    return false;
  }

  const nlohmann::json& resolve(const std::string& ref) const {
    const std::string prefix = "#/$defs/";
    if (ref.rfind(prefix, 0) != 0) {
      throw std::runtime_error("unsupported $ref: " + ref);
    }
    return root_.at("$defs").at(ref.substr(prefix.size()));
  }

  void check(const nlohmann::json& schema, const nlohmann::json& v, const std::string& at,
             std::vector<std::string>& errors) const {
    static const std::set<std::string> kKnown = {
        "$schema", "$id",     "title",   "description", "$defs",      "$ref",
        "type",    "enum",    "const",   "required",    "properties", "additionalProperties",
        "items",   "minimum", "maximum", "pattern",     "oneOf"};
    for (const auto& [key, unused] : schema.items()) {
      static_cast<void>(unused);
      if (kKnown.count(key) == 0) {
        errors.push_back(at + ": schema uses unsupported keyword '" + key + "'");
      }
    }

    if (schema.contains("$ref")) {
      check(resolve(schema.at("$ref").get<std::string>()), v, at, errors);
    }
    if (schema.contains("oneOf")) {
      int matches = 0;
      for (const auto& sub : schema.at("oneOf")) {
        std::vector<std::string> sub_errors;
        check(sub, v, at, sub_errors);
        if (sub_errors.empty()) {
          ++matches;
        }
      }
      if (matches != 1) {
        errors.push_back(at + ": expected exactly one oneOf branch to match, got " +
                         std::to_string(matches));
      }
    }
    if (schema.contains("type")) {
      const auto& t = schema.at("type");
      bool ok = false;
      if (t.is_string()) {
        ok = type_matches(t.get<std::string>(), v);
      } else {
        for (const auto& alt : t) {
          ok = ok || type_matches(alt.get<std::string>(), v);
        }
      }
      if (!ok) {
        errors.push_back(at + ": type mismatch, expected " + t.dump() + ", got " + v.dump());
        return;
      }
    }
    if (schema.contains("const") && v != schema.at("const")) {
      errors.push_back(at + ": expected const " + schema.at("const").dump());
    }
    if (schema.contains("enum")) {
      bool found = false;
      for (const auto& candidate : schema.at("enum")) {
        found = found || candidate == v;
      }
      if (!found) {
        errors.push_back(at + ": value " + v.dump() + " not in enum");
      }
    }
    if (schema.contains("pattern") && v.is_string()) {
      const std::regex re(schema.at("pattern").get<std::string>(), std::regex::ECMAScript);
      if (!std::regex_search(v.get<std::string>(), re)) {
        errors.push_back(at + ": '" + v.get<std::string>() + "' does not match pattern");
      }
    }
    if (schema.contains("minimum") && v.is_number() &&
        v.get<double>() < schema.at("minimum").get<double>()) {
      errors.push_back(at + ": below minimum");
    }
    if (schema.contains("maximum") && v.is_number() &&
        v.get<double>() > schema.at("maximum").get<double>()) {
      errors.push_back(at + ": above maximum");
    }
    if (v.is_object()) {
      if (schema.contains("required")) {
        for (const auto& key : schema.at("required")) {
          if (!v.contains(key.get<std::string>())) {
            errors.push_back(at + ": missing required property '" + key.get<std::string>() + "'");
          }
        }
      }
      const nlohmann::json empty = nlohmann::json::object();
      const auto& props = schema.contains("properties") ? schema.at("properties") : empty;
      const bool closed =
          schema.contains("additionalProperties") && schema.at("additionalProperties") == false;
      for (const auto& [key, value] : v.items()) {
        if (props.contains(key)) {
          check(props.at(key), value, at + "." + key, errors);
        } else if (closed) {
          errors.push_back(at + ": unexpected property '" + key + "'");
        }
      }
    }
    if (v.is_array() && schema.contains("items")) {
      for (std::size_t i = 0; i < v.size(); ++i) {
        check(schema.at("items"), v.at(i), at + "[" + std::to_string(i) + "]", errors);
      }
    }
  }

  nlohmann::json root_;
};

}  // namespace packguard::test
