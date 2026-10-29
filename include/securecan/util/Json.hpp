#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace securecan::json {

/// Thrown for malformed JSON. `line` and `column` are 1-based and point at the problem.
class ParseError : public std::runtime_error {
public:
    ParseError(const std::string& message, std::size_t line, std::size_t column)
        : std::runtime_error("JSON error at line " + std::to_string(line) + ", column " +
                             std::to_string(column) + ": " + message),
          line_(line),
          column_(column) {}
    [[nodiscard]] std::size_t line() const noexcept { return line_; }
    [[nodiscard]] std::size_t column() const noexcept { return column_; }

private:
    std::size_t line_;
    std::size_t column_;
};

/// A parsed JSON value. A small, strict reader for configuration files:
///  * RFC 8259 grammar: no comments, no trailing commas, no single quotes, no NaN/Infinity.
///  * Duplicate object keys are an ERROR (a duplicated key in a config is almost always a typo).
///  * Nesting deeper than 64 levels is an error.
///  * Strings are not validated as UTF-8; escapes (including \uXXXX and surrogate pairs)
///    are decoded to UTF-8.
struct Value {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<Value> array;
    std::vector<std::string> keys;   ///< object member names, in file order
    std::vector<Value> values;       ///< object member values, parallel to `keys`

    [[nodiscard]] bool is_null() const noexcept { return type == Type::Null; }
    [[nodiscard]] bool is_bool() const noexcept { return type == Type::Bool; }
    [[nodiscard]] bool is_number() const noexcept { return type == Type::Number; }
    [[nodiscard]] bool is_string() const noexcept { return type == Type::String; }
    [[nodiscard]] bool is_array() const noexcept { return type == Type::Array; }
    [[nodiscard]] bool is_object() const noexcept { return type == Type::Object; }

    /// Member of an object, or nullptr if absent (or if this is not an object).
    [[nodiscard]] const Value* find(std::string_view key) const noexcept;
};

/// Parses a complete document. Throws ParseError.
[[nodiscard]] Value parse(std::string_view text);

}  // namespace securecan::json
