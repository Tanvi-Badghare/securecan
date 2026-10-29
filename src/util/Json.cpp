#include <securecan/util/Json.hpp>

#include <cmath>
#include <cstdlib>
#include <utility>

namespace securecan::json {

const Value* Value::find(std::string_view key) const noexcept {
    if (type != Type::Object) return nullptr;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) return &values[i];
    }
    return nullptr;
}

namespace {

constexpr int kMaxDepth = 64;

class Parser {
public:
    explicit Parser(std::string_view text) : s_(text) {}

    Value parse_document() {
        if (s_.size() >= 3 && static_cast<unsigned char>(s_[0]) == 0xEF &&
            static_cast<unsigned char>(s_[1]) == 0xBB && static_cast<unsigned char>(s_[2]) == 0xBF) {
            i_ = 3;  // UTF-8 byte-order mark
        }
        skip_ws();
        if (at_end()) fail("empty document");
        Value v = parse_value(0);
        skip_ws();
        if (!at_end()) fail("unexpected text after the end of the document");
        return v;
    }

private:
    std::string_view s_;
    std::size_t i_ = 0;

    [[nodiscard]] bool at_end() const { return i_ >= s_.size(); }
    [[nodiscard]] char peek() const { return s_[i_]; }

    [[noreturn]] void fail(const std::string& message) const { fail_at(i_, message); }

    [[noreturn]] void fail_at(std::size_t index, const std::string& message) const {
        std::size_t line = 1;
        std::size_t col = 1;
        for (std::size_t k = 0; k < index && k < s_.size(); ++k) {
            if (s_[k] == '\n') {
                ++line;
                col = 1;
            } else {
                ++col;
            }
        }
        throw ParseError(message, line, col);
    }

    void skip_ws() {
        while (!at_end() && (peek() == ' ' || peek() == '\t' || peek() == '\n' || peek() == '\r')) ++i_;
    }

    void expect(char c, const char* what) {
        if (at_end() || peek() != c) fail(std::string("expected ") + what);
        ++i_;
    }

    Value parse_value(int depth) {
        if (depth > kMaxDepth) fail("nesting is too deep (limit 64)");
        if (at_end()) fail("unexpected end of input");
        switch (peek()) {
            case '{': return parse_object(depth);
            case '[': return parse_array(depth);
            case '"': {
                Value v;
                v.type = Value::Type::String;
                v.string = parse_string();
                return v;
            }
            case 't': return parse_literal("true", true);
            case 'f': return parse_literal("false", false);
            case 'n': return parse_null();
            default: break;
        }
        if (peek() == '-' || (peek() >= '0' && peek() <= '9')) return parse_number();
        fail(std::string("unexpected character '") + peek() + "'");
    }

    Value parse_literal(const char* word, bool value) {
        const std::string_view w(word);
        if (s_.substr(i_, w.size()) != w) fail(std::string("invalid literal, expected '") + word + "'");
        i_ += w.size();
        Value v;
        v.type = Value::Type::Bool;
        v.boolean = value;
        return v;
    }

    Value parse_null() {
        if (s_.substr(i_, 4) != "null") fail("invalid literal, expected 'null'");
        i_ += 4;
        return Value{};
    }

    Value parse_number() {
        const std::size_t start = i_;
        if (peek() == '-') ++i_;
        if (at_end()) fail("a number needs digits");
        if (peek() == '0') {
            ++i_;
            if (!at_end() && peek() >= '0' && peek() <= '9') fail_at(start, "leading zeros are not allowed");
        } else if (peek() >= '1' && peek() <= '9') {
            while (!at_end() && peek() >= '0' && peek() <= '9') ++i_;
        } else {
            fail("a number needs digits");
        }
        if (!at_end() && peek() == '.') {
            ++i_;
            if (at_end() || peek() < '0' || peek() > '9') fail("digits are required after the decimal point");
            while (!at_end() && peek() >= '0' && peek() <= '9') ++i_;
        }
        if (!at_end() && (peek() == 'e' || peek() == 'E')) {
            ++i_;
            if (!at_end() && (peek() == '+' || peek() == '-')) ++i_;
            if (at_end() || peek() < '0' || peek() > '9') fail("digits are required in the exponent");
            while (!at_end() && peek() >= '0' && peek() <= '9') ++i_;
        }
        const std::string text(s_.substr(start, i_ - start));
        const double d = std::strtod(text.c_str(), nullptr);
        if (!std::isfinite(d)) fail_at(start, "number is out of range");
        Value v;
        v.type = Value::Type::Number;
        v.number = d;
        return v;
    }

    unsigned parse_hex4() {
        if (i_ + 4 > s_.size()) fail("incomplete \\u escape");
        unsigned v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = s_[i_++];
            v <<= 4U;
            if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
            else fail_at(i_ - 1, "invalid hex digit in \\u escape");
        }
        return v;
    }

    static void append_utf8(std::string& out, unsigned cp) {
        if (cp < 0x80) {
            out += static_cast<char>(cp);
        } else if (cp < 0x800) {
            out += static_cast<char>(0xC0 | (cp >> 6U));
            out += static_cast<char>(0x80 | (cp & 0x3FU));
        } else if (cp < 0x10000) {
            out += static_cast<char>(0xE0 | (cp >> 12U));
            out += static_cast<char>(0x80 | ((cp >> 6U) & 0x3FU));
            out += static_cast<char>(0x80 | (cp & 0x3FU));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18U));
            out += static_cast<char>(0x80 | ((cp >> 12U) & 0x3FU));
            out += static_cast<char>(0x80 | ((cp >> 6U) & 0x3FU));
            out += static_cast<char>(0x80 | (cp & 0x3FU));
        }
    }

    std::string parse_string() {
        expect('"', "'\"'");
        std::string out;
        while (true) {
            if (at_end()) fail("unterminated string");
            const char c = s_[i_++];
            if (c == '"') return out;
            if (static_cast<unsigned char>(c) < 0x20) fail_at(i_ - 1, "control characters must be escaped in strings");
            if (c != '\\') {
                out += c;
                continue;
            }
            if (at_end()) fail("unterminated escape");
            const char e = s_[i_++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    unsigned cp = parse_hex4();
                    if (cp >= 0xD800 && cp <= 0xDBFF) {  // high surrogate: a low one must follow
                        if (i_ + 1 < s_.size() && s_[i_] == '\\' && s_[i_ + 1] == 'u') {
                            i_ += 2;
                            const unsigned low = parse_hex4();
                            if (low < 0xDC00 || low > 0xDFFF) fail("invalid low surrogate");
                            cp = 0x10000U + ((cp - 0xD800U) << 10U) + (low - 0xDC00U);
                        } else {
                            fail("unpaired high surrogate");
                        }
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        fail("unpaired low surrogate");
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: fail_at(i_ - 1, std::string("invalid escape '\\") + e + "'");
            }
        }
    }

    Value parse_array(int depth) {
        expect('[', "'['");
        Value v;
        v.type = Value::Type::Array;
        skip_ws();
        if (!at_end() && peek() == ']') {
            ++i_;
            return v;
        }
        while (true) {
            skip_ws();
            v.array.push_back(parse_value(depth + 1));
            skip_ws();
            if (at_end()) fail("unterminated array");
            if (peek() == ',') {
                ++i_;
                skip_ws();
                if (!at_end() && peek() == ']') fail("trailing comma in array");
                continue;
            }
            if (peek() == ']') {
                ++i_;
                return v;
            }
            fail("expected ',' or ']' in array");
        }
    }

    Value parse_object(int depth) {
        expect('{', "'{'");
        Value v;
        v.type = Value::Type::Object;
        skip_ws();
        if (!at_end() && peek() == '}') {
            ++i_;
            return v;
        }
        while (true) {
            skip_ws();
            if (at_end() || peek() != '"') fail("expected a string key");
            const std::size_t key_pos = i_;
            std::string key = parse_string();
            for (const std::string& existing : v.keys) {
                if (existing == key) fail_at(key_pos, "duplicate key \"" + key + "\"");
            }
            skip_ws();
            expect(':', "':' after key");
            skip_ws();
            v.keys.push_back(std::move(key));
            v.values.push_back(parse_value(depth + 1));
            skip_ws();
            if (at_end()) fail("unterminated object");
            if (peek() == ',') {
                ++i_;
                skip_ws();
                if (!at_end() && peek() == '}') fail("trailing comma in object");
                continue;
            }
            if (peek() == '}') {
                ++i_;
                return v;
            }
            fail("expected ',' or '}' in object");
        }
    }
};

}  // namespace

Value parse(std::string_view text) { return Parser(text).parse_document(); }

}  // namespace securecan::json
