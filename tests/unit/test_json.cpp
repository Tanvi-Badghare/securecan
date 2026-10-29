#include <gtest/gtest.h>

#include <string>

#include <securecan/util/Json.hpp>

using namespace securecan;
using json::ParseError;
using json::Value;

namespace {

/// Returns the error message, or an empty string if parsing succeeded.
std::string error_of(const std::string& text, std::size_t* line = nullptr, std::size_t* col = nullptr) {
    try {
        (void)json::parse(text);
    } catch (const ParseError& e) {
        if (line) *line = e.line();
        if (col) *col = e.column();
        return e.what();
    }
    return {};
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

}  // namespace

TEST(Json, ParsesScalars) {
    EXPECT_TRUE(json::parse("null").is_null());
    EXPECT_TRUE(json::parse("true").boolean);
    EXPECT_FALSE(json::parse("false").boolean);
    EXPECT_TRUE(json::parse("false").is_bool());
    EXPECT_EQ(json::parse("\"hi\"").string, "hi");
    EXPECT_EQ(json::parse("  42  ").number, 42.0);
}

TEST(Json, ParsesNumbersInEveryForm) {
    EXPECT_EQ(json::parse("0").number, 0.0);
    EXPECT_EQ(json::parse("-0.5").number, -0.5);
    EXPECT_EQ(json::parse("12.25").number, 12.25);
    EXPECT_EQ(json::parse("1e3").number, 1000.0);
    EXPECT_EQ(json::parse("2.5E-2").number, 0.025);
    EXPECT_EQ(json::parse("-3E+2").number, -300.0);
}

TEST(Json, ParsesNestedStructuresInOrder) {
    const Value v = json::parse(R"({"b": [1, 2, {"c": null}], "a": true, "z": {}})");
    ASSERT_TRUE(v.is_object());
    ASSERT_EQ(v.keys.size(), 3u);
    EXPECT_EQ(v.keys[0], "b");  // file order is preserved
    EXPECT_EQ(v.keys[1], "a");
    const Value* b = v.find("b");
    ASSERT_TRUE(b != nullptr);
    ASSERT_TRUE(b->is_array());
    ASSERT_EQ(b->array.size(), 3u);
    EXPECT_EQ(b->array[1].number, 2.0);
    EXPECT_TRUE(b->array[2].find("c")->is_null());
    EXPECT_TRUE(v.find("z")->is_object());
    EXPECT_TRUE(v.find("missing") == nullptr);
    EXPECT_TRUE(b->find("anything") == nullptr);  // not an object
}

TEST(Json, EmptyContainers) {
    EXPECT_TRUE(json::parse("[]").array.empty());
    EXPECT_TRUE(json::parse("{}").keys.empty());
    EXPECT_TRUE(json::parse(" [ ] ").is_array());
}

TEST(Json, DecodesStringEscapes) {
    EXPECT_EQ(json::parse(R"("a\"b\\c\/d\n\t\r\b\f")").string, "a\"b\\c/d\n\t\r\b\f");
    EXPECT_EQ(json::parse(R"("\u0041")").string, "A");
    EXPECT_EQ(json::parse(R"("\u00e9")").string, "\xC3\xA9");          // e-acute, 2 bytes
    EXPECT_EQ(json::parse(R"("\u20ac")").string, "\xE2\x82\xAC");      // euro sign, 3 bytes
    EXPECT_EQ(json::parse(R"("\ud83d\ude00")").string, "\xF0\x9F\x98\x80");  // surrogate pair, 4 bytes
}

TEST(Json, SkipsAByteOrderMark) {
    EXPECT_EQ(json::parse("\xEF\xBB\xBF{\"a\": 1}").find("a")->number, 1.0);
}

TEST(Json, RejectsEmptyAndTrailingContent) {
    EXPECT_TRUE(contains(error_of(""), "empty"));
    EXPECT_TRUE(contains(error_of("   "), "empty"));
    EXPECT_TRUE(contains(error_of("{} x"), "after the end"));
    EXPECT_FALSE(error_of("1 2").empty());
}

TEST(Json, RejectsTrailingCommasCommentsAndSingleQuotes) {
    EXPECT_TRUE(contains(error_of("[1, 2,]"), "trailing comma"));
    EXPECT_TRUE(contains(error_of(R"({"a": 1,})"), "trailing comma"));
    EXPECT_FALSE(error_of("[1, // note\n 2]").empty());
    EXPECT_FALSE(error_of("/* c */ {}").empty());
    EXPECT_FALSE(error_of("{'a': 1}").empty());
    EXPECT_FALSE(error_of("['a']").empty());
}

TEST(Json, RejectsBadNumbers) {
    EXPECT_TRUE(contains(error_of("01"), "leading zeros"));
    EXPECT_TRUE(contains(error_of("-"), "digits"));
    EXPECT_TRUE(contains(error_of("1."), "decimal point"));
    EXPECT_TRUE(contains(error_of("1e"), "exponent"));
    EXPECT_TRUE(contains(error_of("1e999"), "out of range"));
    EXPECT_FALSE(error_of("+1").empty());
    EXPECT_FALSE(error_of(".5").empty());
    EXPECT_FALSE(error_of("NaN").empty());
    EXPECT_FALSE(error_of("Infinity").empty());
}

TEST(Json, RejectsBadStrings) {
    EXPECT_TRUE(contains(error_of("\"abc"), "unterminated"));
    EXPECT_TRUE(contains(error_of("\"a\nb\""), "control characters"));
    EXPECT_TRUE(contains(error_of(R"("\x41")"), "invalid escape"));
    EXPECT_TRUE(contains(error_of(R"("\u12")"), "\\u"));
    EXPECT_TRUE(contains(error_of(R"("\u12zz")"), "hex digit"));
    EXPECT_TRUE(contains(error_of(R"("\ud83d")"), "surrogate"));
    EXPECT_TRUE(contains(error_of(R"("\ude00")"), "surrogate"));
    EXPECT_TRUE(contains(error_of(R"("\ud83d\u0041")"), "surrogate"));
}

TEST(Json, RejectsBadStructure) {
    EXPECT_TRUE(contains(error_of("[1 2]"), "expected ',' or ']'"));
    EXPECT_TRUE(contains(error_of(R"({"a" 1})"), "':'"));
    EXPECT_TRUE(contains(error_of(R"({"a": 1 "b": 2})"), "expected ',' or '}'"));
    EXPECT_TRUE(contains(error_of("{1: 2}"), "string key"));
    EXPECT_TRUE(contains(error_of("[1, 2"), "unterminated"));
    EXPECT_TRUE(contains(error_of(R"({"a": 1)"), "unterminated"));
    EXPECT_TRUE(contains(error_of("tru"), "literal"));
    EXPECT_TRUE(contains(error_of("nul"), "literal"));
}

TEST(Json, DuplicateKeysAreAnErrorBecauseTheyAreAlmostAlwaysATypo) {
    const std::string msg = error_of(R"({"speed": 1, "speed": 2})");
    EXPECT_TRUE(contains(msg, "duplicate key"));
    EXPECT_TRUE(contains(msg, "speed"));
    EXPECT_EQ(error_of(R"({"a": {"x": 1}, "b": {"x": 2}})"), "");  // same key in different objects is fine
}

TEST(Json, NestingDeeperThan64IsRefused) {
    EXPECT_EQ(error_of(std::string(60, '[') + std::string(60, ']')), "");
    EXPECT_TRUE(contains(error_of(std::string(100, '[') + std::string(100, ']')), "too deep"));
}

TEST(Json, ErrorsReportLineAndColumn) {
    std::size_t line = 0;
    std::size_t col = 0;
    EXPECT_FALSE(error_of("{\n  \"a\": 1,\n  \"b\": @\n}", &line, &col).empty());
    EXPECT_EQ(line, 3u);
    EXPECT_EQ(col, 8u);

    EXPECT_FALSE(error_of("[1,\n2,\n]", &line, &col).empty());
    EXPECT_EQ(line, 3u);

    const std::string msg = error_of("{\n\n  bad}", &line, &col);
    EXPECT_TRUE(contains(msg, "line 3"));
    EXPECT_TRUE(contains(msg, "column 3"));
}

TEST(Json, DuplicateKeyErrorPointsAtTheSecondOccurrence) {
    std::size_t line = 0;
    std::size_t col = 0;
    EXPECT_FALSE(error_of("{\n  \"a\": 1,\n  \"a\": 2\n}", &line, &col).empty());
    EXPECT_EQ(line, 3u);
    EXPECT_EQ(col, 3u);
}
