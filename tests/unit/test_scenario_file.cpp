#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include <securecan/attack/ScenarioFile.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/util/Json.hpp>

using namespace securecan;

namespace {

/// Message of the ScenarioError thrown, or empty if none was.
std::string error_of(const std::string& text) {
    try {
        (void)parse_scenario(text);
    } catch (const ScenarioError& e) {
        return e.what();
    }
    return {};
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

AttackContext context() {
    const std::vector<std::uint32_t> ids{can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};
    return AttackContext{std::make_shared<PerIdKeyProvider>(key_from_seed(1), ids), 1};
}

const char* kInjection = R"({
  "name": "inj",
  "attacks": [ { "type": "injection", "start_s": 3, "end_s": 4,
                 "frame": { "signal": "ENGINE_STATUS", "speed_kph": 10, "gear": 3 } } ]
})";

}  // namespace

// ------------------------------------------------------------- the basics

TEST(ScenarioFile, AMinimalFileIsABaseline) {
    const ScenarioSpec spec = parse_scenario(R"({"name": "quiet"})");
    EXPECT_EQ(spec.scenario.name, "quiet");
    EXPECT_FALSE(spec.scenario.has_attack());
    EXPECT_FALSE(spec.defence.has_value());
    EXPECT_FALSE(spec.scenario.sniffs);
    EXPECT_EQ(spec.scenario.attack_start_us, 0u);
}

TEST(ScenarioFile, ReadsTheDefenceBlockWithDefaults) {
    const ScenarioSpec spec = parse_scenario(
        R"({"name": "x", "defence": {"authenticate": true, "detector": true}})");
    ASSERT_TRUE(spec.defence.has_value());
    EXPECT_TRUE(spec.defence->authenticate);
    EXPECT_TRUE(spec.defence->detector);
    EXPECT_TRUE(spec.defence->per_id_keys);        // default
    EXPECT_EQ(spec.defence->label, "file");        // default

    const ScenarioSpec shared = parse_scenario(
        R"({"name": "x", "defence": {"label": "mine", "authenticate": true, "per_id_keys": false}})");
    EXPECT_EQ(shared.defence->label, "mine");
    EXPECT_FALSE(shared.defence->per_id_keys);
}

TEST(ScenarioFile, TheAttackWindowDefaultsToTheSpanOfTheAttacksAndCanBeOverridden) {
    const ScenarioSpec two = parse_scenario(R"({
      "name": "x",
      "attacks": [
        { "type": "flood", "start_s": 6, "end_s": 8 },
        { "type": "injection", "start_s": 3, "end_s": 4,
          "frame": { "signal": "BRAKE_STATUS" } } ] })");
    EXPECT_EQ(two.scenario.attack_start_us, 3'000'000u);
    EXPECT_EQ(two.scenario.attack_end_us, 8'000'000u);

    const ScenarioSpec over = parse_scenario(R"({
      "name": "x", "attack_window_s": [1.5, 2.5],
      "attacks": [ { "type": "flood", "start_s": 6, "end_s": 8 } ] })");
    EXPECT_EQ(over.scenario.attack_start_us, 1'500'000u);
    EXPECT_EQ(over.scenario.attack_end_us, 2'500'000u);
}

TEST(ScenarioFile, SniffingIsInferredFromWhatTheAttacksNeedAndCanBeForced) {
    EXPECT_FALSE(parse_scenario(kInjection).scenario.sniffs);  // plain injection needs no tap
    EXPECT_TRUE(parse_scenario(R"({"name":"x","attacks":[
      {"type":"replay","id":"ENGINE_STATUS","record_s":[1,2],"replay_start_s":3}]})").scenario.sniffs);
    EXPECT_TRUE(parse_scenario(R"({"name":"x","attacks":[
      {"type":"injection","start_s":1,"end_s":2,"auth":"blind_mac",
       "frame":{"signal":"BRAKE_STATUS"}}]})").scenario.sniffs);
    EXPECT_FALSE(parse_scenario(R"({"name":"x","sniff":false,"attacks":[
      {"type":"replay","id":"ENGINE_STATUS","record_s":[1,2],"replay_start_s":3}]})").scenario.sniffs);
    EXPECT_TRUE(parse_scenario(R"({"name":"x","sniff":true})").scenario.sniffs);
}

TEST(ScenarioFile, TheInsiderLieOpensItsOwnWindowAndDistortsOnlySpeed) {
    const ScenarioSpec spec = parse_scenario(R"({"name":"x","insider_lie":
      {"speed_scale":0.5,"start_s":1,"full_s":2,"release_s":3,"end_s":4}})");
    ASSERT_TRUE(spec.scenario.has_attack());
    EXPECT_EQ(spec.scenario.attack_start_us, 1'000'000u);
    EXPECT_EQ(spec.scenario.attack_end_us, 4'000'000u);

    VehicleState s;
    s.speed_kph = 200.0;
    s.rpm = 9000.0;
    const auto at = [&](double t) {
        VehicleState in = s;
        in.t_s = t;
        return spec.scenario.engine_lie(in);
    };
    EXPECT_EQ(at(0.5).speed_kph, 200.0);              // before: untouched
    EXPECT_NEAR(at(1.5).speed_kph, 150.0, 1e-9);      // ramping in: factor 0.75
    EXPECT_NEAR(at(2.5).speed_kph, 100.0, 1e-9);      // full: factor 0.5
    EXPECT_NEAR(at(3.5).speed_kph, 150.0, 1e-9);      // ramping out
    EXPECT_EQ(at(4.5).speed_kph, 200.0);              // after
    EXPECT_EQ(at(2.5).rpm, 9000.0);                   // nothing else is touched
}

// --------------------------------------------------------- building attacks

TEST(ScenarioFile, AttacksAreBuiltWithTheDocumentedWindows) {
    const ScenarioSpec spec = parse_scenario(R"({"name":"x","attacks":[
      {"type":"injection","start_s":3,"end_s":4,"frame":{"signal":"ENGINE_STATUS"}},
      {"type":"replay","id":"ENGINE_STATUS","record_s":[2,3],"replay_start_s":6.2},
      {"type":"flood","start_s":6,"end_s":8}]})");
    const auto attacks = spec.scenario.make_attacks(context());
    ASSERT_EQ(attacks.size(), 3u);
    EXPECT_EQ(attacks[0]->start_us(), 3'000'000u);
    EXPECT_EQ(attacks[0]->end_us(), 4'000'000u);
    EXPECT_EQ(attacks[1]->start_us(), 6'200'000u);
    EXPECT_EQ(attacks[1]->end_us(), 7'200'000u);   // replay lasts as long as the recording
    EXPECT_EQ(attacks[2]->start_us(), 6'000'000u);
}

TEST(ScenarioFile, SignalFramesEncodeTheRequestedValues) {
    const ScenarioSpec spec = parse_scenario(R"({"name":"x","attacks":[
      {"type":"injection","start_s":0,"end_s":1,"frame":
        {"signal":"ENGINE_STATUS","rpm":12000,"throttle_pct":87.5,"speed_kph":312.45,"gear":7}}]})");
    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    std::vector<Message> seen;
    bus.subscribe([&seen](const Message& m) { seen.push_back(m); });
    AttackerNode node(bus);
    auto attacks = spec.scenario.make_attacks(context());
    attacks[0]->tick(0, node);

    ASSERT_EQ(seen.size(), 1u);
    const auto sig = decode_engine(seen[0]);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->rpm, 12000.0, 0.5);
    EXPECT_NEAR(sig->speed_kph, 312.45, 0.005);
    EXPECT_EQ(sig->gear, 7u);
    EXPECT_EQ(seen[0].sender, node::ATTACKER);
}

TEST(ScenarioFile, RawFramesCarryTheExactBytesAndAnyIdIncludingHexStrings) {
    const ScenarioSpec spec = parse_scenario(R"({"name":"x","attacks":[
      {"type":"injection","start_s":0,"end_s":1,
       "frame":{"raw":{"id":"0x7A0","data":"DE ad be EF"}}}]})");
    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    std::vector<Message> seen;
    bus.subscribe([&seen](const Message& m) { seen.push_back(m); });
    AttackerNode node(bus);
    spec.scenario.make_attacks(context())[0]->tick(0, node);

    ASSERT_EQ(seen.size(), 1u);
    EXPECT_EQ(seen[0].id, 0x7A0u);
    EXPECT_EQ(seen[0].dlc, 4u);
    EXPECT_EQ(seen[0].data[0], 0xDEu);
    EXPECT_EQ(seen[0].data[1], 0xADu);
    EXPECT_EQ(seen[0].data[3], 0xEFu);
}

TEST(ScenarioFile, AStolenKeyForAnIdTheKeySetLacksFailsWhenTheAttackIsBuilt) {
    const ScenarioSpec spec = parse_scenario(R"({"name":"x","attacks":[
      {"type":"injection","start_s":0,"end_s":1,"auth":"stolen_key","stolen_key_from":"0x7F0",
       "frame":{"signal":"BRAKE_STATUS"}}]})");
    try {
        (void)spec.scenario.make_attacks(context());
        ADD_FAILURE() << "expected a ScenarioError";
    } catch (const ScenarioError& e) {
        EXPECT_TRUE(contains(e.what(), "no key"));
    }
}

// ---------------------------------------------------------- error messages

TEST(ScenarioFileErrors, NameTheExactPlace) {
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"injection","start_s":0,"end_s":1,"frame":{"signal":"ENGINE_STATUS","gear":9}}]})"),
                         "attacks[0].frame.gear"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[{"type":"flood","start_s":1,"end_s":2},
        {"type":"flood","start_s":3,"end_s":2}]})"),
                         "attacks[1]"));
}

TEST(ScenarioFileErrors, TopLevelProblems) {
    EXPECT_TRUE(contains(error_of("[]"), "must be an object"));
    EXPECT_TRUE(contains(error_of("{}"), "missing required key 'name'"));
    EXPECT_TRUE(contains(error_of(R"({"name": ""})"), "name"));
    EXPECT_TRUE(contains(error_of(R"({"name": 5})"), "must be a string"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","schema":2})"), "schema 1"));
}

TEST(ScenarioFileErrors, AMisspeltKeyIsRefusedNotIgnored) {
    const std::string msg = error_of(R"({"name":"x","atacks":[]})");
    EXPECT_TRUE(contains(msg, "atacks"));
    EXPECT_TRUE(contains(msg, "unknown key"));
    EXPECT_TRUE(contains(msg, "attacks"));  // the allowed list is shown
    EXPECT_TRUE(contains(error_of(R"({"name":"x","defence":{"authenticat":true}})"), "defence.authenticat"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"flood","start_s":1,"end_s":2,"frames":5}]})"), "attacks[0].frames"));
}

TEST(ScenarioFileErrors, WrongTypesAndRanges) {
    EXPECT_TRUE(contains(error_of(R"({"name":"x","defence":{"authenticate":"yes"}})"), "defence.authenticate"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":{}})"), "attacks: must be an array"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[5]})"), "attacks[0]: must be an object"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[{"start_s":1}]})"), "type"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[{"type":"smurf"}]})"), "unknown attack type"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[{"type":"flood","start_s":-1,"end_s":2}]})"),
                         "out of range"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[{"type":"flood","start_s":2,"end_s":2}]})"),
                         "before"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"flood","start_s":1,"end_s":2,"frames_per_step":0}]})"), "frames_per_step"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"flood","start_s":1,"end_s":2,"frames_per_step":2.5}]})"), "whole number"));
}

TEST(ScenarioFileErrors, FrameProblems) {
    const auto frame = [](const std::string& f) {
        return R"({"name":"x","attacks":[{"type":"injection","start_s":0,"end_s":1,"frame":)" + f + "}]}";
    };
    EXPECT_TRUE(contains(error_of(frame(R"({"signal":"ENGINE_STATUS","speed_kph":401})")), "speed_kph"));
    EXPECT_TRUE(contains(error_of(frame(R"({"signal":"BRAKE_STATUS","pressure_bar":201})")), "pressure_bar"));
    EXPECT_TRUE(contains(error_of(frame(R"({"signal":"STEERING_STATUS","angle_deg":-271})")), "angle_deg"));
    EXPECT_TRUE(contains(error_of(frame(R"({"signal":"ENGINE_STATUS","angle_deg":1})")), "unknown key"));
    EXPECT_TRUE(contains(error_of(frame(R"({"signal":"CLUTCH_STATUS"})")), "unknown signal"));
    EXPECT_TRUE(contains(error_of(frame(R"({"rpm":1})")), "signal"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"id":"0x7A0","data":"ABC"}})")), "odd number"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"id":"0x7A0","data":"0102030405060708FF"}})")), "at most 8"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"id":"0x7A0","data":"ZZ"}})")), "hex digit"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"id":"0x800","data":"00"}})")), "invalid ID"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"id":4096,"data":"00"}})")), "2047"));
    EXPECT_TRUE(contains(error_of(frame(R"({"raw":{"data":"00"}})")), "id"));
}

TEST(ScenarioFileErrors, AuthenticationOptions) {
    const auto inj = [](const std::string& extra) {
        return R"({"name":"x","attacks":[{"type":"injection","start_s":0,"end_s":1,
                 "frame":{"signal":"BRAKE_STATUS"},)" + extra + "}]}";
    };
    EXPECT_TRUE(contains(error_of(inj(R"("auth":"magic")")), "blind_mac"));
    EXPECT_TRUE(contains(error_of(inj(R"("auth":"stolen_key")")), "stolen_key_from"));
    EXPECT_TRUE(contains(error_of(inj(R"("auth":"none","stolen_key_from":"ENGINE_STATUS")")), "only valid"));
    EXPECT_EQ(error_of(inj(R"("auth":"stolen_key","stolen_key_from":"ENGINE_STATUS")")), "");
    EXPECT_EQ(error_of(inj(R"("auth":"stolen_key","stolen_key_from":272)")), "");  // 272 = 0x110
}

TEST(ScenarioFileErrors, ReplayAndInsiderOrdering) {
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"replay","id":"ENGINE_STATUS","record_s":[2,3],"replay_start_s":2.5}]})"), "before the recording ends"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"replay","id":"ENGINE_STATUS","record_s":[3,2],"replay_start_s":6}]})"), "start must be before end"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","attacks":[
        {"type":"replay","id":"ENGINE_STATUS","record_s":[2],"replay_start_s":6}]})"), "[start, end]"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","insider_lie":
        {"speed_scale":0.5,"start_s":3,"full_s":2,"release_s":4,"end_s":5}})"), "start_s < full_s"));
    EXPECT_TRUE(contains(error_of(R"({"name":"x","insider_lie":
        {"speed_scale":3,"start_s":1,"full_s":2,"release_s":3,"end_s":4}})"), "speed_scale"));
}

TEST(ScenarioFileErrors, MalformedJsonStillThrowsAParseError) {
    EXPECT_THROW((void)parse_scenario("{\"name\": }"), json::ParseError);
}

// --------------------------------------------------------------- files

TEST(ScenarioFileLoad, ReadsAFileAndPrefixesErrorsWithItsPath) {
    const auto dir = std::filesystem::temp_directory_path();
    const auto good = dir / "securecan_scenario_ok.json";
    const auto bad = dir / "securecan_scenario_bad.json";
    { std::ofstream(good) << R"({"name": "from_file"})"; }
    { std::ofstream(bad) << "{\n  \"name\": \"x\",\n  \"attacks\": [ {\"type\": \"smurf\"} ]\n}"; }

    EXPECT_EQ(load_scenario_file(good.string()).scenario.name, "from_file");
    try {
        (void)load_scenario_file(bad.string());
        ADD_FAILURE() << "expected a ScenarioError";
    } catch (const ScenarioError& e) {
        EXPECT_TRUE(contains(e.what(), "securecan_scenario_bad.json"));
        EXPECT_TRUE(contains(e.what(), "attacks[0].type"));
    }
    { std::ofstream(bad) << "{\n\n  oops}"; }
    try {
        (void)load_scenario_file(bad.string());
        ADD_FAILURE() << "expected a ScenarioError";
    } catch (const ScenarioError& e) {
        EXPECT_TRUE(contains(e.what(), "line 3"));  // the JSON position survives the wrapping
    }
    std::filesystem::remove(good);
    std::filesystem::remove(bad);
}

TEST(ScenarioFileLoad, MissingFileThrows) {
    EXPECT_THROW((void)load_scenario_file("/no/such/dir/scenario.json"), std::runtime_error);
}
