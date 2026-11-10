include(GoogleTest)

# Prefer an installed GoogleTest (vcpkg, apt, brew); otherwise download a pinned release.
find_package(GTest QUIET)
if(NOT GTest_FOUND)
  include(FetchContent)
  if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)  # use the archive's own timestamps
  endif()
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)  # required with MSVC
  FetchContent_Declare(googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz)
  FetchContent_MakeAvailable(googletest)
  if(NOT TARGET GTest::gtest_main)
    add_library(GTest::gtest_main ALIAS gtest_main)
  endif()
endif()

# securecan_add_test_suite(<target> <label> <sources...>)
function(securecan_add_test_suite name label)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE securecan::core securecan_warnings_nonfatal GTest::gtest_main)
  gtest_discover_tests(${name}
    DISCOVERY_TIMEOUT 60
    PROPERTIES LABELS ${label} TIMEOUT 60)
endfunction()

securecan_add_test_suite(securecan_unit_tests unit
  unit/test_message.cpp
  unit/test_bus.cpp
  unit/test_codec.cpp
  unit/test_ecu.cpp
  unit/test_table_source.cpp
  unit/test_json_logger.cpp
  unit/test_steering_ecu.cpp
  unit/test_telemetry_replay.cpp
  unit/test_detector.cpp
  unit/test_signal_range_rule.cpp
  unit/test_cross_signal_rule.cpp
  unit/test_hmac.cpp
  unit/test_key_provider.cpp
  unit/test_secure_frame.cpp
  unit/test_replay_guard.cpp
  unit/test_authenticator.cpp
  unit/test_secure_receiver.cpp
  unit/test_bus_load_model.cpp
  unit/test_ecu_security.cpp
  unit/test_attackers.cpp
  unit/test_json.cpp
  unit/test_scenario_file.cpp)

target_compile_definitions(securecan_unit_tests PRIVATE
  SECURECAN_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

securecan_add_test_suite(securecan_integration_tests integration
  integration/test_vehicle_scenario.cpp
  integration/test_detection_scenarios.cpp
  integration/test_attack_scenarios.cpp
  integration/test_scenario_files.cpp
  integration/test_run_trace.cpp)

# Later milestones (files are in your tree, not written yet):
#   integration/test_attack_scenarios.cpp

target_compile_definitions(securecan_integration_tests PRIVATE
  SECURECAN_EXAMPLES_DIR="${CMAKE_SOURCE_DIR}/examples")
