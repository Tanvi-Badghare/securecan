
include(GoogleTest)

# --------------------------------------------------
# GoogleTest
# --------------------------------------------------

# Use an installed copy if available.
find_package(GTest QUIET)

# Otherwise, fetch a pinned version.
if(NOT GTest_FOUND)
    include(FetchContent)

    if(POLICY CMP0135)
        cmake_policy(SET CMP0135 NEW)
    endif()

    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )

    FetchContent_MakeAvailable(googletest)
endif()

# Ensure that the expected GoogleTest target exists.
if(NOT TARGET GTest::gtest_main)
    message(FATAL_ERROR
        "GoogleTest was not found and GTest::gtest_main is unavailable."
    )
endif()

# --------------------------------------------------
# Test helper
# --------------------------------------------------

function(securecan_add_test_suite name label)
    add_executable(${name} ${ARGN})

    target_link_libraries(${name}
        PRIVATE
            securecan::core
            securecan_warnings
            GTest::gtest_main
    )

    gtest_discover_tests(${name}
        DISCOVERY_TIMEOUT 60
        PROPERTIES
            LABELS "${label}"
            TIMEOUT 60
    )
endfunction()

# --------------------------------------------------
# Unit tests
# --------------------------------------------------

securecan_add_test_suite(securecan_unit_tests unit
    unit/test_message.cpp
    unit/test_bus.cpp
    unit/test_codec.cpp
    unit/test_ecu.cpp
    unit/test_table_source.cpp
    unit/test_json_logger.cpp
)

# --------------------------------------------------
# Integration tests
# --------------------------------------------------

# --------------------------------------------------
# Integration tests
# --------------------------------------------------

securecan_add_test_suite(securecan_integration_tests integration
    integration/test_vehicle_scenario.cpp
    integration/test_detection_scenarios.cpp
)

# Add future test files here only after they exist.
# unit/test_detector.cpp
# unit/test_authenticator.cpp
# unit/test_replay_guard.cpp
# integration/test_attack_scenarios.cpp