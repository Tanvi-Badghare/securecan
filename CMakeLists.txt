cmake_minimum_required(VERSION 3.20)

project(securecan
  VERSION 0.1.0
  DESCRIPTION "CAN-bus simulator with F1-style telemetry, attacks and defences"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Single-config generators (Make, Ninja) default to Release; Visual Studio ignores this.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(SECURECAN_BUILD_TESTS "Build the unit and integration tests" ON)
option(SECURECAN_WERROR      "Treat warnings in SecureCAN code as errors" OFF)
option(SECURECAN_SANITIZE    "Build with AddressSanitizer + UBSan (GCC/Clang only)" OFF)

find_package(Threads REQUIRED)

if(SECURECAN_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# Warnings apply to our targets only, never to GoogleTest. Library code uses `securecan_warnings`
# (fatal with SECURECAN_WERROR); test code uses the non-fatal copy, because it is compiled
# against third-party assertion macros whose warnings we do not control.
add_library(securecan_warnings INTERFACE)
add_library(securecan_warnings_nonfatal INTERFACE)
if(MSVC)
  target_compile_options(securecan_warnings INTERFACE /W4 /permissive-)
  target_compile_options(securecan_warnings_nonfatal INTERFACE /W4 /permissive-)
  if(SECURECAN_WERROR)
    target_compile_options(securecan_warnings INTERFACE /WX)
  endif()
else()
  target_compile_options(securecan_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
  target_compile_options(securecan_warnings_nonfatal INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
  if(SECURECAN_WERROR)
    target_compile_options(securecan_warnings INTERFACE -Werror)
  endif()
endif()

# ---------------------------------------------------------------- core library
# Add new .cpp files here as later milestones land (detection/, security/, attack/).
add_library(securecan_core STATIC
  src/bus/Bus.cpp
  src/bus/JsonLogger.cpp
  src/sim/TableSource.cpp
  src/sim/DemoScenario.cpp
  src/sim/TelemetryReplay.cpp
  src/ecu/ECU.cpp
  src/ecu/EngineECU.cpp
  src/ecu/BrakeECU.cpp
  src/ecu/SteeringECU.cpp
  src/detection/Alert.cpp
  src/detection/Detector.cpp
  src/detection/SignalRangeRule.cpp
  src/detection/CrossSignalRule.cpp
  src/security/Hmac.cpp
  src/security/KeyProvider.cpp
  src/security/SecureFrame.cpp
  src/security/ReplayGuard.cpp
  src/security/Authenticator.cpp
  src/security/SecureReceiver.cpp
  src/sim/BusLoadModel.cpp
  src/attack/AttackerNode.cpp
  src/attack/Injection.cpp
  src/attack/Replay.cpp
  src/attack/Flood.cpp
  src/attack/Scenario.cpp
  src/attack/ScenarioFile.cpp
  src/util/Json.cpp)
add_library(securecan::core ALIAS securecan_core)

target_compile_features(securecan_core PUBLIC cxx_std_17)
target_include_directories(securecan_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(securecan_core
  PUBLIC  Threads::Threads
  PRIVATE securecan_warnings)

# ------------------------------------------------------------------ executable
add_executable(securecan src/main.cpp)
target_link_libraries(securecan PRIVATE securecan::core securecan_warnings)

# `cmake --build build --target run_demo` writes results/run.jsonl
add_custom_target(run_demo
  COMMAND securecan --out ${CMAKE_CURRENT_SOURCE_DIR}/results/run.jsonl
  DEPENDS securecan
  COMMENT "Running the deterministic demo lap"
  VERBATIM)

# ----------------------------------------------------------------------- tests
if(SECURECAN_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)

  # Architecture rules (docs/architecture.md): who may include whom. Skipped without Python.
  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(Python3_Interpreter_FOUND)
    add_test(NAME layering
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_layering.py
              ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(layering PROPERTIES LABELS lint)
  else()
    message(STATUS "Python3 not found: the layering check will not be registered as a test")
  endif()
endif()
