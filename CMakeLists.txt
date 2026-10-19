cmake_minimum_required(VERSION 3.20)

project(SecureCAN
    VERSION 0.1.0
    DESCRIPTION "Simulated automotive ECU communication and security framework"
    LANGUAGES CXX
)

include(CTest)

# Use standard C++17.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# --------------------------------------------------
# Compiler warnings
# --------------------------------------------------

add_library(securecan_warnings INTERFACE)

if(MSVC)
    target_compile_options(securecan_warnings INTERFACE
        /W4
        /permissive-
    )
else()
    target_compile_options(securecan_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
    )
endif()

# --------------------------------------------------
# SecureCAN core library
# --------------------------------------------------

# Collect implementation files under src/ and all subdirectories.
# main.cpp is excluded because it belongs to the demo executable.
file(GLOB_RECURSE SECURECAN_CORE_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/**/*.cpp"
)

list(FILTER SECURECAN_CORE_SOURCES
    EXCLUDE REGEX "/main\\.cpp$"
)

if(NOT SECURECAN_CORE_SOURCES)
    message(FATAL_ERROR
        "No core .cpp files found under src/. "
        "Check your source directory and implementation files."
    )
endif()

add_library(securecan_core STATIC
    ${SECURECAN_CORE_SOURCES}
)

add_library(securecan::core ALIAS securecan_core)

target_include_directories(securecan_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_compile_features(securecan_core PUBLIC cxx_std_17)

target_link_libraries(securecan_core
    PUBLIC
        securecan_warnings
)

# Thread support for components that use std::thread or synchronization.
find_package(Threads REQUIRED)

target_link_libraries(securecan_core
    PUBLIC
        Threads::Threads
)

# --------------------------------------------------
# Optional demonstration executable
# --------------------------------------------------

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
    add_executable(securecan_demo
        src/main.cpp
    )

    target_link_libraries(securecan_demo
        PRIVATE
            securecan::core
            securecan_warnings
    )
endif()

# --------------------------------------------------
# Tests
# --------------------------------------------------

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()