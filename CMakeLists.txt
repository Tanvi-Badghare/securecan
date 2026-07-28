cmake_minimum_required(VERSION 3.16)
project(securecan LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

add_executable(securecan
    src/main.cpp
    src/ecu/EngineECU.cpp
    src/ecu/BrakeECU.cpp
)

target_include_directories(securecan PRIVATE include)
target_link_libraries(securecan PRIVATE Threads::Threads)