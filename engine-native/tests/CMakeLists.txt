cmake_minimum_required(VERSION 3.16)
project(jiter_ttl65_tests LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(test_ttl65
    test_ttl65.cpp
    ../c/src/jiter_ttl65.c
)

target_include_directories(test_ttl65 PRIVATE
    ../c/include
)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(test_ttl65 PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME ttl65_read_only_inspector COMMAND test_ttl65)
