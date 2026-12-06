cmake_minimum_required(VERSION 3.16)
project(atecc608_sim VERSION 1.0.0 LANGUAGES C CXX)

add_library(atecc608_sim STATIC
    src/atecc608_sim.cpp
    src/sha256.c
    src/uECC.c
)
add_library(atecc608_sim::atecc608_sim ALIAS atecc608_sim)
target_include_directories(atecc608_sim PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(atecc608_sim PUBLIC cxx_std_11 PRIVATE c_std_99)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    add_executable(atecc608_demo examples/host/sign_and_verify.cpp)
    target_link_libraries(atecc608_demo PRIVATE atecc608_sim::atecc608_sim)

    option(BUILD_TESTING "Build simulator tests (requires OpenSSL)" OFF)
    include(CTest)
    if(BUILD_TESTING)
        find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
        add_executable(atecc608_selftest tests/selftest.cpp)
        target_link_libraries(atecc608_selftest PRIVATE atecc608_sim::atecc608_sim OpenSSL::Crypto)
        add_test(NAME atecc608_selftest COMMAND atecc608_selftest)
    endif()
endif()
