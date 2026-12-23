cmake_minimum_required(VERSION 3.21)
project(CGuard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_package(Python3 REQUIRED COMPONENTS Interpreter Development.Embed)
find_package(SEAL 4.3 CONFIG REQUIRED)
find_package(Threads REQUIRED)

execute_process(
    COMMAND "${Python3_EXECUTABLE}" -c "import numpy"
    RESULT_VARIABLE numpy_import
)
if(NOT numpy_import EQUAL 0)
    message(FATAL_ERROR "Install NumPy for ${Python3_EXECUTABLE} before configuring CGuard.")
endif()

option(CGUARD_AVX2 "Enable AVX2 optimizations (requires an AVX2 CPU)" ON)

if(WIN32)
    execute_process(
        COMMAND "${Python3_EXECUTABLE}" -c "import sys; print(sys.base_prefix)"
        OUTPUT_VARIABLE cguard_python_home
        OUTPUT_STRIP_TRAILING_WHITESPACE
        COMMAND_ERROR_IS_FATAL ANY
    )
    file(TO_CMAKE_PATH "${cguard_python_home}" cguard_python_home)
endif()

add_library(cguard_paillier STATIC common/paillier_my.cpp)
target_include_directories(cguard_paillier PUBLIC common)
target_link_libraries(cguard_paillier PUBLIC OpenSSL::Crypto)

add_executable(cguard_kpir
    CGuard_OPRF/CGuard_OPRF.cpp
    CGuard_OPRF/CGuard_OPRF_test.cpp
    CGuard_OPRF/sortPIR_ZipPIR.cpp
    CGuard_OPRF/ZipPIR.cpp
)
target_compile_definitions(cguard_kpir PRIVATE CGUARD_OPRF_STANDALONE_MAIN)
target_link_libraries(cguard_kpir PRIVATE cguard_paillier)

add_executable(cguard_poly
    CGuard_POLY/CGuard_POLY.cpp
    CGuard_POLY/CGuard_POLY_test.cpp
    CGuard_POLY/CGuard_POLY_t8.cpp
    CGuard_POLY/CGuard_POLY_t16.cpp
    CGuard_POLY/ZipPIR257.cpp
)
target_compile_definitions(cguard_poly PRIVATE CGUARD_POLY_STANDALONE_MAIN)
target_link_libraries(cguard_poly PRIVATE cguard_paillier)

add_executable(cguard_ams
    CGuard_AMS/CGuard_AMS.cpp
    CGuard_AMS/CGuard_AMS_test.cpp
    CGuard_AMS/CGuard_AMS_t8.cpp
    CGuard_AMS/CGuard_AMS_t16.cpp
)
target_compile_definitions(cguard_ams PRIVATE CGUARD_AMS_STANDALONE_MAIN)
target_link_libraries(cguard_ams PRIVATE OpenSSL::Crypto SEAL::seal)

foreach(target IN ITEMS cguard_kpir cguard_poly cguard_ams)
    target_include_directories(${target} PRIVATE common)
    target_link_libraries(${target} PRIVATE Python3::Python Threads::Threads)
    if(CGUARD_AVX2)
        if(MSVC)
            target_compile_options(${target} PRIVATE /arch:AVX2)
        else()
            target_compile_options(${target} PRIVATE -mavx2)
        endif()
    endif()
endforeach()

if(WIN32)
    function(cguard_configure_python target prefix)
        target_compile_definitions(${target} PRIVATE
            ${prefix}_PYTHON_HOME="${cguard_python_home}"
            ${prefix}_PYTHON_SITE_PACKAGES="${Python3_SITELIB}"
        )
    endfunction()
    cguard_configure_python(cguard_kpir ZIPPIR)
    cguard_configure_python(cguard_poly ZIPPIR257)
    cguard_configure_python(cguard_ams CGUARD_AMS)
endif()

add_executable(cguard_poly_update CGuard_POLY/CGuard_POLY_update_bench.cpp)
target_link_libraries(cguard_poly_update PRIVATE cguard_paillier Threads::Threads)

include(CTest)
if(BUILD_TESTING)
    add_test(NAME kpir COMMAND cguard_kpir --quick)
    add_test(NAME poly COMMAND cguard_poly --quick)
    add_test(NAME ams COMMAND cguard_ams --quick)
    add_test(NAME poly_update COMMAND cguard_poly_update --quick)
    set_tests_properties(poly PROPERTIES FIXTURES_SETUP poly_cache)
    set_tests_properties(poly_update PROPERTIES FIXTURES_REQUIRED poly_cache)
endif()
