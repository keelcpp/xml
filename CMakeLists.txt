cmake_minimum_required(VERSION 3.21)
project(keel_xml VERSION 1.0.0 LANGUAGES CXX)

option(KEEL_XML_NO_EXCEPTIONS_RTTI "Compile keel_xml without C++ exceptions and RTTI" OFF)
option(KEEL_XML_WARNINGS_AS_ERRORS "Treat compiler warnings as errors in keel_xml" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_XML_BUILD_TESTS "Build keel_xml unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt")
    find_package(keel 1.5.0 QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_XML_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        ae19d1df2e6d54af7fe0404ee469b5ac65815c60
    )
    FetchContent_MakeAvailable(keel)
endif()

add_library(keel_xml STATIC
    src/error.cpp
    src/reader.cpp
    src/document.cpp
    src/node.cpp
    src/writer.cpp
)
add_library(keel::xml ALIAS keel_xml)

target_link_libraries(keel_xml PUBLIC keel::keel)
target_compile_features(keel_xml PUBLIC cxx_std_20)
set_target_properties(keel_xml PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_xml PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(MSVC)
    if(KEEL_XML_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_xml PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_xml PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_XML_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_xml PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_XML_BUILD_TESTS)
    enable_testing()
endif()

keel_enforce_guidelines(keel_xml
    SCOPE ALL
    BAN_STL ON
    BAN_RAW_INTS ALL
    BAN_RAW_FLOATS ALL
    BAN_ARITHMETIC_STATIC_CAST ALL
    ALLOW_STDEXCEPT OFF
    HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
    STANDALONE_HEADERS ${KEEL_XML_BUILD_TESTS}
    TEST_NAME test_guidelines_headers
    WARNINGS ON
    WARNINGS_AS_ERRORS ${KEEL_XML_WARNINGS_AS_ERRORS}
)

include(CMakePackageConfigHelpers)
install(TARGETS keel_xml EXPORT keel_xmlTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_xmlTargets
    FILE keel_xmlTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_xml
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_xmlConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_xmlConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_xml
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_xmlConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_xmlConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_xmlConfigVersion.cmake"
    DESTINATION lib/cmake/keel_xml
)

if(KEEL_XML_BUILD_TESTS)
    add_executable(test_xml tests/test_xml.cpp)
    target_link_libraries(test_xml PRIVATE keel::xml)
    keel_enforce_guidelines(test_xml
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_XML_WARNINGS_AS_ERRORS}
    )
    add_test(NAME test_xml COMMAND test_xml)

    get_target_property(KEEL_CORE_INC_DIRS keel::keel INTERFACE_INCLUDE_DIRECTORIES)
    set(KEEL_CORE_INC_CLEAN "")
    foreach(IDIR IN LISTS KEEL_CORE_INC_DIRS)
        string(REGEX REPLACE "\\$<BUILD_INTERFACE:([^>]+)>" "\\1" IDIR_STRIPPED "${IDIR}")
        if(NOT IDIR_STRIPPED MATCHES "\\$<INSTALL_INTERFACE:" AND EXISTS "${IDIR_STRIPPED}")
            list(APPEND KEEL_CORE_INC_CLEAN "${IDIR_STRIPPED}")
        endif()
    endforeach()
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_CORE_INC_CLEAN}")
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(
            NAME test_verify_reference
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_reference.py"
                "$<TARGET_FILE:test_xml>"
        )
    endif()
endif()
