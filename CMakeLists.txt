cmake_minimum_required(VERSION 3.20)
project(TraceQL VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

enable_testing()

# Third-party dependencies (autonomous inside third_party/)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(YAML_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(YAML_CPP_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(YAML_CPP_BUILD_CONTRIB OFF CACHE BOOL "" FORCE)
set(YAML_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/yaml-cpp)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(yaml-cpp PRIVATE -include cstdint)
endif()

add_library(nlohmann_json INTERFACE)
target_include_directories(nlohmann_json INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nlohmann/include)

add_library(concurrentqueue INTERFACE)
target_include_directories(concurrentqueue INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/concurrentqueue)

# Locate LLVM/Clang headers for TraceQLIR and TraceQL plugin targets
find_program(TRACEQL_LLVM_CONFIG NAMES llvm-config llvm-config-22 llvm-config-21 llvm-config-20 llvm-config-19 llvm-config-18)
set(TRACEQL_LLVM_INCLUDE_DIRS "")
if(TRACEQL_LLVM_CONFIG)
    execute_process(
        COMMAND ${TRACEQL_LLVM_CONFIG} --includedir
        OUTPUT_VARIABLE TRACEQL_LLVM_INCLUDEDIR
        OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    if(TRACEQL_LLVM_INCLUDEDIR)
        list(APPEND TRACEQL_LLVM_INCLUDE_DIRS "${TRACEQL_LLVM_INCLUDEDIR}")
    endif()
endif()

# Common include directories for TraceQL
set(TRACEQL_INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

# 1. Base / Platform / Symbols
add_library(TraceQLPlatform STATIC
    traceql_base/header_classifier.cpp
    traceql_base/rule_registry.cpp
    traceql_base/traceql_config.cpp
)
target_include_directories(TraceQLPlatform PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_definitions(TraceQLPlatform PUBLIC
    TRACEQL_DEFAULT_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/datasets/rules"
)
target_link_libraries(TraceQLPlatform PUBLIC nlohmann_json ${CMAKE_DL_LIBS})

add_library(TraceQLSymbols STATIC
    traceql_base/binary_symbol_parser.cpp
    traceql_base/remote_symbol_resolver.cpp
)
target_include_directories(TraceQLSymbols PUBLIC ${TRACEQL_INCLUDE_DIRS})

# 2. Analysis (Behavior, DatasetLoader, Entropy, Lock, Taint, PointsTo, PerfAnalyzer)
add_library(TraceQLAnalysis STATIC
    traceql_analysis/behavior_classifier.cpp
    traceql_analysis/dataset_loader.cpp
    traceql_analysis/entropy_analyzer.cpp
    traceql_analysis/lock_analyzer.cpp
    traceql_analysis/perf_analyzer.cpp
    traceql_analysis/points_to.cpp
    traceql_analysis/taint_tracker.cpp
    traceql_base/aho_corasick.cpp
    traceql_base/fixpoint_solver.cpp
)
target_include_directories(TraceQLAnalysis PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(TraceQLAnalysis PUBLIC
    TraceQLPlatform
    nlohmann_json
    concurrentqueue
    yaml-cpp::yaml-cpp
)

# 3. Patterns & Cross-TU Aggregator
add_library(TraceQLPatterns STATIC
    traceql_patterns/call_pattern.cpp
    traceql_patterns/behavior_rule_emitter.cpp
)
target_include_directories(TraceQLPatterns PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(TraceQLPatterns PUBLIC
    TraceQLPlatform
    TraceQLAnalysis
    nlohmann_json
    yaml-cpp::yaml-cpp
)

add_library(TraceQLAggregator STATIC
    traceql_patterns/project_aggregator.cpp
)
target_include_directories(TraceQLAggregator PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(TraceQLAggregator PUBLIC
    TraceQLPatterns
    TraceQLAnalysis
    TraceQLPlatform
    nlohmann_json
)

# 4. IR Core & Pass
add_library(TraceQLIRCore STATIC
    traceql_ir/ir_asm_classifier.cpp
)
target_include_directories(TraceQLIRCore PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_definitions(TraceQLIRCore PUBLIC
    TRACEQL_DEFAULT_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/datasets/rules"
)

add_library(TraceQLIR SHARED
    traceql_ir/ir_pass.cpp
)
target_include_directories(TraceQLIR PUBLIC ${TRACEQL_INCLUDE_DIRS} ${TRACEQL_LLVM_INCLUDE_DIRS})
target_link_libraries(TraceQLIR PRIVATE
    TraceQLPatterns
    TraceQLAnalysis
    TraceQLPlatform
    TraceQLIRCore
)
set_target_properties(TraceQLIR PROPERTIES PREFIX "")

# 5. Clang Plugin
add_library(TraceQL SHARED
    traceql_plugin/ast_visitor.cpp
    traceql_plugin/clang_plugin.cpp
)
target_include_directories(TraceQL PUBLIC ${TRACEQL_INCLUDE_DIRS} ${TRACEQL_LLVM_INCLUDE_DIRS})
target_link_libraries(TraceQL PRIVATE
    TraceQLPlatform
    TraceQLSymbols
    TraceQLAnalysis
    TraceQLPatterns
)
set_target_properties(TraceQL PROPERTIES PREFIX "")

# 6. Auto-Trace Zero-Alloc Runtime Bridge
add_library(TraceQLRuntime STATIC
    traceql_runtime/traceql_runtime.cpp
)
target_include_directories(TraceQLRuntime PUBLIC ${TRACEQL_INCLUDE_DIRS})

option(TRACEQL_ENABLE_TRACY "Enable Tracy client backend in TraceQLRuntime" OFF)
if(TRACEQL_ENABLE_TRACY AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/tracy/CMakeLists.txt")
    set(TRACY_ENABLE ON CACHE BOOL "" FORCE)
    set(TRACY_ON_DEMAND ON CACHE BOOL "" FORCE)
    add_subdirectory(third_party/tracy)
    target_link_libraries(TraceQLRuntime PUBLIC TracyClient)
    target_compile_definitions(TraceQLRuntime PUBLIC TRACY_ENABLE=1)
endif()

# 7. Native C++20 CLI (replaces Python ./traceql & traceql_merge)
add_executable(traceql
    traceql_cli/main.cpp
    traceql_cli/cli_runner.cpp
    traceql_cli/depfile_parser.cpp
    traceql_cli/tu_cache.cpp
    traceql_cli/git_diff.cpp
)
target_include_directories(traceql PRIVATE ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(traceql PRIVATE
    TraceQLAggregator
    TraceQLPatterns
    TraceQLAnalysis
    TraceQLPlatform
    pthread
)

# 7. Tests
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../forma/third_party/googletest/CMakeLists.txt")
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../forma/third_party/googletest googletest)
else()
    find_package(GTest REQUIRED)
endif()

add_executable(test_traceql
    traceql_tests/test_traceql.cpp
)
target_include_directories(test_traceql PRIVATE ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(test_traceql PRIVATE
    TraceQLPlatform
    TraceQLSymbols
    TraceQLAnalysis
    TraceQLPatterns
    TraceQLAggregator
    TraceQLIRCore
    GTest::gtest_main
    GTest::gmock
)

add_test(NAME TraceQLTests COMMAND test_traceql)
