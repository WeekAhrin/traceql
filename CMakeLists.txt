cmake_minimum_required(VERSION 3.20)
project(TraceQL VERSION 1.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Modular domain options (CPU-only builds download zero GPU deps)
option(TRACEQL_ENABLE_GPU "Enable GPU shader analyzer module (SPIR-V/GLSL/HLSL/MSL/WGSL/bgfx)" ON)
option(TRACEQL_FETCH_GPU_DEPS "Fetch optional GPU analysis deps (SPIRV-Reflect, SPIRV-Cross) via FetchContent" OFF)
option(TRACEQL_FETCH_LIEF "Fetch LIEF (ELF/PE/Mach-O parser/patcher) for TraceQL Artifact SDK via FetchContent" OFF)
if(TRACEQL_FETCH_LIEF)
    include(FetchContent)
    FetchContent_Declare(
        LIEF
        GIT_REPOSITORY https://github.com/lief-project/LIEF.git
        GIT_TAG 0.16.4
        GIT_SHALLOW TRUE
    )
    set(LIEF_PYTHON_API OFF CACHE BOOL "" FORCE)
    set(LIEF_TESTS OFF CACHE BOOL "" FORCE)
    set(LIEF_EXAMPLES OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(LIEF)
    add_compile_definitions(TRACEQL_HAS_LIEF=1)
    message(STATUS "TraceQL: Artifact SDK backed by LIEF (ELF/PE/Mach-O)")
endif()
option(TRACEQL_FETCH_SPIRV_TOOLS "Fetch optional KhronosGroup/SPIRV-Tools via FetchContent (heavy)" OFF)
option(TRACEQL_ENABLE_CODEGEN "Enable post-codegen objdump/llvm-mca/Zydis/Capstone analyzer module" ON)
option(TRACEQL_FETCH_CODEGEN_DEPS "Fetch optional codegen disassemblers (Zydis, Capstone) via FetchContent" OFF)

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
    traceql_base/rule_registry_matching.cpp
    traceql_base/traceql_config.cpp
    traceql_base/traceql_config_targets.cpp
)
target_include_directories(TraceQLPlatform PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_definitions(TraceQLPlatform PUBLIC
    TRACEQL_DEFAULT_RULES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/datasets/rules"
)
target_link_libraries(TraceQLPlatform PUBLIC nlohmann_json ${CMAKE_DL_LIBS})

add_library(TraceQLSymbols STATIC
    traceql_base/binary_format_parsers.cpp
    traceql_base/binary_symbol_parser.cpp
    traceql_base/remote_symbol_resolver.cpp
)
target_include_directories(TraceQLSymbols PUBLIC ${TRACEQL_INCLUDE_DIRS})

# 2. Analysis (Behavior, DatasetLoader, Entropy, Lock, Taint, PointsTo, PerfAnalyzer)
set(TRACEQL_ANALYSIS_SOURCES
    traceql_analysis/abi_diff.cpp
    traceql_analysis/behavior_classifier.cpp
    traceql_analysis/behavior_classifier_helpers.cpp
    traceql_analysis/behavior_classifier_patterns.cpp
    traceql_analysis/dataset_eql_helpers.cpp
    traceql_analysis/dataset_loader.cpp
    traceql_analysis/dataset_matching_helpers.cpp
    traceql_analysis/dataset_parsers.cpp
    traceql_analysis/entropy_analyzer.cpp
    traceql_analysis/lock_analyzer.cpp
    traceql_analysis/perf_analyzer.cpp
    traceql_analysis/perf_profiles.cpp
    traceql_analysis/perf_reporters.cpp
    traceql_analysis/points_to.cpp
    traceql_analysis/taint_tracker.cpp
    traceql_base/aho_corasick.cpp
    traceql_base/fixpoint_solver.cpp
    traceql_base/suppression.cpp
)
set(TRACEQL_HAS_GPU_ANALYZER_VAL 0)
set(TRACEQL_HAS_SPIRV_REFLECT_VAL 0)
set(TRACEQL_HAS_SPIRV_CROSS_VAL 0)
set(TRACEQL_HAS_SPIRV_TOOLS_VAL 0)
set(TRACEQL_HAS_CODEGEN_ANALYZER_VAL 0)
set(TRACEQL_HAS_ZYDIS_VAL 0)
set(TRACEQL_HAS_CAPSTONE_VAL 0)
set(TRACEQL_EXTRA_ANALYSIS_INCLUDES "")
set(TRACEQL_EXTRA_ANALYSIS_LIBS "")

if(TRACEQL_ENABLE_GPU)
    list(APPEND TRACEQL_ANALYSIS_SOURCES
        traceql_shader/shader_analyzer.cpp
        traceql_shader/spirv_analyzer.cpp
        traceql_shader/shader_source_analyzer.cpp
    )
    set(TRACEQL_HAS_GPU_ANALYZER_VAL 1)

    # Optional KhronosGroup/SPIRV-Reflect (local vendored copy or FetchContent when TRACEQL_FETCH_GPU_DEPS=ON)
    set(TRACEQL_SPIRV_REFLECT_DIR "")
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SPIRV-Reflect/spirv_reflect.c")
        set(TRACEQL_SPIRV_REFLECT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SPIRV-Reflect")
    elseif(TRACEQL_FETCH_GPU_DEPS)
        include(FetchContent)
        FetchContent_Declare(
            spirv_reflect
            GIT_REPOSITORY https://github.com/KhronosGroup/SPIRV-Reflect.git
            GIT_TAG main
            GIT_SHALLOW TRUE
        )
        FetchContent_GetProperties(spirv_reflect)
        if(NOT spirv_reflect_POPULATED)
            FetchContent_Populate(spirv_reflect)
        endif()
        if(EXISTS "${spirv_reflect_SOURCE_DIR}/spirv_reflect.c")
            set(TRACEQL_SPIRV_REFLECT_DIR "${spirv_reflect_SOURCE_DIR}")
        endif()
    endif()

    if(TRACEQL_SPIRV_REFLECT_DIR)
        add_library(traceql_spirv_reflect STATIC "${TRACEQL_SPIRV_REFLECT_DIR}/spirv_reflect.c")
        target_include_directories(traceql_spirv_reflect PUBLIC "${TRACEQL_SPIRV_REFLECT_DIR}")
        list(APPEND TRACEQL_EXTRA_ANALYSIS_INCLUDES "${TRACEQL_SPIRV_REFLECT_DIR}")
        list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS traceql_spirv_reflect)
        set(TRACEQL_HAS_SPIRV_REFLECT_VAL 1)
        message(STATUS "TraceQL: SPIRV-Reflect enabled from ${TRACEQL_SPIRV_REFLECT_DIR}")
    else()
        message(STATUS "TraceQL: GPU shader analyzer enabled (built-in SPIR-V parser; pass -DTRACEQL_FETCH_GPU_DEPS=ON for SPIRV-Reflect/SPIRV-Cross)")
    endif()

    # Optional KhronosGroup/SPIRV-Cross
    set(TRACEQL_SPIRV_CROSS_DIR "")
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SPIRV-Cross/CMakeLists.txt")
        set(TRACEQL_SPIRV_CROSS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/SPIRV-Cross")
    elseif(TRACEQL_FETCH_GPU_DEPS)
        include(FetchContent)
        set(SPIRV_CROSS_CLI OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_GLSL ON CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_HLSL ON CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_MSL ON CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_CPP OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_REFLECT ON CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_C_API OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_SKIP_INSTALL ON CACHE BOOL "" FORCE)
        FetchContent_Declare(
            spirv_cross
            GIT_REPOSITORY https://github.com/KhronosGroup/SPIRV-Cross.git
            GIT_TAG main
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(spirv_cross)
        if(TARGET spirv-cross-core)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS spirv-cross-core spirv-cross-glsl spirv-cross-msl spirv-cross-hlsl)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_INCLUDES "${spirv_cross_SOURCE_DIR}")
            set(TRACEQL_HAS_SPIRV_CROSS_VAL 1)
            message(STATUS "TraceQL: SPIRV-Cross enabled via FetchContent")
        endif()
    endif()
    if(TRACEQL_SPIRV_CROSS_DIR AND NOT TARGET spirv-cross-core)
        set(SPIRV_CROSS_CLI OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
        set(SPIRV_CROSS_SKIP_INSTALL ON CACHE BOOL "" FORCE)
        add_subdirectory("${TRACEQL_SPIRV_CROSS_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/spirv_cross_build")
        list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS spirv-cross-core spirv-cross-glsl spirv-cross-msl spirv-cross-hlsl)
        list(APPEND TRACEQL_EXTRA_ANALYSIS_INCLUDES "${TRACEQL_SPIRV_CROSS_DIR}")
        set(TRACEQL_HAS_SPIRV_CROSS_VAL 1)
        message(STATUS "TraceQL: SPIRV-Cross enabled from ${TRACEQL_SPIRV_CROSS_DIR}")
    endif()

    # Optional KhronosGroup/SPIRV-Tools (heavy; off unless explicitly requested)
    if(TRACEQL_FETCH_SPIRV_TOOLS)
        include(FetchContent)
        set(SPIRV_SKIP_TESTS ON CACHE BOOL "" FORCE)
        set(SPIRV_SKIP_EXECUTABLES ON CACHE BOOL "" FORCE)
        FetchContent_Declare(
            spirv_tools
            GIT_REPOSITORY https://github.com/KhronosGroup/SPIRV-Tools.git
            GIT_TAG main
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(spirv_tools)
        if(TARGET SPIRV-Tools-static)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS SPIRV-Tools-static)
            set(TRACEQL_HAS_SPIRV_TOOLS_VAL 1)
            message(STATUS "TraceQL: SPIRV-Tools enabled via FetchContent")
        endif()
    endif()
else()
    message(STATUS "TraceQL: GPU shader analyzer disabled (CPU-only build)")
endif()

if(TRACEQL_ENABLE_CODEGEN)
    list(APPEND TRACEQL_ANALYSIS_SOURCES
        traceql_codegen/codegen_analyzer.cpp
        traceql_codegen/codegen_decoders.cpp
        traceql_codegen/codegen_deps.cpp
        traceql_codegen/codegen_helpers.cpp
    )
    list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS TraceQLSymbols)
    set(TRACEQL_HAS_CODEGEN_ANALYZER_VAL 1)
    if(TRACEQL_FETCH_CODEGEN_DEPS)
        include(FetchContent)
        # Zydis (x86/x86-64 decoder)
        set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            Zydis
            GIT_REPOSITORY https://github.com/zyantific/zydis.git
            GIT_TAG master
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(Zydis)
        if(TARGET Zydis)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS Zydis)
            set(TRACEQL_HAS_ZYDIS_VAL 1)
            message(STATUS "TraceQL: Zydis x86-64 decoder enabled via FetchContent")
        endif()

        # Capstone (ARM64/multi-arch decoder)
        set(CAPSTONE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_INSTALL OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
        set(CAPSTONE_ARM64_SUPPORT ON CACHE BOOL "" FORCE)
        set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE" CACHE FILEPATH "" FORCE)
        FetchContent_Declare(
            capstone
            GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
            GIT_TAG 5.0.5
            GIT_SHALLOW TRUE
        )
        FetchContent_GetProperties(capstone)
        if(NOT capstone_POPULATED)
            FetchContent_Populate(capstone)
            file(READ "${capstone_SOURCE_DIR}/CMakeLists.txt" _cap_cmake)
            string(REPLACE "include(CPackConfig.txt)" "# disabled for TraceQL subbuild" _cap_cmake "${_cap_cmake}")
            file(WRITE "${capstone_SOURCE_DIR}/CMakeLists.txt" "${_cap_cmake}")
            add_subdirectory("${capstone_SOURCE_DIR}" "${capstone_BINARY_DIR}")
        endif()
        if(TARGET capstone)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_LIBS capstone)
            list(APPEND TRACEQL_EXTRA_ANALYSIS_INCLUDES "${capstone_SOURCE_DIR}/include")
            set(TRACEQL_HAS_CAPSTONE_VAL 1)
            message(STATUS "TraceQL: Capstone ARM64 decoder enabled via FetchContent")
        endif()
    endif()
    message(STATUS "TraceQL: Post-codegen analyzer enabled (llvm-objdump/objdump/llvm-mca)")
else()
    message(STATUS "TraceQL: Post-codegen analyzer disabled")
endif()

add_library(TraceQLAnalysis STATIC ${TRACEQL_ANALYSIS_SOURCES})
target_include_directories(TraceQLAnalysis PUBLIC ${TRACEQL_INCLUDE_DIRS} ${TRACEQL_EXTRA_ANALYSIS_INCLUDES})
target_compile_definitions(TraceQLAnalysis PUBLIC
    TRACEQL_HAS_GPU_ANALYZER=${TRACEQL_HAS_GPU_ANALYZER_VAL}
    TRACEQL_HAS_SPIRV_REFLECT=${TRACEQL_HAS_SPIRV_REFLECT_VAL}
    TRACEQL_HAS_SPIRV_CROSS=${TRACEQL_HAS_SPIRV_CROSS_VAL}
    TRACEQL_HAS_SPIRV_TOOLS=${TRACEQL_HAS_SPIRV_TOOLS_VAL}
    TRACEQL_HAS_CODEGEN_ANALYZER=${TRACEQL_HAS_CODEGEN_ANALYZER_VAL}
    TRACEQL_HAS_ZYDIS=${TRACEQL_HAS_ZYDIS_VAL}
    TRACEQL_HAS_CAPSTONE=${TRACEQL_HAS_CAPSTONE_VAL}
)
target_link_libraries(TraceQLAnalysis PUBLIC
    TraceQLPlatform
    nlohmann_json
    concurrentqueue
    yaml-cpp::yaml-cpp
    ${TRACEQL_EXTRA_ANALYSIS_LIBS}
)

# 3. Patterns & Cross-TU Aggregator
add_library(TraceQLPatterns STATIC
    traceql_patterns/behavior_rule_calls.cpp
    traceql_patterns/behavior_rule_emitter.cpp
    traceql_patterns/behavior_rule_formats.cpp
    traceql_patterns/behavior_rule_helpers.cpp
    traceql_patterns/call_pattern.cpp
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
    traceql_patterns/project_aggregator_audit.cpp
    traceql_patterns/project_aggregator_export.cpp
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

# 4b. Compile-Time Interposition & Link Verification Kit
set(TRACEQL_INTERPOSE_SOURCES
    traceql_interpose/interpose_config.cpp
)
if(TRACEQL_ENABLE_CODEGEN)
    list(APPEND TRACEQL_INTERPOSE_SOURCES traceql_interpose/interpose_verifier.cpp)
endif()
add_library(TraceQLInterpose STATIC ${TRACEQL_INTERPOSE_SOURCES})
target_include_directories(TraceQLInterpose PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(TraceQLInterpose PUBLIC
    TraceQLAnalysis
    TraceQLPlatform
    nlohmann_json
)

# 4c. Modular freestanding CRT/math/syscall/C++ providers (one module per domain/OS)
set(_tq_prov_flags -ffreestanding -fno-builtin -fno-stack-protector -O3)

add_library(TraceQLProvidersBase STATIC
    traceql_interpose/providers/base/stack_scrub.c
    traceql_interpose/providers/base/crt_start_linux.c
)
target_include_directories(TraceQLProvidersBase PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersBase PRIVATE ${_tq_prov_flags})

add_library(TraceQLProvidersMem STATIC
    traceql_interpose/providers/mem/memset.c
    traceql_interpose/providers/mem/memcpy.c
    traceql_interpose/providers/mem/memcmp.c
)
target_include_directories(TraceQLProvidersMem PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersMem PRIVATE ${_tq_prov_flags})

add_library(TraceQLProvidersStr STATIC
    traceql_interpose/providers/str/strlen.c
    traceql_interpose/providers/str/strcmp.c
)
target_include_directories(TraceQLProvidersStr PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersStr PRIVATE ${_tq_prov_flags})

add_library(TraceQLProvidersMath STATIC
    traceql_interpose/providers/math/fmod.c
    traceql_interpose/providers/math/rounding.c
    traceql_interpose/providers/math/sqrt.c
    traceql_interpose/providers/math/trig.c
    traceql_interpose/providers/math/exp_log.c
)
target_include_directories(TraceQLProvidersMath PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersMath PRIVATE ${_tq_prov_flags})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(TraceQLProvidersOs STATIC
        traceql_interpose/providers/os/linux/io.c
        traceql_interpose/providers/os/linux/proc.c
        traceql_interpose/providers/os/linux/random.c
        traceql_interpose/providers/os/linux/time.c
        traceql_interpose/providers/os/linux/mmap.c
    )
elseif(WIN32)
    add_library(TraceQLProvidersOs STATIC
        traceql_interpose/providers/os/windows/peb_debug.c
    )
else()
    add_library(TraceQLProvidersOs INTERFACE)
endif()
if(NOT TARGET TraceQLProvidersOs OR CMAKE_SYSTEM_NAME STREQUAL "Linux" OR WIN32)
    target_include_directories(TraceQLProvidersOs PUBLIC ${TRACEQL_INCLUDE_DIRS})
    target_compile_options(TraceQLProvidersOs PRIVATE ${_tq_prov_flags})
    target_link_libraries(TraceQLProvidersOs PUBLIC TraceQLProvidersBase)
endif()

add_library(TraceQLProvidersCxx STATIC
    traceql_interpose/providers/cxx/throw_stubs.cpp
    traceql_interpose/providers/cxx/unwind_stub.cpp
    traceql_interpose/providers/cxx/guards.cpp
    traceql_interpose/providers/cxx/chrono_linux.cpp
    traceql_interpose/providers/cxx/alloc_mmap.cpp
)
target_include_directories(TraceQLProvidersCxx PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersCxx PRIVATE ${_tq_prov_flags} -fno-exceptions -fno-rtti)
target_link_libraries(TraceQLProvidersCxx PUBLIC TraceQLProvidersOs)

# Optional lazy dynamic-library loader for OpenGL/GLX/EGL/X11/Wayland/xkbcommon.
# Kept separate from freestanding `TraceQLProviders` so zero-DT_NEEDED targets stay clean.
add_library(TraceQLProvidersGfx STATIC
    traceql_interpose/providers/gfx/dl_loader.c
)
target_include_directories(TraceQLProvidersGfx PUBLIC ${TRACEQL_INCLUDE_DIRS})
target_compile_options(TraceQLProvidersGfx PRIVATE -O3)
if(NOT WIN32)
    target_link_libraries(TraceQLProvidersGfx PUBLIC ${CMAKE_DL_LIBS})
endif()

add_library(TraceQLProviders INTERFACE)
target_link_libraries(TraceQLProviders INTERFACE
    TraceQLProvidersBase
    TraceQLProvidersMem
    TraceQLProvidersStr
    TraceQLProvidersMath
    TraceQLProvidersOs
    TraceQLProvidersCxx
)

add_library(TraceQLIR SHARED
    traceql_interpose/ir_interpose_pass.cpp
    traceql_ir/ir_abi_rules.cpp
    traceql_ir/ir_annotations.cpp
    traceql_ir/ir_init_order.cpp
    traceql_ir/ir_gpu_soc_rules.cpp
    traceql_ir/ir_helpers.cpp
    traceql_ir/ir_instrument.cpp
    traceql_ir/ir_microarch_rules.cpp
    traceql_ir/ir_pass.cpp
    traceql_ir/ir_perf_cache_rules.cpp
    traceql_ir/ir_crypto_rules.cpp
    traceql_ir/ir_security_rules.cpp
)
target_include_directories(TraceQLIR PUBLIC ${TRACEQL_INCLUDE_DIRS} ${TRACEQL_LLVM_INCLUDE_DIRS})
target_link_libraries(TraceQLIR PRIVATE
    TraceQLInterpose
    TraceQLPatterns
    TraceQLAnalysis
    TraceQLPlatform
    TraceQLIRCore
)
set_target_properties(TraceQLIR PROPERTIES PREFIX "")

# 5. Clang Plugin
add_library(TraceQL SHARED
    traceql_plugin/ast_diag_policy.cpp
    traceql_plugin/ast_expr_visitor.cpp
    traceql_plugin/ast_helpers.cpp
    traceql_plugin/ast_obfuscation_helpers.cpp
    traceql_plugin/ast_perf_rules.cpp
    traceql_plugin/ast_security_helpers.cpp
    traceql_plugin/ast_shader_rules.cpp
    traceql_plugin/ast_stmt_visitor.cpp
    traceql_plugin/ast_taint_locks.cpp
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
    traceql_runtime/traceql_runtime_dump.cpp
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
    traceql_cli/cli_args.cpp
    traceql_cli/cli_baseline.cpp
    traceql_cli/cli_batch_runner.cpp
    traceql_cli/cli_runner.cpp
    traceql_cli/cli_rail.cpp
    traceql_cli/cli_init.cpp
    traceql_cli/cli_profile.cpp
    traceql_cli/depfile_parser.cpp
    traceql_cli/tu_cache.cpp
    traceql_cli/git_diff.cpp
    traceql_artifact/artifact_context.cpp
    traceql_artifact/artifact_builtins.cpp
    traceql_artifact/artifact_pipeline.cpp
)
target_include_directories(traceql PRIVATE ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(traceql PRIVATE
    TraceQLInterpose
    TraceQLAggregator
    TraceQLPatterns
    TraceQLAnalysis
    TraceQLPlatform
    pthread
    ${CMAKE_DL_LIBS}
)

# 7. Tests
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../forma/third_party/googletest/CMakeLists.txt")
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../forma/third_party/googletest googletest)
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../googletest/CMakeLists.txt")
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../googletest googletest)
else()
    find_package(GTest REQUIRED)
endif()

add_executable(test_traceql
    traceql_tests/test_aggregator_and_taint.cpp
    traceql_tests/test_artifact_pipeline.cpp
    traceql_tests/test_behavior_classifier.cpp
    traceql_tests/test_binary_and_entropy.cpp
    traceql_tests/test_config_and_registry.cpp
    traceql_tests/test_datasets_and_rules.cpp
    traceql_tests/test_interpose.cpp
    traceql_tests/test_ir_and_core.cpp
    traceql_tests/test_shader_codegen_profile.cpp
    traceql_artifact/artifact_context.cpp
    traceql_artifact/artifact_builtins.cpp
    traceql_artifact/artifact_pipeline.cpp
    traceql_cli/cli_args.cpp
    traceql_cli/cli_profile.cpp
)
target_include_directories(test_traceql PRIVATE ${TRACEQL_INCLUDE_DIRS})
target_link_libraries(test_traceql PRIVATE
    TraceQLInterpose
    TraceQLPlatform
    TraceQLSymbols
    TraceQLAnalysis
    TraceQLPatterns
    TraceQLAggregator
    TraceQLIRCore
    TraceQLProvidersMem
    TraceQLProvidersStr
    TraceQLProvidersMath
    TraceQLProvidersBase
    TraceQLProvidersGfx
    GTest::gtest_main
    GTest::gmock
    ${CMAKE_DL_LIBS}
)

add_test(NAME TraceQLTests COMMAND test_traceql)
