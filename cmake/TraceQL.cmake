# TraceQL.cmake — Incremental Build-Time & CTest Integration
#
# Usage:
#   list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/traceql/cmake")
#   include(TraceQL)
#
#   traceql_attach(my_app
#     SHADERS "${CMAKE_CURRENT_SOURCE_DIR}/shaders"
#     CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
#     BASELINE "${CMAKE_CURRENT_SOURCE_DIR}/.traceql/baseline.json"
#     REPORT "${CMAKE_BINARY_DIR}/traceql/my_app.json"
#     ENABLE_IR
#     ENABLE_AST
#     POST_BUILD
#     PROFILE_RUN
#     PROFILE_MODE auto
#     PROFILE_TIMEOUT 15
#     CTEST
#   )
#
#   traceql_attach_gtest(my_unit_tests
#     CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
#     FILTER "*Hot*:*Bench*"
#     # VERBOSE
#   )

include_guard(GLOBAL)

option(TRACEQL_AUTO_ANALYZE "Enable automatic TraceQL build-time/CTest analysis" ON)
option(TRACEQL_WERROR "Treat TraceQL warnings as errors in attached targets" OFF)
option(TRACEQL_CPU_ONLY "Run only CPU domain rules in attached TraceQL targets" OFF)
option(TRACEQL_GPU_ONLY "Run only GPU/CPU-GPU domain rules in attached TraceQL targets" OFF)
set(TRACEQL_FAIL_ON "off" CACHE STRING "TraceQL exit-code threshold: off, error, warn, or info")
set(TRACEQL_BUILD_DIR "" CACHE PATH "Path to TraceQL build directory (containing traceql binary and plugins)")

function(_traceql_locate_tool OUT_BIN)
    if(TARGET traceql)
        set(${OUT_BIN} "$<TARGET_FILE:traceql>" PARENT_SCOPE)
        return()
    endif()
    set(_hints "")
    if(TRACEQL_BUILD_DIR)
        list(APPEND _hints "${TRACEQL_BUILD_DIR}")
    endif()
    find_program(_tq_cli NAMES traceql HINTS ${_hints})
    set(${OUT_BIN} "${_tq_cli}" PARENT_SCOPE)
endfunction()

function(_traceql_locate_ir_plugin OUT_PLUGIN)
    if(TARGET TraceQLIR)
        set(${OUT_PLUGIN} "$<TARGET_FILE:TraceQLIR>" PARENT_SCOPE)
        return()
    endif()
    set(_hints "")
    if(TRACEQL_BUILD_DIR)
        list(APPEND _hints "${TRACEQL_BUILD_DIR}")
    endif()
    find_file(_tq_ir_so NAMES TraceQLIR.so TraceQLIR.dylib TraceQLIR.dll HINTS ${_hints})
    set(${OUT_PLUGIN} "${_tq_ir_so}" PARENT_SCOPE)
endfunction()

function(_traceql_locate_ast_plugin OUT_PLUGIN)
    if(TARGET TraceQL)
        set(${OUT_PLUGIN} "$<TARGET_FILE:TraceQL>" PARENT_SCOPE)
        return()
    endif()
    set(_hints "")
    if(TRACEQL_BUILD_DIR)
        list(APPEND _hints "${TRACEQL_BUILD_DIR}")
    endif()
    find_file(_tq_ast_so NAMES TraceQL.so TraceQL.dylib TraceQL.dll HINTS ${_hints})
    set(${OUT_PLUGIN} "${_tq_ast_so}" PARENT_SCOPE)
endfunction()

function(_traceql_common_flags OUT_FLAGS CONFIG_PATH BASELINE_PATH REPORT_PATH)
    set(_flags "")
    if(CONFIG_PATH)
        list(APPEND _flags "--config" "${CONFIG_PATH}")
    endif()
    if(BASELINE_PATH AND EXISTS "${BASELINE_PATH}")
        list(APPEND _flags "--baseline=${BASELINE_PATH}")
    endif()
    if(REPORT_PATH)
        list(APPEND _flags "--emit-report=${REPORT_PATH}")
    endif()
    if(TRACEQL_WERROR)
        list(APPEND _flags "-Werror")
    endif()
    if(TRACEQL_CPU_ONLY)
        list(APPEND _flags "--cpu-only")
    elseif(TRACEQL_GPU_ONLY)
        list(APPEND _flags "--gpu-only")
    endif()
    if(TRACEQL_FAIL_ON)
        list(APPEND _flags "--fail-on=${TRACEQL_FAIL_ON}")
    endif()
    set(${OUT_FLAGS} "${_flags}" PARENT_SCOPE)
endfunction()

# Collect and link dedicated TraceQL interposition provider sources (e.g. `traceql_providers/*.cpp`)
# into a separate library target so provider code stays isolated from main project sources.
function(traceql_attach_providers TARGET_NAME)
    if(NOT TARGET "${TARGET_NAME}")
        message(WARNING "traceql_attach_providers: target '${TARGET_NAME}' does not exist")
        return()
    endif()
    set(_multi_value DIRS SOURCES)
    cmake_parse_arguments(TQP "" "" "${_multi_value}" ${ARGN})
    set(_prov_files ${TQP_SOURCES})
    foreach(_pdir IN LISTS TQP_DIRS)
        if(IS_DIRECTORY "${_pdir}")
            file(GLOB_RECURSE _found CONFIGURE_DEPENDS "${_pdir}/*.c" "${_pdir}/*.cc" "${_pdir}/*.cpp")
            list(APPEND _prov_files ${_found})
        endif()
    endforeach()
    if(NOT _prov_files)
        message(STATUS "TraceQL: traceql_attach_providers found no sources for '${TARGET_NAME}'")
        return()
    endif()
    set(_prov_target "${TARGET_NAME}_traceql_providers")
    add_library("${_prov_target}" OBJECT ${_prov_files})
    target_include_directories("${_prov_target}" PRIVATE "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/..")
    target_link_libraries("${TARGET_NAME}" PRIVATE "$<TARGET_OBJECTS:${_prov_target}>")
    message(STATUS "TraceQL: linked providers (${_prov_target}) into '${TARGET_NAME}'")
endfunction()

# Attach incremental IR/AST passes, shader stamp target, post-build binary analysis, and/or CTest checks.
function(traceql_attach TARGET_NAME)
    if(NOT TRACEQL_AUTO_ANALYZE)
        return()
    endif()
    if(NOT TARGET "${TARGET_NAME}")
        message(WARNING "traceql_attach: target '${TARGET_NAME}' does not exist")
        return()
    endif()

    set(_options ENABLE_IR ENABLE_AST POST_BUILD CTEST PROFILE_RUN VERBOSE WERROR_DEPS FREESTANDING_CHECK)
    set(_one_value CONFIG BASELINE REPORT HOT_FILTER PROFILE_ARGS PROFILE_MODE PROFILE_TIMEOUT)
    set(_multi_value SHADERS EXTRA_ARGS)
    cmake_parse_arguments(TQ "${_options}" "${_one_value}" "${_multi_value}" ${ARGN})

    if(NOT TQ_ENABLE_IR AND NOT TQ_ENABLE_AST AND NOT TQ_POST_BUILD AND NOT TQ_CTEST AND NOT TQ_SHADERS AND NOT TQ_PROFILE_RUN)
        set(TQ_POST_BUILD ON)
    endif()

    _traceql_locate_tool(_tq_bin)
    _traceql_common_flags(_tq_flags "${TQ_CONFIG}" "${TQ_BASELINE}" "${TQ_REPORT}")
    list(APPEND _tq_flags "--project-name" "${TARGET_NAME}")
    list(APPEND _tq_flags "$<$<BOOL:$<CONFIG>>:--build-profile;$<CONFIG>>")
    if(NOT TQ_VERBOSE)
        list(APPEND _tq_flags "--compact")
    endif()
    if(TQ_EXTRA_ARGS)
        list(APPEND _tq_flags ${TQ_EXTRA_ARGS})
    endif()

    # 1. Per-TU incremental LLVM IR pass.
    if(TQ_ENABLE_IR)
        _traceql_locate_ir_plugin(_tq_ir_so)
        if(_tq_ir_so AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options("${TARGET_NAME}" PRIVATE "-fpass-plugin=${_tq_ir_so}")
            if(TQ_CONFIG)
                target_compile_options("${TARGET_NAME}" PRIVATE "-mllvm" "-traceql-config=${TQ_CONFIG}")
            endif()
            message(STATUS "TraceQL: IR pass attached to '${TARGET_NAME}'")
        elseif(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            message(STATUS "TraceQL: ENABLE_IR skipped for '${TARGET_NAME}' (requires Clang; compiler is ${CMAKE_CXX_COMPILER_ID})")
        else()
            message(STATUS "TraceQL: ENABLE_IR skipped for '${TARGET_NAME}' (TraceQLIR.so not found; set TRACEQL_BUILD_DIR)")
        endif()
    endif()

    # 1b. Per-TU incremental Clang AST plugin.
    if(TQ_ENABLE_AST)
        _traceql_locate_ast_plugin(_tq_ast_so)
        if(_tq_ast_so AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options("${TARGET_NAME}" PRIVATE
                "-fplugin=${_tq_ast_so}"
                "SHELL:-Xclang -add-plugin -Xclang traceql"
            )
            if(TQ_WERROR_DEPS)
                target_compile_options("${TARGET_NAME}" PRIVATE
                    "SHELL:-Xclang -plugin-arg-traceql -Xclang --Werror=deps/external"
                )
            endif()
            message(STATUS "TraceQL: AST plugin attached to '${TARGET_NAME}'")
        elseif(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            message(STATUS "TraceQL: ENABLE_AST skipped for '${TARGET_NAME}' (requires Clang; compiler is ${CMAKE_CXX_COMPILER_ID})")
        else()
            message(STATUS "TraceQL: ENABLE_AST skipped for '${TARGET_NAME}' (TraceQL.so not found; set TRACEQL_BUILD_DIR)")
        endif()
    endif()

    # 2. Incremental shader analysis via stamp file.
    if(TQ_SHADERS AND _tq_bin)
        set(_shader_inputs "")
        foreach(_sdir IN LISTS TQ_SHADERS)
            if(IS_DIRECTORY "${_sdir}")
                file(GLOB_RECURSE _sfiles CONFIGURE_DEPENDS
                    "${_sdir}/*.sc" "${_sdir}/*.spv" "${_sdir}/*.glsl"
                    "${_sdir}/*.vert" "${_sdir}/*.frag" "${_sdir}/*.comp"
                    "${_sdir}/*.hlsl" "${_sdir}/*.metal" "${_sdir}/*.msl"
                    "${_sdir}/*.wgsl" "${_sdir}/*.bin"
                )
                list(APPEND _shader_inputs ${_sfiles})
            elseif(EXISTS "${_sdir}")
                list(APPEND _shader_inputs "${_sdir}")
            endif()
        endforeach()

        if(_shader_inputs)
            set(_stamp "${CMAKE_CURRENT_BINARY_DIR}/traceql/${TARGET_NAME}.shaders.stamp")
            set(_shader_args ${_tq_flags})
            foreach(_sdir IN LISTS TQ_SHADERS)
                list(APPEND _shader_args "--analyze-shaders" "${_sdir}")
            endforeach()
            add_custom_command(
                OUTPUT "${_stamp}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/traceql"
                COMMAND "${_tq_bin}" ${_shader_args}
                COMMAND "${CMAKE_COMMAND}" -E touch "${_stamp}"
                DEPENDS ${_shader_inputs}
                COMMENT "[TraceQL] Analyzing shaders for ${TARGET_NAME}"
                VERBATIM
            )
            add_custom_target("${TARGET_NAME}_traceql_shaders" DEPENDS "${_stamp}")
            add_dependencies("${TARGET_NAME}" "${TARGET_NAME}_traceql_shaders")
        endif()
    endif()

    # 3. Post-build machine-code analysis (optionally running & profiling the binary).
    if((TQ_POST_BUILD OR TQ_PROFILE_RUN) AND _tq_bin)
        get_target_property(_t_type "${TARGET_NAME}" TYPE)
        if(_t_type STREQUAL "EXECUTABLE" OR _t_type STREQUAL "SHARED_LIBRARY" OR _t_type STREQUAL "MODULE_LIBRARY")
            set(_pb_args ${_tq_flags})
            if(TQ_PROFILE_RUN AND _t_type STREQUAL "EXECUTABLE")
                list(APPEND _pb_args "--run-and-profile" "$<TARGET_FILE:${TARGET_NAME}>")
                if(TQ_PROFILE_MODE)
                    list(APPEND _pb_args "--profile-mode" "${TQ_PROFILE_MODE}")
                endif()
                if(TQ_PROFILE_ARGS)
                    list(APPEND _pb_args "--profile-args" "${TQ_PROFILE_ARGS}")
                endif()
                if(TQ_PROFILE_TIMEOUT)
                    list(APPEND _pb_args "--profile-timeout" "${TQ_PROFILE_TIMEOUT}")
                else()
                    list(APPEND _pb_args "--profile-timeout" "15")
                endif()
            else()
                list(APPEND _pb_args "--analyze-binary" "$<TARGET_FILE:${TARGET_NAME}>")
            endif()
            if(EXISTS "${CMAKE_SOURCE_DIR}/.traceql.json")
                file(READ "${CMAKE_SOURCE_DIR}/.traceql.json" _tq_cfg_text)
                if(_tq_cfg_text MATCHES "\"artifact\"[ \t\r\n]*:")
                    list(APPEND _pb_args "--run-artifact-pipeline" "$<TARGET_FILE:${TARGET_NAME}>")
                endif()
            endif()
            list(APPEND _pb_args "--project-build-dir" "${CMAKE_BINARY_DIR}")
            if(TQ_FREESTANDING_CHECK)
                list(APPEND _pb_args "--freestanding-check")
            endif()
            if(EXISTS "${CMAKE_BINARY_DIR}/compile_commands.json")
                list(APPEND _pb_args "--compile-commands" "${CMAKE_BINARY_DIR}/compile_commands.json")
            endif()
            add_custom_command(TARGET "${TARGET_NAME}" POST_BUILD
                COMMAND "${_tq_bin}" ${_pb_args}
                COMMENT "[TraceQL] Post-build binary analysis: ${TARGET_NAME}"
                VERBATIM
            )
        endif()
    endif()

    # 4. CTest integration.
    if(TQ_CTEST AND _tq_bin)
        get_target_property(_t_type "${TARGET_NAME}" TYPE)
        if(_t_type STREQUAL "EXECUTABLE" OR _t_type STREQUAL "SHARED_LIBRARY" OR _t_type STREQUAL "MODULE_LIBRARY")
            add_test(
                NAME "TraceQL.${TARGET_NAME}.Binary"
                COMMAND "${_tq_bin}" ${_tq_flags} --analyze-binary "$<TARGET_FILE:${TARGET_NAME}>"
            )
        endif()
        if(TQ_SHADERS)
            set(_ctest_shader_args ${_tq_flags})
            foreach(_sdir IN LISTS TQ_SHADERS)
                list(APPEND _ctest_shader_args "--analyze-shaders" "${_sdir}")
            endforeach()
            add_test(
                NAME "TraceQL.${TARGET_NAME}.Shaders"
                COMMAND "${_tq_bin}" ${_ctest_shader_args}
            )
        endif()
    endif()
endfunction()

# Attach TraceQL profiling & static binary checks directly to a GoogleTest executable.
# GoogleTest runs to natural completion (no artificial timeout needed); CTest governs test timeouts.
function(traceql_attach_gtest TARGET_NAME)
    if(NOT TRACEQL_AUTO_ANALYZE)
        return()
    endif()
    if(NOT TARGET "${TARGET_NAME}")
        message(WARNING "traceql_attach_gtest: target '${TARGET_NAME}' does not exist")
        return()
    endif()

    set(_options ENABLE_IR ENABLE_AST VERBOSE)
    set(_one_value CONFIG BASELINE REPORT FILTER)
    set(_multi_value EXTRA_ARGS)
    cmake_parse_arguments(TQ "${_options}" "${_one_value}" "${_multi_value}" ${ARGN})

    if(TARGET TraceQLRuntime)
        target_link_libraries("${TARGET_NAME}" PRIVATE TraceQLRuntime)
    endif()

    _traceql_locate_tool(_tq_bin)
    _traceql_common_flags(_tq_flags "${TQ_CONFIG}" "${TQ_BASELINE}" "${TQ_REPORT}")
    list(APPEND _tq_flags "--project-name" "${TARGET_NAME}")
    list(APPEND _tq_flags "$<$<BOOL:$<CONFIG>>:--build-profile;$<CONFIG>>")
    if(NOT TQ_VERBOSE)
        list(APPEND _tq_flags "--compact")
    endif()
    if(TQ_EXTRA_ARGS)
        list(APPEND _tq_flags ${TQ_EXTRA_ARGS})
    endif()

    if(TQ_ENABLE_IR)
        _traceql_locate_ir_plugin(_tq_ir_so)
        if(_tq_ir_so AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options("${TARGET_NAME}" PRIVATE "-fpass-plugin=${_tq_ir_so}")
            if(TQ_CONFIG)
                target_compile_options("${TARGET_NAME}" PRIVATE "-mllvm" "-traceql-config=${TQ_CONFIG}")
            endif()
        endif()
    endif()

    if(TQ_ENABLE_AST)
        _traceql_locate_ast_plugin(_tq_ast_so)
        if(_tq_ast_so AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_compile_options("${TARGET_NAME}" PRIVATE
                "-fplugin=${_tq_ast_so}"
                "SHELL:-Xclang -add-plugin -Xclang traceql"
            )
            if(TQ_WERROR_DEPS)
                target_compile_options("${TARGET_NAME}" PRIVATE
                    "SHELL:-Xclang -plugin-arg-traceql -Xclang --Werror=deps/external"
                )
            endif()
        endif()
    endif()

    if(_tq_bin)
        set(_gtest_args ${_tq_flags} "--run-and-profile" "$<TARGET_FILE:${TARGET_NAME}>" "--profile-mode" "auto")
        if(TQ_FILTER)
            list(APPEND _gtest_args "--profile-args" "--gtest_filter=${TQ_FILTER}")
        endif()
        add_test(
            NAME "TraceQL.${TARGET_NAME}.GTestProfile"
            COMMAND "${_tq_bin}" ${_gtest_args}
        )
    endif()
endfunction()
