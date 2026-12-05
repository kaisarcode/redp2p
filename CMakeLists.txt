# CMakeLists.txt
# Summary: Cross-platform build for redp2p with self-contained artifacts.
#
# Author:  KaisarCode
# Website: https://kaisarcode.com
# License: https://www.gnu.org/licenses/lgpl-3.0.html

cmake_minimum_required(VERSION 3.14)
project(redp2p C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/manifest.json" KC_VERSION_LINE
    REGEX "^[ \t]*\"version\"[ \t]*:")
string(REGEX REPLACE
    ".*\"version\"[ \t]*:[ \t]*\"([^\"]+)\".*" "\\1"
    KC_VERSION "${KC_VERSION_LINE}")
if(NOT KC_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$")
    message(FATAL_ERROR "Invalid semantic version in manifest.json")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/manifest.json")

if(NOT KC_TARGET)
    message(FATAL_ERROR "KC_TARGET is required")
endif()
set(KC_OUTPUT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/bin/${KC_TARGET}")
file(MAKE_DIRECTORY "${KC_OUTPUT_DIR}")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${KC_OUTPUT_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${KC_OUTPUT_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${KC_OUTPUT_DIR}")

include("${CMAKE_CURRENT_SOURCE_DIR}/.build/dependencies.cmake")
set(KC_DEP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.build/deps/${KC_TARGET}")
set(KC_DEPS "")
foreach(id IN LISTS DEP_IDS)
    string(REGEX REPLACE "^lib" "" dep "${id}")
    list(APPEND KC_DEPS "${dep}")
endforeach()
set(KC_DEP_LIBS "")
set(KC_DEP_INCLUDES "")
foreach(dep IN LISTS KC_DEPS)
    set(dir "${CMAKE_CURRENT_SOURCE_DIR}/${DEP_PATH_lib${dep}}")
    if(NOT EXISTS "${dir}/src/lib${dep}.h")
        message(FATAL_ERROR "Missing dependency: ${dir}")
    endif()
    list(APPEND KC_DEP_INCLUDES "${dir}/src")
    list(APPEND KC_DEP_LIBS "${KC_DEP_DIR}/lib${dep}.a")
endforeach()

find_program(KC_HOST_AR NAMES ar PATHS /usr/bin /bin NO_DEFAULT_PATH)
if(NOT KC_HOST_AR)
    find_program(KC_HOST_AR NAMES ar)
endif()
if(NOT KC_HOST_AR)
    message(FATAL_ERROR "Missing host ar")
endif()

separate_arguments(KC_LINK_FLAGS NATIVE_COMMAND "${KC_SHARED_FLAGS}")
if(WIN32)
    set(KC_LINK_FLAGS "")
endif()
separate_arguments(KC_SYSTEM_LIBS NATIVE_COMMAND "${KC_SYSTEM_LIBS}")

set(KC_SOURCES src/libredp2p.c src/registration.c src/protocol.c
    src/listener.c src/websocket.c src/watch-client.c src/control.c src/index.c src/index-client.c src/publication.c
    src/rendezvous.c src/transport.c src/candidate.c src/session.c
    src/enrollment.c src/record.c src/route.c src/connection.c src/rate.c
    src/entropy.c src/byte-queue.c src/stream.c src/wake.c src/runtime.c
    src/libredp2p-js.c src/store.c
    src/ownership.c src/management.c)

set(KC_CORE_LIB "${CMAKE_CURRENT_BINARY_DIR}/libredp2p-core.a")
set(KC_STATIC_LIB "${KC_OUTPUT_DIR}/libredp2p.a")

set(KC_MERGE_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/merge_archives.cmake")
file(WRITE "${KC_MERGE_SCRIPT}" [=[
# merge_archives.cmake
# Summary: Build one self-contained archive from static libraries.
#
# Author:  KaisarCode
# Website: https://kaisarcode.com
# License: https://www.gnu.org/licenses/lgpl-3.0.html

if(NOT CMAKE_AR OR NOT HOST_AR OR NOT OUTPUT OR NOT LIBS)
    message(FATAL_ERROR "CMAKE_AR, HOST_AR, OUTPUT and LIBS are required")
endif()

set(KC_OBJECTS "")
set(KC_INDEX 0)

foreach(archive IN LISTS LIBS)
    if(NOT EXISTS "${archive}")
        message(FATAL_ERROR "Missing archive: ${archive}")
    endif()

    execute_process(
        COMMAND "${HOST_AR}" t "${archive}"
        RESULT_VARIABLE KC_RESULT
        OUTPUT_VARIABLE KC_MEMBERS
        ERROR_VARIABLE KC_ERROR
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT KC_RESULT EQUAL 0)
        message(FATAL_ERROR "Cannot list ${archive}: ${KC_ERROR}")
    endif()

    string(REPLACE "\n" ";" KC_MEMBERS "${KC_MEMBERS}")
    set(KC_STAGE "${CMAKE_CURRENT_BINARY_DIR}/merge/${KC_INDEX}")
    file(MAKE_DIRECTORY "${KC_STAGE}")

    set(KC_UNIQUE "")
    set(KC_COUNTS "")
    foreach(member IN LISTS KC_MEMBERS)
        if(member STREQUAL "" OR member MATCHES "^(//|/SYM64/|__\\.SYMDEF.*)$")
            continue()
        endif()
        list(FIND KC_UNIQUE "${member}" position)
        if(position EQUAL -1)
            list(APPEND KC_UNIQUE "${member}")
            list(APPEND KC_COUNTS 1)
        else()
            list(GET KC_COUNTS ${position} count)
            math(EXPR count "${count} + 1")
            list(REMOVE_AT KC_COUNTS ${position})
            list(INSERT KC_COUNTS ${position} ${count})
        endif()
    endforeach()

    list(LENGTH KC_UNIQUE length)
    if(length GREATER 0)
        math(EXPR length "${length} - 1")
        foreach(i RANGE 0 ${length})
            list(GET KC_UNIQUE ${i} member)
            list(GET KC_COUNTS ${i} count)
            get_filename_component(name "${member}" NAME)
            foreach(instance RANGE 1 ${count})
                execute_process(
                    COMMAND "${HOST_AR}" xN ${instance} "${archive}" "${member}"
                    WORKING_DIRECTORY "${KC_STAGE}"
                    RESULT_VARIABLE KC_RESULT
                    ERROR_VARIABLE KC_ERROR)
                if(NOT KC_RESULT EQUAL 0)
                    message(FATAL_ERROR
                        "Cannot extract ${member} from ${archive}: ${KC_ERROR}")
                endif()
                set(extracted "${KC_STAGE}/${member}")
                if(count EQUAL 1)
                    set(object "${KC_STAGE}/${KC_INDEX}_${name}")
                else()
                    set(object "${KC_STAGE}/${KC_INDEX}_${instance}_${name}")
                endif()
                file(RENAME "${extracted}" "${object}")
                list(APPEND KC_OBJECTS "${object}")
            endforeach()
        endforeach()
    endif()

    math(EXPR KC_INDEX "${KC_INDEX} + 1")
endforeach()

file(REMOVE "${OUTPUT}")
execute_process(
    COMMAND "${CMAKE_AR}" qc "${OUTPUT}" ${KC_OBJECTS}
    RESULT_VARIABLE KC_RESULT
    ERROR_VARIABLE KC_ERROR)
if(NOT KC_RESULT EQUAL 0)
    message(FATAL_ERROR "Cannot create ${OUTPUT}: ${KC_ERROR}")
endif()

execute_process(
    COMMAND "${CMAKE_AR}" s "${OUTPUT}"
    RESULT_VARIABLE KC_RESULT
    ERROR_VARIABLE KC_ERROR)
if(NOT KC_RESULT EQUAL 0)
    message(FATAL_ERROR "Cannot index ${OUTPUT}: ${KC_ERROR}")
endif()
]=])

add_library(redp2p STATIC ${KC_SOURCES})
set_target_properties(redp2p PROPERTIES
    OUTPUT_NAME "redp2p-core"
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
target_include_directories(redp2p PRIVATE src ${KC_DEP_INCLUDES} "${DEP_PATH_libtls}/lib/mbedtls/include")
target_compile_definitions(redp2p PRIVATE
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})
add_custom_command(
    OUTPUT "${KC_STATIC_LIB}"
    COMMAND "${CMAKE_COMMAND}"
        "-DCMAKE_AR=${CMAKE_AR}"
        "-DHOST_AR=${KC_HOST_AR}"
        "-DOUTPUT=${KC_STATIC_LIB}"
        "-DLIBS=${KC_CORE_LIB};${KC_DEP_LIBS}"
        -P "${KC_MERGE_SCRIPT}"
    DEPENDS redp2p ${KC_DEP_LIBS} "${KC_MERGE_SCRIPT}"
    COMMENT "Merging libredp2p.a"
    VERBATIM)
add_custom_target(redp2p_static DEPENDS "${KC_STATIC_LIB}")

add_library(redp2p_shared SHARED ${KC_SOURCES})
set_target_properties(redp2p_shared PROPERTIES
    OUTPUT_NAME "redp2p" C_VISIBILITY_PRESET hidden)
target_include_directories(redp2p_shared PRIVATE src ${KC_DEP_INCLUDES} "${DEP_PATH_libtls}/lib/mbedtls/include")
target_compile_definitions(redp2p_shared PRIVATE KC_REDP2P_SHARED
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})
target_link_options(redp2p_shared PRIVATE ${KC_LINK_FLAGS})
if(APPLE)
    target_link_options(redp2p_shared PRIVATE "-Wl,-exported_symbol,_kc_redp2p_*")
elseif(UNIX)
    target_link_options(redp2p_shared PRIVATE "-Wl,--exclude-libs,ALL")
endif()
target_link_libraries(redp2p_shared PRIVATE ${KC_DEP_LIBS} ${KC_SYSTEM_LIBS})

add_executable(redp2p-cli src/redp2p.c)
set_target_properties(redp2p-cli PROPERTIES OUTPUT_NAME redp2p)
target_include_directories(redp2p-cli PRIVATE src ${KC_DEP_INCLUDES})
add_dependencies(redp2p-cli redp2p_static)
target_link_libraries(redp2p-cli PRIVATE "${KC_STATIC_LIB}" ${KC_SYSTEM_LIBS})
target_compile_definitions(redp2p-cli PRIVATE
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})
