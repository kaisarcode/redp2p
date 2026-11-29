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

set(KC_DEP_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/lib/kaisarcode")
set(KC_DEP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.build/deps/${KC_TARGET}")
set(KC_DEPS b64 http kv netl pact pow rstrm stun tls)
set(KC_DEP_LIBS "")
set(KC_DEP_INCLUDES "")
foreach(dep IN LISTS KC_DEPS)
    set(dir "${KC_DEP_ROOT}/lib${dep}.c")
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

set(KC_SOURCES src/libredp2p.c src/registration.c)

set(KC_CORE_LIB "${CMAKE_CURRENT_BINARY_DIR}/libredp2p-core.a")
set(KC_STATIC_LIB "${KC_OUTPUT_DIR}/libredp2p.a")

add_library(redp2p STATIC ${KC_SOURCES})
set_target_properties(redp2p PROPERTIES
    OUTPUT_NAME "redp2p-core"
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
target_include_directories(redp2p PRIVATE src ${KC_DEP_INCLUDES})
target_compile_definitions(redp2p PRIVATE
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})
add_custom_command(
    OUTPUT "${KC_STATIC_LIB}"
    COMMAND "${CMAKE_COMMAND}"
        "-DCMAKE_AR=${CMAKE_AR}"
        "-DHOST_AR=${KC_HOST_AR}"
        "-DOUTPUT=${KC_STATIC_LIB}"
        "-DLIBS=${KC_CORE_LIB};${KC_DEP_LIBS}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/merge_archives.cmake"
    DEPENDS redp2p ${KC_DEP_LIBS}
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/merge_archives.cmake"
    COMMENT "Merging libredp2p.a"
    VERBATIM)
add_custom_target(redp2p_static DEPENDS "${KC_STATIC_LIB}")

add_library(redp2p_shared SHARED ${KC_SOURCES})
set_target_properties(redp2p_shared PROPERTIES
    OUTPUT_NAME "redp2p" C_VISIBILITY_PRESET hidden)
target_include_directories(redp2p_shared PRIVATE src ${KC_DEP_INCLUDES})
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
