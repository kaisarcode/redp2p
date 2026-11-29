# CMakeLists.txt
# Summary: Cross-platform build for redp2p with source dependencies.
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

set(KC_SOURCES
    src/libredp2p.c
    src/index.c
    src/pow.c
    src/enrollment.c
    src/channel.c
    src/bridge.c)

add_library(redp2p SHARED ${KC_SOURCES})
target_include_directories(redp2p PRIVATE src ${KC_DEP_INCLUDES})
target_link_libraries(redp2p PRIVATE ${KC_DEP_LIBS} ${KC_SYSTEM_LIBS})
target_compile_definitions(redp2p PRIVATE
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})

add_executable(redp2p-cli src/redp2p.c)
set_target_properties(redp2p-cli PROPERTIES OUTPUT_NAME redp2p)
target_include_directories(redp2p-cli PRIVATE src ${KC_DEP_INCLUDES})
target_link_libraries(redp2p-cli PRIVATE redp2p ${KC_DEP_LIBS} ${KC_SYSTEM_LIBS})
target_compile_definitions(redp2p-cli PRIVATE
    KC_REDP2P_VERSION="${KC_VERSION}" ${KC_DEFINITIONS})

if(KC_SHARED_FLAGS)
    set_target_properties(redp2p PROPERTIES
        LINK_FLAGS "${KC_SHARED_FLAGS}")
endif()
