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
