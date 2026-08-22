set(SIPHON_TEST_WORKDIR ${PROJECT_BINARY_DIR})
file(COPY "${PROJECT_SOURCE_DIR}/test/fixtures" DESTINATION "${SIPHON_TEST_WORKDIR}/test")

add_executable(test_rarc test_rarc.c)
target_link_libraries(test_rarc PRIVATE siphon)
add_test(
    NAME    test_rarc
    COMMAND test_rarc
    WORKING_DIRECTORY ${SIPHON_TEST_WORKDIR}
)

add_executable(test_aes test_aes.c)
target_link_libraries(test_aes PRIVATE siphon)
target_include_directories(test_aes PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME test_aes COMMAND test_aes)

add_executable(test_lzma test_lzma.c)
target_link_libraries(test_lzma PRIVATE siphon)
target_include_directories(test_lzma PRIVATE ${PROJECT_SOURCE_DIR}/src/disc)
add_test(NAME test_lzma COMMAND test_lzma)

add_executable(test_disc_local test_disc_local.c)
target_link_libraries(test_disc_local PRIVATE siphon)
add_test(NAME test_disc_local COMMAND test_disc_local)
set_tests_properties(test_disc_local PROPERTIES SKIP_RETURN_CODE 77)

add_executable(test_utf8_paths test_utf8_paths.c)
target_include_directories(test_utf8_paths PRIVATE ${PROJECT_SOURCE_DIR}/src/dol)
target_link_libraries(test_utf8_paths PRIVATE siphon)
add_test(
    NAME test_utf8_paths_prepare
    COMMAND ${CMAKE_COMMAND} -E remove_directory siphon-utf8-test
)
add_test(
    NAME test_utf8_paths
    COMMAND test_utf8_paths
    WORKING_DIRECTORY ${SIPHON_TEST_WORKDIR}
)
add_test(
    NAME test_utf8_paths_cleanup
    COMMAND ${CMAKE_COMMAND} -E remove_directory siphon-utf8-test
)
set_tests_properties(test_utf8_paths_prepare test_utf8_paths_cleanup PROPERTIES
    WORKING_DIRECTORY ${SIPHON_TEST_WORKDIR}
)
set_tests_properties(test_utf8_paths_prepare PROPERTIES FIXTURES_SETUP siphon_utf8_paths)
set_tests_properties(test_utf8_paths PROPERTIES FIXTURES_REQUIRED siphon_utf8_paths)
set_tests_properties(test_utf8_paths_cleanup PROPERTIES FIXTURES_CLEANUP siphon_utf8_paths)

macro(add_disc_test name)
    add_executable(test_${name} test_${name}.c test_disc_common.c)
    target_link_libraries(test_${name} PRIVATE siphon)
    target_compile_definitions(test_${name} PRIVATE
        SIPHON_TEST_ROOT="${PROJECT_BINARY_DIR}")
    add_test(NAME test_${name} COMMAND test_${name})
endmacro()

add_disc_test(ciso_gc)
