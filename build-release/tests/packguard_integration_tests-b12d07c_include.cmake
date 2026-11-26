if(EXISTS "/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests")
  if(NOT EXISTS "/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests-b12d07c_tests.cmake" OR
     NOT "/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests-b12d07c_tests.cmake" IS_NEWER_THAN "/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests" OR
     NOT "/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests-b12d07c_tests.cmake" IS_NEWER_THAN "${CMAKE_CURRENT_LIST_FILE}")
    include("/usr/lib64/cmake/Catch2/CatchAddTests.cmake")
    catch_discover_tests_impl(
      TEST_EXECUTABLE [==[/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests]==]
      TEST_EXECUTOR [==[]==]
      TEST_WORKING_DIR [==[/home/Cypher/Documentos/packguard/build-release/tests]==]
      TEST_SPEC [==[]==]
      TEST_EXTRA_ARGS [==[]==]
      TEST_PROPERTIES [==[ENVIRONMENT;NO_COLOR=1;TIMEOUT;300;SKIP_RETURN_CODE;4;SKIP_RETURN_CODE;4]==]
      TEST_PREFIX [==['integration.']==]
      TEST_SUFFIX [==['']==]
      TEST_LIST [==[packguard_integration_tests_TESTS]==]
      TEST_REPORTER [==[]==]
      TEST_OUTPUT_DIR [==[]==]
      TEST_OUTPUT_PREFIX [==[]==]
      TEST_OUTPUT_SUFFIX [==[]==]
      CTEST_FILE [==[/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests-b12d07c_tests.cmake]==]
      TEST_DL_PATHS [==[]==]
      TEST_DL_FRAMEWORK_PATHS [==[]==]
      ADD_TAGS_AS_LABELS [==[FALSE]==]
    )
  endif()
  include("/home/Cypher/Documentos/packguard/build-release/tests/packguard_integration_tests-b12d07c_tests.cmake")
else()
  add_test(packguard_integration_tests_NOT_BUILT packguard_integration_tests_NOT_BUILT)
endif()
