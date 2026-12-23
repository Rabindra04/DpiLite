cmake_minimum_required(VERSION 3.16)
project(dpilite VERSION 0.1 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
option(DPILITE_SANITIZE "Build with ASan + UBSan" OFF)
option(DPILITE_TSAN "Build with ThreadSanitizer" OFF)

add_library(dpilite STATIC
  src/pcap_reader.cpp
  src/packet.cpp
  src/tls.cpp
  src/http.cpp
  src/dns.cpp
  src/flow_table.cpp)
target_include_directories(dpilite PUBLIC include)
if(MSVC)
  target_compile_options(dpilite PUBLIC /W4)
else()
  target_compile_options(dpilite PUBLIC -Wall -Wextra -Wpedantic)
endif()

if(DPILITE_SANITIZE)
  target_compile_options(dpilite PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(dpilite PUBLIC -fsanitize=address,undefined)
endif()
if(DPILITE_TSAN)
  target_compile_options(dpilite PUBLIC -fsanitize=thread)
  target_link_options(dpilite PUBLIC -fsanitize=thread)
endif()

add_executable(dpidump tools/dpidump.cpp)
target_link_libraries(dpidump PRIVATE dpilite)

enable_testing()
add_executable(dpilite_tests
  tests/main.cpp
  tests/test_main.cpp
  tests/test_tls.cpp
  tests/test_http.cpp
  tests/test_flow_table.cpp)
target_link_libraries(dpilite_tests PRIVATE dpilite)
add_test(NAME dpilite_tests COMMAND dpilite_tests)

# DNS tests live in their own binary so the rest of the suite stays green
# while src/dns.cpp is still being written.
add_executable(dpilite_dns_tests tests/main.cpp tests/test_dns.cpp)
target_link_libraries(dpilite_dns_tests PRIVATE dpilite)
add_test(NAME dpilite_dns_tests COMMAND dpilite_dns_tests)
