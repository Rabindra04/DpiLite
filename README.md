# DpiLite (Work in Progress)

A deep packet inspection (DPI) engine I'm building in C++17. The end goal is a tool that reads network captures, follows each connection as a "flow", figures out what the traffic is (from things like the TLS server name or the HTTP Host header), and can block traffic by rule.

It's a work in progress. Right now only the first part exists, and I'm adding the rest one phase at a time.

## What doesn't work yet

- No TLS/HTTP/DNS classification, no blocking rules
- No TCP stream reassembly or IP fragment reassembly 
- Single-threaded only 
- Capture files only, no live capture 

## Build and run

You need a C++17 compiler and CMake.

```bash
cmake -S . -B build
cmake --build build

./build/dpilite_tests              # should print: 20 tests, 0 failed
./build/dpidump capture.pcap      # one line per packet, then a summary
```

To build with the sanitizers on (this is how I check for memory bugs):

```bash
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DDPILITE_SANITIZE=ON
cmake --build build-san
./build-san/dpilite_tests
```