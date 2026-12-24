# DpiLite (Work in Progress)

A deep packet inspection (DPI) engine I'm building in C++17. The end goal is a tool that reads network captures, follows each connection as a "flow", figures out what the traffic is (from things like the TLS server name or the HTTP Host header), and can block traffic by rule.

It's a work in progress, and I'm adding the rest one phase at a time.

## What works so far

- Reads pcap captures and parses Ethernet, VLAN, IPv4, IPv6 (including extension headers), TCP and UDP
- Tracks bidirectional flows, so both directions of a connection are one flow
- Classifies flows from their first packets:
  - TLS, using the server name (SNI) in the ClientHello
  - HTTP, using the Host header
  - DNS, using the query name
- Expires idle flows and evicts the least recently used one when the table is full
- Every parser is bounds-checked and tested against truncated and random input

## What doesn't work yet

- No TCP stream reassembly or IP fragment reassembly, so a TLS ClientHello split across several packets isn't classified yet
- No QUIC, and no handling of Encrypted Client Hello
- No blocking rules
- Single-threaded only
- Capture files only, no live capture

## Build and run

You need a C++17 compiler and CMake.

```bash
cmake -S . -B build
cmake --build build

./build/dpilite_tests              # should print: 69 tests, 0 failed
./build/dpilite_dns_tests          # should print: 15 tests, 0 failed
./build/dpidump capture.pcap       # one line per packet, then a summary
./build/dpidump capture.pcap -q --flows   # just the flow report
```

To build with the sanitizers on (this is how I check for memory bugs):

```bash
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DDPILITE_SANITIZE=ON
cmake --build build-san
./build-san/dpilite_tests
./build-san/dpilite_dns_tests
```