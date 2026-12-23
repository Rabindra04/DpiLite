#pragma once
// Tiny dependency-free test framework. Add a TEST(...) in any test .cpp and it is picked up automatically.
#include <cstdio>
#include <functional>
#include <utility>
#include <vector>

struct TestCase { const char* name; std::function<void()> fn; };
inline std::vector<TestCase>& registry() { static std::vector<TestCase> r; return r; }
inline int g_failures = 0;
struct Registrar { Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); } };

#define TEST(name) \
    static void name(); \
    static Registrar reg_##name(#name, name); \
    static void name()

#define CHECK(cond) \
    do { if (!(cond)) { std::printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_failures; } } while (0)


// Runs every registered test. Returns 0 if all passed.
inline int run_all_tests() {
    int run = 0, failed_tests = 0;
    for (const auto& t : registry()) {
        const int before = g_failures;
        t.fn();
        ++run;
        const bool ok = g_failures == before;
        if (!ok) ++failed_tests;
        std::printf("[%s] %s\n", ok ? " ok " : "FAIL", t.name);
    }
    std::printf("\n%d tests, %d failed\n", run, failed_tests);
    return failed_tests == 0 ? 0 : 1;
}
