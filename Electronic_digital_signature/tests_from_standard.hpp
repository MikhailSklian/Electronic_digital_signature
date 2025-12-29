#ifndef TESTS_FROM_STANDARD_HPP
#define TESTS_FROM_STANDARD_HPP
#include <string>
#include <vector>
#include "bign.hpp"

struct TestVector {
    std::string name;
    std::string message;         // HEX
    std::string private_key_hex; // СТБ HEX (Little-endian)
    std::string public_key_x_hex;
    std::string public_key_y_hex;
};

class TestsFromStandard {
public:
    TestsFromStandard();

    void runAllTests();
    bool runSingleTest(const TestVector& test);
    bool runNegativeTest(); // Тест на подделку сообщения

private:
    std::vector<TestVector> testVectors;
    void initTestVectors();
};

#endif