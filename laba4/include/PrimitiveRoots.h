#pragma once

#include <cstdint>
#include <vector>
#include "../../lab2/include/laba2.h"

bool hasPrimitiveRoots(const BigInteger& n);
std::vector<BigInteger> getPrimeFactors(BigInteger n);
bool isPrimitiveRoot(const BigInteger& g, const BigInteger& n, const BigInteger& m, const std::vector<BigInteger>& primeFactors);
std::vector<BigInteger> findPrimitiveRoots(const BigInteger& n);

// Быстрый вариант для демонстрации всех модулей из диапазона задания.
std::vector<std::uint32_t> findPrimitiveRootsSmall(std::uint32_t n);
