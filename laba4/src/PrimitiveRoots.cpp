#include "PrimitiveRoots.h"
#include "../../lab2/include/algorithms/EuclideanGcd.h"
#include "../../lab2/include/algorithms/EulerFunction.h"
#include "../../lab2/include/algorithms/ModularExponentiation.h"
#include <algorithm>
#include <numeric>
#include <stdexcept>


bool hasPrimitiveRoots(const BigInteger& n) {
    if (n < 2) return false;
    BigInteger value = n;
    if (value == 2 || value == 4) return true;
    if (value % 2 == 0) value /= 2;
    if (value % 2 == 0) return false;
    BigInteger p = 3;
    while (p <= value / p && value % p != 0) p += 2;
    if (p > value / p) return value > 1;
    while (value % p == 0) value /= p;
    return value == 1;
}

std::vector<BigInteger> getPrimeFactors(BigInteger n) {
    std::vector<BigInteger> factors;
    for (BigInteger p = 2; p <= n / p; p++) {
        if (n % p == 0) {
            factors.push_back(p);
            while (n % p == 0) n /= p;
        }
    }
    if (n > 1) factors.push_back(n);
    return factors;
}

bool isPrimitiveRoot(const BigInteger& g, const BigInteger& n, const BigInteger& m, const std::vector<BigInteger>& primeFactors) {
    if (ModularExponentiation::calculate(g, m, n) != 1) return false;
    for (const BigInteger& q : primeFactors) {
        if (ModularExponentiation::calculate(g, m / q, n) == 1) return false;
    }
    return true;
}

std::vector<BigInteger> findPrimitiveRoots(const BigInteger& n) {
    if (n < 2) throw std::invalid_argument("n must be at least 2");
    if (n <= 100000) {
        const auto smallRoots = findPrimitiveRootsSmall(n.convert_to<std::uint32_t>());
        return std::vector<BigInteger>(smallRoots.begin(), smallRoots.end());
    }
    if (!hasPrimitiveRoots(n)) return {};
    BigInteger m = EulerFunction::byPrimeFactorization(n);
    std::vector<BigInteger> primeFactors = getPrimeFactors(m);
    BigInteger g = 0;
    for (BigInteger candidate = 1; candidate < n; candidate++) {
        if (isPrimitiveRoot(candidate, n, m, primeFactors)) {
            g = candidate;
            break;
        }
    }
    if (g == 0) return {};

    std::vector<BigInteger> roots;
    BigInteger value = 1;
    for (BigInteger i = 1; i <= m; i++) {
        value = value * g % n;
        if (EuclideanGcd::calculate(i, m) == 1) {
            roots.push_back(value);
        }
    }
    std::sort(roots.begin(), roots.end());
    return roots;
}

namespace {

std::vector<std::uint32_t> smallPrimeFactors(std::uint32_t n) {
    std::vector<std::uint32_t> factors;
    for (std::uint32_t p = 2; p <= n / p; ++p) {
        if (n % p == 0) {
            factors.push_back(p);
            while (n % p == 0) n /= p;
        }
    }
    if (n > 1) factors.push_back(n);
    return factors;
}

std::uint32_t smallPower(std::uint32_t base, std::uint32_t exponent, std::uint32_t modulus) {
    std::uint64_t result = 1;
    std::uint64_t value = base % modulus;
    while (exponent != 0) {
        if (exponent % 2 != 0) result = result * value % modulus;
        value = value * value % modulus;
        exponent /= 2;
    }
    return static_cast<std::uint32_t>(result);
}

} // namespace

std::vector<std::uint32_t> findPrimitiveRootsSmall(std::uint32_t n) {
    if (n < 2 || n > 100000) {
        throw std::invalid_argument("n must be between 2 and 100000");
    }

    // Помимо 2 и 4 подходят только p^k и 2*p^k для нечетного простого p.
    if (n != 2 && n != 4) {
        const auto oddPart = n % 2 == 0 ? n / 2 : n;
        if (oddPart % 2 == 0 || smallPrimeFactors(oddPart).size() != 1) return {};
    }

    auto m = n;
    for (auto p : smallPrimeFactors(n)) m -= m / p;
    const auto factors = smallPrimeFactors(m);
    std::uint32_t g = 1;
    for (; g < n; ++g) {
        if (std::gcd(g, n) != 1) continue;
        bool primitive = true;
        for (auto q : factors) {
            if (smallPower(g, m / q, n) == 1) {
                primitive = false;
                break;
            }
        }
        if (primitive) break;
    }

    auto count = m;
    for (auto q : factors) count -= count / q;
    std::vector<std::uint32_t> roots;
    roots.reserve(count);
    std::uint64_t value = 1;
    // g^i получаем одним умножением, сохраняя только взаимно простые с phi(n) степени.
    for (std::uint32_t i = 1; i <= m; ++i) {
        value = value * g % n;
        if (std::gcd(i, m) == 1) roots.push_back(static_cast<std::uint32_t>(value));
    }
    std::sort(roots.begin(), roots.end());
    return roots;
}
