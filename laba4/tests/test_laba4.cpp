#include "DiffieHellman.h"
#include "KeyDerivation.h"
#include "PrimitiveRoots.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
int passed = 0;
int failed = 0;

void check(const std::string& name, bool condition) {
    std::cout << (condition ? "[OK] " : "[FAIL] ") << name << '\n';
    condition ? ++passed : ++failed;
}

bool rejects(const std::function<void()>& operation) {
    try {
        operation();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

// Независимый эталон: считаем взаимно простые числа напрямую.
std::uint32_t phi(std::uint32_t n) {
    std::uint32_t result = 0;
    for (std::uint32_t i = 1; i <= n; ++i) {
        if (std::gcd(i, n) == 1) ++result;
    }
    return result;
}

// Для небольших n находим порядок каждого обратимого элемента перебором.
std::vector<std::uint32_t> bruteRoots(std::uint32_t n) {
    std::vector<std::uint32_t> result;
    const std::uint32_t groupOrder = phi(n);
    for (std::uint32_t g = 1; g < n; ++g) {
        if (std::gcd(g, n) != 1) continue;
        std::uint32_t value = 1;
        std::uint32_t order = 0;
        do {
            value = value * g % n;
            ++order;
        } while (value != 1);
        if (order == groupOrder) result.push_back(g);
    }
    return result;
}

std::uint64_t power(std::uint64_t base, std::uint32_t exponent,
                    std::uint32_t modulus) {
    std::uint64_t value = 1;
    while (exponent != 0) {
        if (exponent % 2 != 0) value = value * base % modulus;
        base = base * base % modulus;
        exponent /= 2;
    }
    return value;
}

std::string hex(const std::vector<std::uint8_t>& bytes) {
    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (const auto byte : bytes) result << std::setw(2) << unsigned(byte);
    return result.str();
}

void testPrimitiveRoots() {
    const std::vector<std::vector<std::uint32_t>> expected = {
        {1}, {2}, {3}, {2, 3}, {5}, {3, 5}, {},
        {2, 5}, {3, 7}, {2, 6, 7, 8}, {}, {2, 6, 7, 11}, {3, 5}, {}
    };
    bool examplesMatch = true;
    for (std::uint32_t n = 2; n <= 15; ++n) {
        examplesMatch &= findPrimitiveRootsSmall(n) == expected[n - 2];
    }
    check("Primitive roots: known lists for n = 2..15", examplesMatch);

    bool exhaustiveMatch = true;
    for (std::uint32_t n = 2; n <= 300; ++n) {
        const auto expectedRoots = bruteRoots(n);
        const auto smallRoots = findPrimitiveRootsSmall(n);
        const auto bigRoots = findPrimitiveRoots(BigInteger(n));
        const std::vector<BigInteger> expectedBig(expectedRoots.begin(), expectedRoots.end());
        if (smallRoots != expectedRoots || bigRoots != expectedBig ||
            hasPrimitiveRoots(BigInteger(n)) != !expectedRoots.empty()) {
            std::cout << "  Mismatch at n = " << n << '\n';
            exhaustiveMatch = false;
            break;
        }
    }
    check("Primitive roots: multiplicative orders for every n = 2..300", exhaustiveMatch);
    check("Primitive roots: reject n < 2", rejects([] { findPrimitiveRoots(0); }) &&
          rejects([] { findPrimitiveRoots(1); }) && rejects([] { findPrimitiveRoots(-5); }) &&
          rejects([] { findPrimitiveRootsSmall(1); }));

    // 100003 больше границы быстрого пути. Проверяем число и порядки корней.
    constexpr std::uint32_t n = 100003;
    constexpr std::uint32_t groupOrder = n - 1;
    const auto roots = findPrimitiveRoots(BigInteger(n));
    check("Primitive roots: n = 100003, count = phi(phi(n))",
          roots.size() == phi(groupOrder));
    std::vector<std::uint32_t> factors;
    std::uint32_t remaining = groupOrder;
    for (std::uint32_t p = 2; p <= remaining / p; ++p) {
        if (remaining % p != 0) continue;
        factors.push_back(p);
        while (remaining % p == 0) remaining /= p;
    }
    if (remaining > 1) factors.push_back(remaining);
    bool valid = std::is_sorted(roots.begin(), roots.end()) &&
                 std::adjacent_find(roots.begin(), roots.end()) == roots.end();
    for (const auto& root : roots) {
        const auto g = root.convert_to<std::uint32_t>();
        valid &= g > 0 && g < n && power(g, groupOrder, n) == 1;
        for (const auto p : factors) valid &= power(g, groupOrder / p, n) != 1;
    }
    check("Primitive roots: every returned root for n = 100003 has full order", valid);
}

void testHashAndKeys() {
    check("SHA-256: empty input", hex(SHA256({})) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check("SHA-256: abc", hex(SHA256({'a', 'b', 'c'})) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check("SHA-256: 80 bytes, more than one message block",
          hex(SHA256(std::vector<std::uint8_t>(80, 'a'))) ==
          "0f45e858fbc4176cdf4e411f88281edefc390ae5afe7df0f44cd9297f0a64580");

    bool sizesAndDeterminism = true;
    for (const std::size_t size : {8, 16, 24, 32}) {
        const auto key = deriveKey(2, size);
        sizesAndDeterminism &= key.size() == size && key == deriveKey(2, size) &&
                               key != deriveKey(3, size);
    }
    check("Key derivation: DES and all Rijndael lengths, deterministic", sizesAndDeterminism);
    check("Key derivation: known Rijndael-128 key for shared secret 2",
          hex(deriveKey(2, 16)) == "d4735e3a265e16eee03f59718b9b5d03");
    bool oddParity = true;
    for (const auto byte : deriveKey(2, 8)) {
        unsigned int bits = 0;
        for (unsigned int shift = 0; shift < 8; ++shift) bits += (byte >> shift) & 1;
        oddParity &= bits % 2 == 1;
    }
    check("Key derivation: every DES byte has odd parity", oddParity);
    check("Key derivation: reject invalid size and nonpositive secret",
          rejects([] { deriveKey(2, 0); }) && rejects([] { deriveKey(2, 7); }) &&
          rejects([] { deriveKey(2, 33); }) && rejects([] { deriveKey(0, 16); }) &&
          rejects([] { deriveKey(-1, 16); }));
}

void testDiffieHellman() {
    const BigInteger alicePublic = DiffieHellman::calculatePublicValue(5, 6, 23);
    const BigInteger bobPublic = DiffieHellman::calculatePublicValue(5, 15, 23);
    check("Diffie-Hellman: p = 23, g = 5, a = 6, b = 15; A = 8, B = 19",
          alicePublic == 8 && bobPublic == 19);
    const BigInteger aliceSecret = DiffieHellman::calculateSharedSecret(bobPublic, 6, 23);
    const BigInteger bobSecret = DiffieHellman::calculateSharedSecret(alicePublic, 15, 23);
    check("Diffie-Hellman: both participants obtain shared secret 2",
          aliceSecret == 2 && bobSecret == 2);
    check("Diffie-Hellman: both participants derive identical DES/Rijndael keys",
          deriveKey(aliceSecret, 8) == deriveKey(bobSecret, 8) &&
          deriveKey(aliceSecret, 16) == deriveKey(bobSecret, 16));

    bool privateKeysInRange = true;
    for (int i = 0; i < 20; ++i) {
        privateKeysInRange &= DiffieHellman::generatePrivateKey(4) == 2;
        const BigInteger key = DiffieHellman::generatePrivateKey(23);
        privateKeysInRange &= key >= 2 && key <= 21;
    }
    check("Diffie-Hellman: private exponents are in [2, p - 2], including p = 4",
          privateKeysInRange);
    check("Diffie-Hellman: reject too small modulus and invalid peer value",
          rejects([] { DiffieHellman::generatePrivateKey(3); }) &&
          rejects([] { DiffieHellman::calculateSharedSecret(0, 6, 23); }) &&
          rejects([] { DiffieHellman::calculateSharedSecret(23, 6, 23); }));
}
} // namespace

int main() {
    try {
        testPrimitiveRoots();
        testHashAndKeys();
        testDiffieHellman();
    } catch (const std::exception& error) {
        std::cerr << "Unexpected exception: " << error.what() << '\n';
        ++failed;
    } catch (...) {
        std::cerr << "Unexpected nonstandard exception\n";
        ++failed;
    }
    std::cout << "Passed: " << passed << "; failed: " << failed << '\n';
    return failed == 0 ? 0 : 1;
}
