#include "PolynomialArithmetic.h"
#include <array>
#include <numeric>

big_type PolynomialArithmetic::MultiplyFieldElements(big_type a, big_type b, big_type fieldModulus) {
    std::size_t n = GetDegree(fieldModulus);
    big_type highBit = 1;
    highBit <<= n - 1;
    big_type result = 0;
    while (b != 0) {
        if (b & 1) result ^= a;
        bool carry = (a & highBit) != 0;
        a <<= 1;
        if (carry) a ^= fieldModulus;
        b >>= 1;
    }
    return result;
}

big_type PolynomialArithmetic::InverseFieldElement(big_type a, big_type fieldModulus) {
    if (a == 0) throw Error::ERROR_ZERO_HAS_NO_INVERSE;

    ExtendedGcdResult<big_type> result = ExtendedEuclideanGcd(a, fieldModulus);

    if (result.gcd != 1) throw Error::ERROR_NO_INVERSE;

    return DividePolynomial(result.x, fieldModulus).r;
}

DivisionResult<BigPolynomial> PolynomialArithmetic::DivideFieldPolynomials(BigPolynomial a, BigPolynomial b, big_type fieldModulus) {
    if (a.empty()) a.push_back(0);
    if (b.empty()) b.push_back(0);
    while (a.size() > 1 && a.back() == 0) a.pop_back();
    while (b.size() > 1 && b.back() == 0) b.pop_back();
    if (b.size() == 1 && b[0] == 0) throw Error::ERROR_DIVIDE_0;
    BigPolynomial q(a.size(), 0);
    BigPolynomial r = a;
    big_type inverseLeading = InverseFieldElement(b.back(), fieldModulus);
    while (!(r.size() == 1 && r[0] == 0) && r.size() >= b.size()) {
        std::size_t d = r.size() - b.size();
        big_type coefficient = MultiplyFieldElements(r.back(), inverseLeading, fieldModulus);
        q[d] ^= coefficient;
        for (std::size_t i = 0; i < b.size(); i++) {
            r[i + d] ^= MultiplyFieldElements(coefficient, b[i], fieldModulus);
        }
        while (r.size() > 1 && r.back() == 0) r.pop_back();
    }
    while (q.size() > 1 && q.back() == 0) q.pop_back();
    return {q, r};
}

type_8 PolynomialArithmetic::AddPolynomial(type_8 a, type_8 b) {
    return a ^ b;
}

type_8 PolynomialArithmetic::MultiplyPolynomial(type_8 a, type_8 b, type_8 mod) {
    if (!IsIrreducible(mod)) throw Error::ERROR_REDUCIBLE_MODULUS;
    type_8 result = 0;
    while (b != 0) {
        if (b & 1) result ^= a;
        bool carry = a & 0x80;
        a <<= 1;
        if (carry) a ^= mod;
        b >>= 1;
    }
    return result;
}

type_8 PolynomialArithmetic::InversePolynomial(type_8 a, type_8 mod) {
    if (a == 0) throw Error::ERROR_ZERO_HAS_NO_INVERSE;
    if (!IsIrreducible(mod)) throw Error::ERROR_REDUCIBLE_MODULUS;
    type_64 fullMod = (type_64(1) << 8) | mod;
    ExtendedGcdResult<type_64> result = ExtendedEuclideanGcd(static_cast<type_64>(a), fullMod);
    if (result.gcd != 1) throw Error::ERROR_NO_INVERSE;
    return DividePolynomial(result.x, fullMod).r;
}

bool PolynomialArithmetic::IsIrreducible(type_8 polynomial) {
    static const std::array<bool, 256> table = [] {
        std::array<bool, 256> result{};
        for (std::size_t value = 0; value < result.size(); value++) {
            result[value] = true;
            for (type_64 divisor = 2; divisor < 32; divisor++) {
                if (DividePolynomial(type_64(0x100 | value), divisor).r == 0) {
                    result[value] = false;
                    break;
                }
            }
        }
        return result;
    }();
    return table[polynomial];
}

std::vector<type_8> PolynomialArithmetic::GenerateAllIrreduciblePolynomials() {
    std::vector<type_8> result;
    for (int i = 0; i <= 255; i++) {
        if (IsIrreducible(i)) result.push_back(i);
    }
    return result;
}

std::vector<BigPolynomial> PolynomialArithmetic::FactorizePolynomial(big_type polynomial, big_type fieldModulus) {
    std::vector<BigPolynomial> result;
    if (polynomial < 0 || fieldModulus <= 0) throw Error::ERROR_INVALID_POLYNOMIAL;
    if (polynomial == 0) throw Error::ERROR_ZERO_POLYNOMIAL;
    if (!IsFieldModulusIrreducible(fieldModulus)) throw Error::ERROR_REDUCIBLE_MODULUS;
    if (polynomial == 1) return result;

    std::vector<big_type> binaryFactors;
    while (polynomial != 1) {
        if ((polynomial & 1) == 0) {
            binaryFactors.push_back(2);
            polynomial >>= 1;
        }
        else if (IsFieldModulusIrreducible(polynomial)) {
            binaryFactors.push_back(polynomial);
            break;
        }
        else {
            for (big_type divisor = 3; ; divisor += 2) {
                auto division = DividePolynomial(polynomial, divisor);
                if (division.r == 0) {
                    binaryFactors.push_back(divisor);
                    polynomial = division.q;
                    break;
                }
            }
        }
    }

    const std::size_t n = GetDegree(fieldModulus);
    big_type elements = 1;
    elements <<= n;
    for (big_type binaryFactor : binaryFactors) {
        const std::size_t degree = GetDegree(binaryFactor);
        const std::size_t factorDegree = degree / std::gcd(degree, n);
        BigPolynomial current;
        while (binaryFactor != 0) {
            current.push_back(binaryFactor & 1);
            binaryFactor >>= 1;
        }

        // GF(2)-фактор степени d распадается над GF(2^n) на gcd(d,n) факторов.
        for (big_type combination = 0; current.size() - 1 > factorDegree; combination++) {
            big_type value = combination;
            BigPolynomial divisor(factorDegree + 1, 0);
            for (std::size_t i = 0; i < factorDegree; i++) {
                divisor[i] = value % elements;
                value /= elements;
            }
            divisor.back() = 1;
            auto division = DivideFieldPolynomials(current, divisor, fieldModulus);
            if (division.r.size() == 1 && division.r[0] == 0) {
                result.push_back(divisor);
                current = division.q;
            }
        }
        result.push_back(current);
    }

    return result;
}
