#include "Rijndael/RijndaelKeyExpansion.h"
#include "PolynomialArithmetic.h"
#include <algorithm>

std::vector<type> RijndaelKeyExpansion::generateRoundKeys(
    const type& key,
    std::size_t blockBits,
    std::uint8_t modulus,
    const std::array<std::uint8_t, 256>& sBox
) const {
    if (blockBits != 128 && blockBits != 192 && blockBits != 256) {
        throw Error::INVALID_BLOCK_SIZE;
    }
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        throw Error::ERROR_INVALID_KEY;
    }
    if (!PolynomialArithmetic::IsIrreducible(modulus)) {
        throw Error::ERROR_REDUCIBLE_MODULUS;
    }

    const std::size_t Nk = key.size() / 4;
    const std::size_t Nb = blockBits / 32;
    const std::size_t Nr = std::max(Nk, Nb) + 6;
    type expanded = key;
    expanded.resize(4 * Nb * (Nr + 1));
    std::uint8_t rcon = 1;

    for (std::size_t i = Nk; i < Nb * (Nr + 1); ++i) {
        std::array<std::uint8_t, 4> word{};
        std::copy_n(expanded.begin() + 4 * (i - 1), 4, word.begin());
        if (i % Nk == 0) {
            std::rotate(word.begin(), word.begin() + 1, word.end());
            for (auto& byte : word) byte = sBox[byte];
            word[0] ^= rcon;
            rcon = PolynomialArithmetic::MultiplyPolynomial(2, rcon, modulus);
        } else if (Nk == 8 && i % Nk == 4) {
            for (auto& byte : word) byte = sBox[byte];
        }
        for (std::size_t j = 0; j < 4; ++j) {
            expanded[4 * i + j] = expanded[4 * (i - Nk) + j] ^ word[j];
        }
    }

    std::vector<type> keys;
    const std::size_t blockBytes = blockBits / 8;
    for (std::size_t round = 0; round <= Nr; ++round) {
        const auto start = expanded.begin() + round * blockBytes;
        keys.emplace_back(start, start + blockBytes);
    }
    return keys;
}
