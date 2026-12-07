#include "Rijndael/Rijndael.h"
#include <algorithm>
#include <utility>

namespace {
std::uint8_t rotateByte(std::uint8_t value, unsigned shift) {
    return static_cast<std::uint8_t>((value << shift) | (value >> (8 - shift)));
}
}

Rijndael::Rijndael(std::size_t blockBits, std::size_t keyBits,
                   type_8 fieldModulus, IKeyExpansion& keyExpansion)
    : blockBits(blockBits), keyBits(keyBits), fieldModulus(fieldModulus),
      keyExpansion(keyExpansion) {
    if (blockBits != 128 && blockBits != 192 && blockBits != 256) {
        throw Error::INVALID_BLOCK_SIZE;
    }
    if (keyBits != 128 && keyBits != 192 && keyBits != 256) {
        throw Error::INVALID_KEY_SIZE;
    }
    if (!PolynomialArithmetic::IsIrreducible(fieldModulus)) {
        throw Error::ERROR_REDUCIBLE_MODULUS;
    }
}

void Rijndael::initializeSBox() {
    std::call_once(sBoxFlag, [this] {
        for (std::size_t i = 0; i < sBox.size(); ++i) {
            const type_8 inverse = i == 0 ? 0 :
                PolynomialArithmetic::InversePolynomial(static_cast<type_8>(i), fieldModulus);
            sBox[i] = inverse ^ rotateByte(inverse, 1) ^ rotateByte(inverse, 2)
                    ^ rotateByte(inverse, 3) ^ rotateByte(inverse, 4) ^ 0x63;
        }
    });
}

void Rijndael::initializeInverseSBox() {
    std::call_once(inverseSBoxFlag, [this] {
        for (std::size_t i = 0; i < inverseSBox.size(); ++i) {
            const type_8 value = static_cast<type_8>(i);
            const type_8 affine = rotateByte(value, 1) ^ rotateByte(value, 3)
                               ^ rotateByte(value, 6) ^ 0x05;
            inverseSBox[i] = affine == 0 ? 0 :
                PolynomialArithmetic::InversePolynomial(affine, fieldModulus);
        }
    });
}

type Rijndael::subBytes(const type& state) {
    initializeSBox();
    type result = state;
    for (auto& byte : result) byte = sBox[byte];
    return result;
}

void Rijndael::shiftRows(type& state, bool inverse) const {
    const std::size_t columns = blockBits / 32;
    const std::array<std::size_t, 4> shifts = blockBits == 256
        ? std::array<std::size_t, 4>{0, 1, 3, 4}
        : std::array<std::size_t, 4>{0, 1, 2, 3};
    const type original = state;
    for (std::size_t row = 0; row < 4; ++row) {
        for (std::size_t col = 0; col < columns; ++col) {
            const std::size_t offset = inverse ? columns - shifts[row] : shifts[row];
            state[4 * col + row] = original[4 * ((col + offset) % columns) + row];
        }
    }
}

void Rijndael::mixColumns(type& state, bool inverse) const {
    static constexpr type_8 forward[4][4] = {
        {2, 3, 1, 1}, {1, 2, 3, 1}, {1, 1, 2, 3}, {3, 1, 1, 2}
    };
    static constexpr type_8 reverse[4][4] = {
        {14, 11, 13, 9}, {9, 14, 11, 13},
        {13, 9, 14, 11}, {11, 13, 9, 14}
    };
    const auto& matrix = inverse ? reverse : forward;
    const type original = state;
    for (std::size_t col = 0; col < blockBits / 32; ++col) {
        for (std::size_t row = 0; row < 4; ++row) {
            type_8 value = 0;
            for (std::size_t i = 0; i < 4; ++i) {
                value ^= PolynomialArithmetic::MultiplyPolynomial(
                    matrix[row][i], original[4 * col + i], fieldModulus);
            }
            state[4 * col + row] = value;
        }
    }
}

void Rijndael::addRoundKey(type& state, const type& roundKey) {
    if (state.size() != roundKey.size()) throw Error::ERROR_INVALID_KEY;
    for (std::size_t i = 0; i < state.size(); ++i) state[i] ^= roundKey[i];
}

void Rijndael::setKey(const type& key) {
    if (key.size() != keyBits / 8) throw Error::ERROR_INVALID_KEY;
    initializeSBox();
    auto keys = keyExpansion.generateRoundKeys(key, blockBits, fieldModulus, sBox);
    const std::size_t rounds = std::max(keyBits, blockBits) / 32 + 6;
    if (keys.size() != rounds + 1) throw Error::ERROR_INVALID_KEY;
    for (const auto& roundKey : keys) {
        if (roundKey.size() != getBlockSize()) throw Error::ERROR_INVALID_KEY;
    }
    roundKeys = std::move(keys);
}

std::size_t Rijndael::getBlockSize() const {
    return blockBits / 8;
}

type Rijndael::transform(const type& block, const type& roundKey) {
    if (block.size() != getBlockSize()) throw Error::INVALID_BLOCK_SIZE;
    type state = subBytes(block);
    shiftRows(state);
    mixColumns(state);
    addRoundKey(state, roundKey);
    return state;
}

type Rijndael::encrypt(const type& block) {
    if (block.size() != getBlockSize()) throw Error::INVALID_BLOCK_SIZE;
    if (roundKeys.empty()) throw Error::ERROR_INVALID_KEY;
    type state = block;
    addRoundKey(state, roundKeys.front());
    for (std::size_t round = 1; round + 1 < roundKeys.size(); ++round) {
        state = transform(state, roundKeys[round]);
    }
    state = subBytes(state);
    shiftRows(state);
    addRoundKey(state, roundKeys.back());
    return state;
}

type Rijndael::decrypt(const type& block) {
    if (block.size() != getBlockSize()) throw Error::INVALID_BLOCK_SIZE;
    if (roundKeys.empty()) throw Error::ERROR_INVALID_KEY;
    initializeInverseSBox();
    type state = block;
    addRoundKey(state, roundKeys.back());
    for (std::size_t round = roundKeys.size() - 2; round > 0; --round) {
        shiftRows(state, true);
        for (auto& byte : state) byte = inverseSBox[byte];
        addRoundKey(state, roundKeys[round]);
        mixColumns(state, true);
    }
    shiftRows(state, true);
    for (auto& byte : state) byte = inverseSBox[byte];
    addRoundKey(state, roundKeys.front());
    return state;
}
