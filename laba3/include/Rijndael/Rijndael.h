#pragma once

#include <array>
#include <mutex>
#include "ISymmetricCipher.h"
#include "IKeyExpansion.h"
#include "IRoundTransformation.h"
#include "PolynomialArithmetic.h"

class Rijndael : public ISymmetricCipher, public IRoundTransformation {
private:
    std::size_t blockBits;
    std::size_t keyBits;
    type_8 fieldModulus;
    IKeyExpansion& keyExpansion;
    std::vector<type> roundKeys;
    std::array<type_8, 256> sBox{};
    std::array<type_8, 256> inverseSBox{};
    std::once_flag sBoxFlag;
    std::once_flag inverseSBoxFlag;

    void initializeSBox();
    void initializeInverseSBox();
    void shiftRows(type& state, bool inverse = false) const;
    void mixColumns(type& state, bool inverse = false) const;
    static void addRoundKey(type& state, const type& roundKey);

public:
    Rijndael(std::size_t blockBits, std::size_t keyBits,
             type_8 fieldModulus, IKeyExpansion& keyExpansion);
    void setKey(const type& key) override;
    std::size_t getBlockSize() const override;
    type encrypt(const type& block) override;
    type decrypt(const type& block) override;
    type transform(const type& block, const type& roundKey) override;
    type subBytes(const type& state);
};
