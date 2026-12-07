#pragma once

#include <array>
#include "ISymmetricCipher.h"

class IKeyExpansion {
public:
    virtual ~IKeyExpansion() = default;
    virtual std::vector<type> generateRoundKeys(
        const type& key,
        std::size_t blockBits,
        std::uint8_t modulus,
        const std::array<std::uint8_t, 256>& sBox
    ) const = 0;
};
