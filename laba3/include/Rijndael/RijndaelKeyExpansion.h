#pragma once

#include "IKeyExpansion.h"

class RijndaelKeyExpansion : public IKeyExpansion {
public:
    std::vector<type> generateRoundKeys(
        const type& key,
        std::size_t blockBits,
        std::uint8_t modulus,
        const std::array<std::uint8_t, 256>& sBox
    ) const override;
};
