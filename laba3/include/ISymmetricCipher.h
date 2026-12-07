#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

using type = std::vector<std::uint8_t>;

class ISymmetricCipher {
public:
    virtual ~ISymmetricCipher() = default;
    virtual void setKey(const type& key) = 0;
    virtual std::size_t getBlockSize() const = 0;
    virtual type encrypt(const type& block) = 0;
    virtual type decrypt(const type& block) = 0;
};
