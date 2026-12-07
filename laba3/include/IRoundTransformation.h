#pragma once

#include "ISymmetricCipher.h"

class IRoundTransformation {
public:
    virtual ~IRoundTransformation() = default;
    virtual type transform(const type& block, const type& roundKey) = 0;
};
