#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include "../../lab2/include/laba2.h"

// Собственная SHA-256; готовые криптографические библиотеки не используются.
std::vector<std::uint8_t> SHA256(const std::vector<std::uint8_t>& data);

// 8 байт — DES (с нечетной четностью), 16/24/32 байта — Rijndael.
std::vector<std::uint8_t> deriveKey(const BigInteger& sharedSecret, std::size_t keySize);
