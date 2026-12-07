#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mkdir -p build

boost_flags=()
if [[ -f build/deps/usr/include/boost/multiprecision/cpp_int.hpp ]]; then
    boost_flags=(-isystem build/deps/usr/include)
elif [[ ! -f /usr/include/boost/multiprecision/cpp_int.hpp ]]; then
    echo 'Нужны зависимости: sudo apt install g++ libboost-dev' >&2
    exit 1
fi

"${CXX:-g++}" -std=c++17 -O2 -Wall -Wextra -Wpedantic -pthread \
    "${boost_flags[@]}" -Iinclude -Iinclude/Rijndael \
    tests/test_laba3.cpp src/PolynomialArithmetic.cpp src/CryptoContext.cpp src/Rijndael/*.cpp \
    -o build/test_laba3
exec ./build/test_laba3
