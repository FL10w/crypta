#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mkdir -p build

boost_flags=()
if [[ -n "${BOOST_INCLUDE_DIR:-}" ]]; then
    boost_flags=(-isystem "$BOOST_INCLUDE_DIR")
elif [[ -f ../lab2/build/deps/usr/include/boost/multiprecision/cpp_int.hpp ]]; then
    boost_flags=(-isystem ../lab2/build/deps/usr/include)
elif [[ ! -f /usr/include/boost/multiprecision/cpp_int.hpp && ! -f /usr/local/include/boost/multiprecision/cpp_int.hpp ]]; then
    echo 'Нужны зависимости: sudo apt install g++ libboost-dev' >&2
    exit 1
fi

common=(src/PrimitiveRoots.cpp src/DiffieHellman.cpp src/KeyDerivation.cpp
        ../lab2/src/algorithms/EuclideanGcd.cpp
        ../lab2/src/algorithms/ExtendedEuclideanGcd.cpp
        ../lab2/src/algorithms/EulerFunction.cpp
        ../lab2/src/algorithms/ModularExponentiation.cpp)
flags=(-std=c++20 -O2 -Wall -Wextra -Wpedantic -pthread)
target="${1:-all}"
if [[ "$target" != all && "$target" != demo && "$target" != tests ]]; then
    echo 'Usage: ./build.sh [all|demo|tests]' >&2
    exit 1
fi
if [[ "$target" != tests ]]; then
    "${CXX:-g++}" "${flags[@]}" "${boost_flags[@]}" -Iinclude \
        "${common[@]}" src/main.cpp -o build/laba4
fi
if [[ "$target" != demo ]]; then
    "${CXX:-g++}" "${flags[@]}" "${boost_flags[@]}" -Iinclude \
        "${common[@]}" tests/test_laba4.cpp -o build/test_laba4
fi
