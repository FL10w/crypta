#pragma once

#include "../../lab2/include/laba2.h"
#include <string>

class DiffieHellman {
public:
    static BigInteger generatePrivateKey(const BigInteger& p);
    static BigInteger calculatePublicValue(const BigInteger& g, const BigInteger& privateKey,
                                          const BigInteger& p);
    static BigInteger calculateSharedSecret(const BigInteger& publicValue, const BigInteger& privateKey,
                                           const BigInteger& p);
    static void runAlice(const std::string& session = "demo", unsigned int timeoutSeconds = 60);
    static void runBob(const std::string& session = "demo", unsigned int timeoutSeconds = 60);
    static bool cleanup(const std::string& session);
};
