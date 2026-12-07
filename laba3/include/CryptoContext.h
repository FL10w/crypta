#pragma once

#include "ISymmetricCipher.h"
#include <future>
#include <mutex>
#include <string>

enum struct CipherMode { ECB, CBC, PCBC, CFB, OFB, CTR, RANDOM_DELTA };
enum struct PaddingMode { Zeros, ANSI_X923, PKCS7, ISO10126 };

class CryptoContext {
    ISymmetricCipher& cipher;
    CipherMode mode;
    PaddingMode padding;
    type iv;
    std::mutex mutex;

    type addPadding(const type& data) const;
    type removePadding(type data) const;
    type transform(const type& data, bool decrypt);
    void processFile(const std::string& inputPath, const std::string& outputPath, bool decrypt);

public:
    CryptoContext(ISymmetricCipher& cipher, const type& key, CipherMode mode,
                  PaddingMode padding, const type& iv = {});

    std::future<type> encrypt(const type& data);
    std::future<type> decrypt(const type& data);
    std::future<void> encrypt(const std::string& inputPath, const std::string& outputPath);
    std::future<void> decrypt(const std::string& inputPath, const std::string& outputPath);
};
