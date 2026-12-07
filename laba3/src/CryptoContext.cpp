#include "CryptoContext.h"
#include "Errors.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <random>
#include <stdexcept>

namespace {
uint8_t randomByte() {
    thread_local std::mt19937 generator(std::random_device{}());
    thread_local std::uniform_int_distribution<int> distribution(0, 255);
    return static_cast<uint8_t>(distribution(generator));
}

void xorInto(type& block, const type& other) {
    for (size_t i = 0; i < block.size(); ++i) block[i] ^= other[i];
}

bool addCounter(type& counter, const type& delta) {
    unsigned carry = 0;
    for (size_t i = counter.size(); i > 0; --i) {
        unsigned sum = counter[i - 1] + delta[i - 1] + carry;
        counter[i - 1] = static_cast<uint8_t>(sum);
        carry = sum >> 8;
    }
    return carry != 0;
}
}

CryptoContext::CryptoContext(ISymmetricCipher& cipher, const type& key,
                             CipherMode mode, PaddingMode padding, const type& iv)
    : cipher(cipher), mode(mode), padding(padding), iv(iv) {
    if (cipher.getBlockSize() == 0 ||
        (mode != CipherMode::ECB && iv.size() != cipher.getBlockSize())) {
        throw Error::INVALID_BLOCK_SIZE;
    }
    cipher.setKey(key);
}

type CryptoContext::addPadding(const type& data) const {
    const size_t blockSize = cipher.getBlockSize();
    const size_t count = blockSize - data.size() % blockSize;
    type result = data;
    switch (padding) {
        case PaddingMode::Zeros:
            if (count != blockSize) result.insert(result.end(), count, 0);
            break;
        case PaddingMode::ANSI_X923:
            result.insert(result.end(), count - 1, 0);
            result.push_back(static_cast<uint8_t>(count));
            break;
        case PaddingMode::PKCS7:
            result.insert(result.end(), count, static_cast<uint8_t>(count));
            break;
        case PaddingMode::ISO10126:
            for (size_t i = 1; i < count; ++i) result.push_back(randomByte());
            result.push_back(static_cast<uint8_t>(count));
            break;
        default:
            throw Error::INVALID_BLOCK_SIZE;
    }
    return result;
}

type CryptoContext::removePadding(type data) const {
    if (padding == PaddingMode::Zeros) {
        // Нулевую набивку нельзя отличить от нулей в конце исходных данных.
        while (!data.empty() && data.back() == 0) data.pop_back();
        return data;
    }
    if (data.empty()) throw Error::INVALID_BLOCK_SIZE;
    const size_t count = data.back();
    if (count == 0 || count > cipher.getBlockSize() || count > data.size()) {
        throw Error::INVALID_BLOCK_SIZE;
    }
    const auto first = data.end() - count;
    switch (padding) {
        case PaddingMode::ANSI_X923:
            if (!std::all_of(first, data.end() - 1, [](uint8_t b) { return b == 0; })) {
                throw Error::INVALID_BLOCK_SIZE;
            }
            break;
        case PaddingMode::PKCS7:
            if (!std::all_of(first, data.end(), [count](uint8_t b) { return b == count; })) {
                throw Error::INVALID_BLOCK_SIZE;
            }
            break;
        case PaddingMode::ISO10126:
            break;
        default:
            throw Error::INVALID_BLOCK_SIZE;
    }
    data.erase(first, data.end());
    return data;
}

type CryptoContext::transform(const type& data, bool decrypt) {
    std::lock_guard<std::mutex> lock(mutex);
    const size_t blockSize = cipher.getBlockSize();
    if (blockSize == 0) throw Error::INVALID_BLOCK_SIZE;
    if (decrypt && data.size() % blockSize != 0) throw Error::INVALID_BLOCK_SIZE;
    const type input = decrypt ? data : addPadding(data);
    type result;
    result.reserve(input.size());
    type feedback = iv;
    type counter = iv;
    type delta(blockSize, 0);
    delta.back() = 1;
    if (mode == CipherMode::RANDOM_DELTA) {
        if (blockSize % 2 != 0 || iv.back() % 2 == 0) throw Error::INVALID_BLOCK_SIZE;
        counter.assign(iv.begin(), iv.begin() + blockSize / 2);
        delta.assign(iv.begin() + blockSize / 2, iv.end());
    }

    for (size_t offset = 0; offset < input.size(); offset += blockSize) {
        type block(input.begin() + offset, input.begin() + offset + blockSize);
        type output;
        switch (mode) {
            case CipherMode::ECB:
                output = decrypt ? cipher.decrypt(block) : cipher.encrypt(block);
                break;
            case CipherMode::CBC:
                if (decrypt) {
                    output = cipher.decrypt(block);
                    xorInto(output, feedback);
                    feedback = block;
                } else {
                    xorInto(block, feedback);
                    output = cipher.encrypt(block);
                    feedback = output;
                }
                break;
            case CipherMode::PCBC:
                if (decrypt) {
                    output = cipher.decrypt(block);
                    xorInto(output, feedback);
                    feedback = output;
                    xorInto(feedback, block);
                } else {
                    type combined = block;
                    xorInto(combined, feedback);
                    output = cipher.encrypt(combined);
                    feedback = block;
                    xorInto(feedback, output);
                }
                break;
            case CipherMode::CFB:
                output = cipher.encrypt(feedback);
                xorInto(output, block);
                feedback = decrypt ? block : output;
                break;
            case CipherMode::OFB:
                feedback = cipher.encrypt(feedback);
                output = block;
                xorInto(output, feedback);
                break;
            case CipherMode::CTR:
            case CipherMode::RANDOM_DELTA: {
                type counterBlock = counter;
                if (mode == CipherMode::RANDOM_DELTA) {
                    counterBlock.insert(counterBlock.end(), delta.begin(), delta.end());
                }
                output = cipher.encrypt(counterBlock);
                xorInto(output, block);
                if (offset + blockSize < input.size()) {
                    bool overflow = addCounter(counter, delta);
                    if (mode == CipherMode::CTR && overflow) throw Error::INVALID_BLOCK_SIZE;
                }
                break;
            }
            default:
                throw Error::INVALID_BLOCK_SIZE;
        }
        result.insert(result.end(), output.begin(), output.end());
    }
    return decrypt ? removePadding(std::move(result)) : result;
}

void CryptoContext::processFile(const std::string& inputPath,
                                const std::string& outputPath, bool decrypt) {
    std::ifstream input(inputPath, std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open input file: " + inputPath);
    type data;
    std::array<char, 65536> buffer;
    while (input.read(buffer.data(), buffer.size()) || input.gcount() > 0) {
        const auto first = reinterpret_cast<const uint8_t*>(buffer.data());
        data.insert(data.end(), first, first + input.gcount());
    }
    if (!input.eof()) throw std::runtime_error("Cannot read input file: " + inputPath);
    input.clear();
    input.close();
    if (!input) throw std::runtime_error("Cannot close input file: " + inputPath);

    type result = transform(data, decrypt);
    std::ofstream output(outputPath, std::ios::binary);
    if (!output) throw std::runtime_error("Cannot open output file: " + outputPath);
    output.write(reinterpret_cast<const char*>(result.data()), result.size());
    if (!output) throw std::runtime_error("Cannot write output file: " + outputPath);
    output.close();
    if (!output) throw std::runtime_error("Cannot close output file: " + outputPath);
}

std::future<type> CryptoContext::encrypt(const type& data) {
    return std::async(std::launch::async, [this, data] { return transform(data, false); });
}

std::future<type> CryptoContext::decrypt(const type& data) {
    return std::async(std::launch::async, [this, data] { return transform(data, true); });
}

std::future<void> CryptoContext::encrypt(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath] {
        processFile(inputPath, outputPath, false);
    });
}

std::future<void> CryptoContext::decrypt(const std::string& inputPath, const std::string& outputPath) {
    return std::async(std::launch::async, [this, inputPath, outputPath] {
        processFile(inputPath, outputPath, true);
    });
}
