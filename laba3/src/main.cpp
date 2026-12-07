#include "CryptoContext.h"
#include "PolynomialArithmetic.h"
#include "Rijndael/Rijndael.h"
#include "Rijndael/RijndaelKeyExpansion.h"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <random>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;
int passed = 0;
int failed = 0;

void check(bool result, const std::string& name) {
    result ? ++passed : ++failed;
    std::cout << (result ? "[OK] " : "[FAIL] ") << name << '\n';
}

template <typename Action>
void expectFailure(Action action, const std::string& name) {
    try {
        action();
        check(false, name);
    } catch (Error) {
        check(true, name);
    } catch (const std::exception&) {
        check(true, name);
    }
}

type randomBytes(size_t size) {
    static std::mt19937 generator(std::random_device{}());
    static std::uniform_int_distribution<int> byte(0, 255);
    type result(size);
    for (auto& value : result) value = static_cast<uint8_t>(byte(generator));
    return result;
}

type fromHex(const std::string& text) {
    type result;
    for (size_t i = 0; i < text.size(); i += 2)
        result.push_back(static_cast<uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
    return result;
}

std::string hex(const type& bytes) {
    std::ostringstream result;
    for (auto byte : bytes)
        result << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
    return result.str();
}

type readFile(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot read " + path.string());
    type data{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    if (file.bad()) throw std::runtime_error("Read failed: " + path.string());
    return data;
}

void showArithmetic() {
    using P = PolynomialArithmetic;
    // Проверяет сложение элементов поля через XOR.
    check(P::AddPolynomial(0x57, 0x83) == 0xD4, "Addition");
    // Проверяет умножение с приведением по модулю 0x11B.
    check(P::MultiplyPolynomial(0x57, 0x83, 0x1B) == 0xC1, "Multiplication");
    // Проверяет обратный элемент и равенство a * inverse(a) = 1.
    type_8 inverse = P::InversePolynomial(0x53, 0x1B);
    check(inverse == 0xCA && P::MultiplyPolynomial(0x53, inverse, 0x1B) == 1, "Inverse");
    // Отличает неприводимый модуль от приводимого.
    check(P::IsIrreducible(0x1B) && !P::IsIrreducible(1), "Irreducibility");
    // Проверяет построение коллекции из 30 неприводимых полиномов степени 8.
    const auto moduli = P::GenerateAllIrreduciblePolynomials();
    check(moduli.size() == 30, "30 irreducible polynomials");
    std::cout << "Irreducible polynomials (" << moduli.size() << "): " << hex(moduli) << '\n';
    // Проверяет разложение x^2+x+1 = (x+2)(x+3) над GF(4).
    auto factors = P::FactorizePolynomial(0b111, 0b111);
    std::sort(factors.begin(), factors.end());
    check(factors == std::vector<BigPolynomial>({{2, 1}, {3, 1}}), "Factorization in GF(4)");
    // Проверяет произвольную степень: x^65 распадается на 65 множителей x.
    check(P::FactorizePolynomial(big_type(1) << 65, 0b111) ==
          std::vector<BigPolynomial>(65, {0, 1}), "Degree above 64");
    // Проверяет исключение при попытке найти обратный элемент для нуля.
    expectFailure([] { P::InversePolynomial(0, 0x1B); }, "Inverse of zero");
    // Проверяет требуемое ТЗ исключение при умножении по приводимому модулю.
    expectFailure([] { P::MultiplyPolynomial(1, 2, 1); }, "Reducible modulus: multiply");
    // Проверяет требуемое ТЗ исключение при обращении по приводимому модулю.
    expectFailure([] { P::InversePolynomial(2, 1); }, "Reducible modulus: inverse");
}

void showRijndael() {
    // Сверяет шифрование и дешифрование AES-128 с известным правильным ответом.
    const type plain = fromHex("00112233445566778899aabbccddeeff");
    const type expected = fromHex("69c4e0d86a7b0430d8cdb78070b4c55a");
    RijndaelKeyExpansion expansion;
    Rijndael aes(128, 128, 0x1B, expansion);
    aes.setKey(fromHex("000102030405060708090a0b0c0d0e0f"));
    check(aes.encrypt(plain) == expected && aes.decrypt(expected) == plain, "AES-128 known vector");

    // Проверяет все 9 сочетаний размеров блока и ключа 128/192/256 бит.
    for (size_t blockBits : {128, 192, 256}) {
        for (size_t keyBits : {128, 192, 256}) {
            Rijndael cipher(blockBits, keyBits, 0x1B, expansion);
            cipher.setKey(randomBytes(keyBits / 8));
            type first = randomBytes(blockBits / 8), second = randomBytes(blockBits / 8);
            // Два блока обрабатываются с одними сохранёнными ключами раундов.
            check(cipher.decrypt(cipher.encrypt(first)) == first &&
                  cipher.decrypt(cipher.encrypt(second)) == second,
                  "Rijndael block/key=" + std::to_string(blockBits) + '/' + std::to_string(keyBits));
        }
    }
}

const std::array<const char*, 7> modeNames = {"ECB", "CBC", "PCBC", "CFB", "OFB", "CTR", "RANDOM_DELTA"};
const std::array<const char*, 4> paddingNames = {"Zeros", "ANSI_X923", "PKCS7", "ISO10126"};

void showModesAndFiles() {
    struct Example {
        const char* file;
        CipherMode mode;
        PaddingMode padding;
        size_t blockBits, keyBits;
        type_8 modulus;
        size_t dataSize;
    };
    const Example examples[] = {
        // ECB + Zeros: ровно один блок случайных байтов и текстовый файл.
        {"allocator_red_black_tree_tests.cpp", CipherMode::ECB, PaddingMode::Zeros, 128, 128, 0x1B, 16},
        // CBC + ANSI X.923: пустые данные и изображение JPG.
        {"test_png_kripta.jpg", CipherMode::CBC, PaddingMode::ANSI_X923, 192, 256, 0x1D, 0},
        // PCBC + PKCS7: несколько блоков с некратной длиной и музыка OGG.
        {"test_mp3_kripta.ogg", CipherMode::PCBC, PaddingMode::PKCS7, 256, 192, 0x2B, 65},
        // CFB + ISO10126: один байт и музыка MP3.
        {"test_mp3_kripta2.mp3", CipherMode::CFB, PaddingMode::ISO10126, 128, 256, 0x1D, 1},
        // OFB + PKCS7: данные на байт короче блока и текстовый файл.
        {"allocator_buddies_system.cpp", CipherMode::OFB, PaddingMode::PKCS7, 192, 128, 0x2B, 23},
        // CTR + PKCS7: ровно два блока данных и видео MOV.
        {"test_video_kripta2.MOV", CipherMode::CTR, PaddingMode::PKCS7, 256, 256, 0x1B, 64},
        // RANDOM_DELTA + ISO10126: данные на байт длиннее блока и текстовый файл.
        {"allocator_red_black_tree_tests.cpp", CipherMode::RANDOM_DELTA, PaddingMode::ISO10126, 128, 192, 0x2B, 17}
    };
    const fs::path results = "tests_file/results";
    fs::create_directories(results);
    for (const auto& test : examples) {
        size_t mode = static_cast<size_t>(test.mode), padding = static_cast<size_t>(test.padding);
        fs::path source = fs::path("tests_file") / test.file;
        fs::path restored = results / (std::string(modeNames[mode]) + "_" + test.file);
        fs::path encrypted = restored.string() + ".enc";
        RijndaelKeyExpansion expansion;
        Rijndael cipher(test.blockBits, test.keyBits, test.modulus, expansion);
        type iv = randomBytes(test.blockBits / 8);
        iv.back() |= 1;
        CryptoContext context(cipher, randomBytes(test.keyBits / 8), test.mode, test.padding, iv);
        std::string parameters = std::string(modeNames[mode]) + '/' + paddingNames[padding] + ' ' +
            std::to_string(test.blockBits) + '/' + std::to_string(test.keyBits) +
            " mod=" + hex({test.modulus});

        // Проверяет восстановление случайных байтов с параметрами текущего примера.
        type data = randomBytes(test.dataSize);
        if (test.padding == PaddingMode::Zeros && !data.empty()) data.back() = 1;
        check(context.decrypt(context.encrypt(data).get()).get() == data,
              "Bytes: " + parameters + " size=" + std::to_string(data.size()));

        // Проверяет побайтовое восстановление файла с теми же параметрами.
        context.encrypt(source.string(), encrypted.string()).get();
        context.decrypt(encrypted.string(), restored.string()).get();
        check(readFile(source) == readFile(restored), "File: " + parameters + ' ' + test.file);
    }
}

int main() {
    try {
        auto section = [](const char* title, auto action) {
            std::cout << "\n" << title << '\n';
            int before = failed;
            action();
            std::cout << (failed == before ? "[OK] " : "[FAIL] ") << title << '\n';
        };
        section("1. Polynomial arithmetic", showArithmetic);
        section("2. Rijndael", showRijndael);
        section("3. Modes, padding and files", showModesAndFiles);
    } catch (Error error) {
        std::cerr << "Error: " << static_cast<int>(error) << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    std::cout << "\nPassed: " << passed << "; failed: " << failed << '\n';
    return failed == 0 ? 0 : 1;
}
