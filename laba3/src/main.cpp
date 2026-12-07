#include "CryptoContext.h"
#include "Errors.h"
#include "Rijndael/Rijndael.h"
#include "Rijndael/RijndaelKeyExpansion.h"

#include <exception>
#include <filesystem>
#include <iomanip>
#include <iostream>

int main() {
    try {
        RijndaelKeyExpansion expansion;
        Rijndael cipher(128, 128, 0x1B, expansion);
        type key(16, 0x37), iv(16, 0x01);
        CryptoContext context(cipher, key, CipherMode::CBC, PaddingMode::PKCS7, iv);

        const std::string message = "Laboratory 3";
        type data(message.begin(), message.end());
        type encrypted = context.encrypt(data).get();
        type decrypted = context.decrypt(encrypted).get();

        std::cout << "Rijndael-128, CBC, PKCS7\nOriginal: " << message << "\nEncrypted: ";
        for (auto byte : encrypted)
            std::cout << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
        std::cout << std::dec << "\nDecrypted: " << std::string(decrypted.begin(), decrypted.end()) << '\n';

        std::filesystem::create_directories("build/demo");
        context.encrypt("tests_file/test_png_kripta.jpg", "build/demo/encrypted.bin").get();
        context.decrypt("build/demo/encrypted.bin", "build/demo/restored.jpg").get();
        std::cout << "File: tests_file/test_png_kripta.jpg\n"
                  << "Encrypted: build/demo/encrypted.bin\n"
                  << "Restored: build/demo/restored.jpg\n";
    } catch (Error error) {
        std::cerr << "Error: " << static_cast<int>(error) << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
