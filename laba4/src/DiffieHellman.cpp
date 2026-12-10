#include "DiffieHellman.h"
#include "KeyDerivation.h"
#include "../../lab2/include/algorithms/ModularExponentiation.h"
#include <boost/interprocess/managed_shared_memory.hpp>
#include <boost/interprocess/sync/interprocess_semaphore.hpp>
#include <boost/date_time/posix_time/posix_time.hpp>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <stdexcept>
#include <unistd.h>

namespace {
namespace bip = boost::interprocess;

// Открытые параметры группы 14: https://www.rfc-editor.org/rfc/rfc3526#section-3
// Это константы, а не реализация DH. g=2 порождает подгруппу порядка (p-1)/2.
const BigInteger p(
    "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF");
const BigInteger g = 2;

// В общей памяти только открытые значения A, B и сигналы готовности.
// Секреты a, b и ключи остаются в памяти своего процесса.
struct SharedData {
    char publicAlice[1024]{};
    char publicBob[1024]{};
    bip::interprocess_semaphore aliceReady{0};
    bip::interprocess_semaphore bobReady{0};
    bip::interprocess_semaphore bobFinished{0};
    bip::interprocess_semaphore bobClaimed{1};
};

std::string memoryName(const std::string& session) {
    if (session.empty() || session.size() > 40 ||
        !std::all_of(session.begin(), session.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '_' || ch == '-';
        })) {
        throw std::invalid_argument("Session: use 1..40 letters, digits, '-' or '_'");
    }
    return "laba4_dh_" + session;
}

void waitFor(bip::interprocess_semaphore& semaphore, unsigned int seconds) {
    const auto deadline = boost::posix_time::microsec_clock::universal_time()
                        + boost::posix_time::seconds(seconds);
    if (!semaphore.timed_wait(deadline)) {
        throw std::runtime_error("Timeout waiting for the other process");
    }
}

// Владелец удаляет общую память также при исключении/тайм-ауте.
struct RemoveMemory {
    std::string name;
    ~RemoveMemory() { bip::shared_memory_object::remove(name.c_str()); }
};

void writePublic(char (&buffer)[1024], const BigInteger& value) {
    const std::string text = value.convert_to<std::string>();
    if (text.size() >= sizeof(buffer)) throw std::runtime_error("Public value is too large");
    std::memcpy(buffer, text.c_str(), text.size() + 1);
}

BigInteger readPublic(const char (&buffer)[1024]) {
    const auto end = std::find(std::begin(buffer), std::end(buffer), '\0');
    if (end == std::end(buffer)) throw std::runtime_error("Invalid public value");
    const BigInteger value(std::string(buffer, end));
    if (value <= 1 || value >= p - 1 ||
        ModularExponentiation::calculate(value, (p - 1) / 2, p) != 1) {
        throw std::runtime_error("Public value is outside the DH subgroup");
    }
    return value;
}

void printKey(const char* label, const std::vector<std::uint8_t>& key) {
    std::cout << label << ": ";
    for (std::uint8_t byte : key) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}

void printKeys(const char* role, const BigInteger& secret) {
    std::cout << role << ": shared secret calculated locally\n";
    printKey("DES key (8 bytes, odd parity)", deriveKey(secret, 8));
    printKey("Rijndael key (16 bytes)", deriveKey(secret, 16));
    std::cout << std::flush;
}
} // namespace

BigInteger DiffieHellman::generatePrivateKey(const BigInteger& modulus) {
    if (modulus <= 3) throw std::invalid_argument("Modulus must be greater than 3");
    // До 256 случайных бит; для маленького учебного p выбираем из [2, p-2].
    const auto bits = std::min<std::size_t>(256, boost::multiprecision::msb(BigInteger(modulus - 2)) + 1);
    std::random_device random;
    std::uniform_int_distribution<unsigned int> bit(0, 1);
    while (true) {
        BigInteger candidate = 0;
        for (unsigned int i = 0; i < bits; ++i) {
            candidate <<= 1;
            candidate += bit(random);
        }
        if (candidate >= 2 && candidate <= modulus - 2) return candidate;
    }
}

BigInteger DiffieHellman::calculatePublicValue(const BigInteger& base, const BigInteger& privateKey,
                                              const BigInteger& modulus) {
    if (modulus <= 3 || base <= 1 || base >= modulus - 1 ||
        privateKey < 2 || privateKey > modulus - 2) {
        throw std::invalid_argument("Invalid DH parameters");
    }
    return ModularExponentiation::calculate(base, privateKey, modulus);
}

BigInteger DiffieHellman::calculateSharedSecret(const BigInteger& publicValue,
                                               const BigInteger& privateKey, const BigInteger& modulus) {
    return calculatePublicValue(publicValue, privateKey, modulus);
}

void DiffieHellman::runAlice(const std::string& session, unsigned int timeoutSeconds) {
    const std::string name = memoryName(session);
    bip::managed_shared_memory segment(bip::create_only, name.c_str(), 65536);
    RemoveMemory cleanup{name};
    SharedData* data = segment.construct<SharedData>("exchange")();
    const BigInteger a = generatePrivateKey(p);
    const BigInteger A = calculatePublicValue(g, a, p);
    writePublic(data->publicAlice, A);
    std::cout << "Alice PID=" << getpid() << ", session=" << session
              << "\nPublic parameters: RFC 3526 group 14, p=2048 bits, g=2\n"
              << "Alice public value A=" << A << "\nWaiting for Bob...\n" << std::flush;
    data->aliceReady.post();
    waitFor(data->bobReady, timeoutSeconds);
    const BigInteger B = readPublic(data->publicBob);
    printKeys("Alice", calculateSharedSecret(B, a, p));
    waitFor(data->bobFinished, timeoutSeconds);
}

void DiffieHellman::runBob(const std::string& session, unsigned int timeoutSeconds) {
    const std::string name = memoryName(session);
    bip::managed_shared_memory segment(bip::open_only, name.c_str());
    SharedData* data = segment.find<SharedData>("exchange").first;
    if (!data) throw std::runtime_error("Alice is starting; retry Bob in a moment");
    if (!data->bobClaimed.try_wait()) throw std::runtime_error("Bob has already joined this session");
    waitFor(data->aliceReady, timeoutSeconds);
    const BigInteger A = readPublic(data->publicAlice);
    const BigInteger b = generatePrivateKey(p);
    const BigInteger B = calculatePublicValue(g, b, p);
    writePublic(data->publicBob, B);
    std::cout << "Bob PID=" << getpid() << ", session=" << session
              << "\nBob public value B=" << B << '\n';
    data->bobReady.post();
    printKeys("Bob", calculateSharedSecret(A, b, p));
    data->bobFinished.post();
}

bool DiffieHellman::cleanup(const std::string& session) {
    return bip::shared_memory_object::remove(memoryName(session).c_str());
}
