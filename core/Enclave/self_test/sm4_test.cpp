#include "enclave_self_test.h"
#include <cstring>

using namespace std;

struct Sm4TestVector {
    const char* key;
    const char* plaintext;
    const char* iv;
    const char* ciphertext;
};

const Sm4TestVector sm4_ctr_crypto_test_vectors[] = {
    {// case1
     "0123456789abcdeffedcba9876543210",
     "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb",
     "000102030405060708090a0b0c0d0e0f",
     "ac3236cb970cc20791364c395a1342d1a3cbc1878c6f30cd074cce385cdd70c7f234bc0e24c11980fd1286310ce37b926e02fcd0faa0baf38b2933851d824514"},
    {// case2
     "fedcba98765432100123456789abcdef",
     "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccddddddddddddddddeeeeeeeeeeeeeeeeffffffffffffffffaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb",
     "000102030405060708090a0b0c0d0e0f",
     "5dcccd25b95ab07417a08512ee160e2f8f661521cbbab44cc87138445bc29e5c0ae0297205d62704173b21239b887f6c8cb5b800917a2488284bde9e16ea2906"}};

const Sm4TestVector sm4_cbc_crypto_test_vectors[] = {
    {// case1
     "0123456789abcdeffedcba9876543210",
     "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
     "000102030405060708090a0b0c0d0e0f",
     "78ebb11cc40b0a48312aaeb2040244cb4cb7016951909226979b0d15dc6a8f6d"},
    {// case2
     "fedcba98765432100123456789abcdef",
     "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffffaaaaaaaabbbbbbbb",
     "000102030405060708090a0b0c0d0e0f",
     "0d3a6ddc2d21c698857215587b7bb59a91f2c147911a4144665e1fa1d40bae38"}};

static bool sm4_ctr_encryption(const Sm4TestVector& test_vector)
{
    auto get_param = [](const char* hex) -> shared_ptr<uint8_t> {
        int len = strlen(hex) / 2;
        shared_ptr<uint8_t> value(new uint8_t[len]);
        Str2Hex(hex, &*value, len);
        return value;
    };
    
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    auto key = get_param(test_vector.key);
    auto plaintext = get_param(test_vector.plaintext);
    auto iv = get_param(test_vector.iv);
    auto ciphertext = get_param(test_vector.ciphertext);

    uint8_t _ciphertext[get_len(test_vector.plaintext)];
    memset(_ciphertext, 0, get_len(test_vector.plaintext));
    (void)sm4_ctr_encrypt(&*key,
                          _ciphertext,
                          &*plaintext,
                          get_len(test_vector.plaintext),
                          &*iv);

    return (memcmp(&*ciphertext, _ciphertext, get_len(test_vector.ciphertext)) == 0);
}

static bool sm4_ctr_decryption(const Sm4TestVector& test_vector)
{
    auto get_param = [](const char* hex) -> shared_ptr<uint8_t> {
        int len = strlen(hex) / 2;
        shared_ptr<uint8_t> value(new uint8_t[len]);
        Str2Hex(hex, &*value, len);
        return value;
    };
    
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    auto key = get_param(test_vector.key);
    auto plaintext = get_param(test_vector.plaintext);
    auto iv = get_param(test_vector.iv);
    auto ciphertext = get_param(test_vector.ciphertext);

    uint8_t _plaintext[get_len(test_vector.plaintext)];
    memset(_plaintext, 0, get_len(test_vector.plaintext));
    (void)sm4_ctr_decrypt(&*key,
                          _plaintext,
                          &*ciphertext,
                          get_len(test_vector.plaintext),
                          &*iv);

    return (memcmp(&*plaintext, _plaintext, get_len(test_vector.plaintext)) == 0);
}

static bool sm4_cbc_encryption(const Sm4TestVector& test_vector)
{
    auto get_param = [](const char* hex) -> shared_ptr<uint8_t> {
        int len = strlen(hex) / 2;
        shared_ptr<uint8_t> value(new uint8_t[len]);
        Str2Hex(hex, &*value, len);
        return value;
    };
    
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    auto key = get_param(test_vector.key);
    auto plaintext = get_param(test_vector.plaintext);
    auto iv = get_param(test_vector.iv);
    auto ciphertext = get_param(test_vector.ciphertext);

    uint8_t _ciphertext[get_len(test_vector.plaintext)];
    memset(_ciphertext, 0, get_len(test_vector.plaintext));
    (void)sm4_cbc_encrypt(&*key,
                          _ciphertext,
                          &*plaintext,
                          get_len(test_vector.plaintext),
                          &*iv);

    return (memcmp(&*ciphertext, _ciphertext, get_len(test_vector.ciphertext)) == 0);
}

static bool sm4_cbc_decryption(const Sm4TestVector& test_vector)
{
    auto get_param = [](const char* hex) -> shared_ptr<uint8_t> {
        int len = strlen(hex) / 2;
        shared_ptr<uint8_t> value(new uint8_t[len]);
        Str2Hex(hex, &*value, len);
        return value;
    };
    
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    auto key = get_param(test_vector.key);
    auto plaintext = get_param(test_vector.plaintext);
    auto iv = get_param(test_vector.iv);
    auto ciphertext = get_param(test_vector.ciphertext);

    uint8_t _plaintext[get_len(test_vector.plaintext)];
    memset(_plaintext, 0, get_len(test_vector.plaintext));
    (void)sm4_cbc_decrypt(&*key,
                          _plaintext,
                          &*ciphertext,
                          get_len(test_vector.plaintext) + get_len(test_vector.iv),
                          &*iv);

    return (memcmp(&*plaintext, _plaintext, get_len(test_vector.plaintext)) == 0);
}

/***
 * setup1. load key, iv, aad
 * setup2. decrypt ciphertext or encrypt plaintext
 * setup3. compare mac and crypto result
 */
bool sm4_crypto_test()
{
    log_i("%s start", __func__);
    int index = 1;

    for (const auto &test_vector : sm4_ctr_crypto_test_vectors)
    {
        if (!sm4_ctr_encryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            continue;
        }

        if (!sm4_ctr_decryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            continue;
        }

        index++;
    }
    for (const auto &test_vector : sm4_cbc_crypto_test_vectors)
    {
        if (!sm4_cbc_encryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            continue;
        }

        if (!sm4_cbc_decryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            continue;
        }

        index++;
    }

    if (index != sizeof(sm4_ctr_crypto_test_vectors)/sizeof(sm4_ctr_crypto_test_vectors[0]) + 
                 sizeof(sm4_cbc_crypto_test_vectors)/sizeof(sm4_cbc_crypto_test_vectors[0]) + 1)
    {
        return false;
    }
    log_i("%s end", __func__);
    return true;
}
