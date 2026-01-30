#include "enclave_self_test.h"
#include <cstring>

using namespace std;

struct AesGcmTestVector
{
    const char *key;
    const char *plaintext;
    const char *aad;
    const char *iv;
    const char *ciphertext;
    const char *tag;
};

const AesGcmTestVector aes_gcm_crypto_test_vectors[] = {
    {// case1
     "cdb850da94d3b56563897c5961ef3ad8",
     "c16837cb486c04bd30dcae4bcd0bc098",
     "de33e6d20c14796484293dff48caffc784367f4bd7b957512ec026c0abc4a39217af0db35be154c45833b97a0b6454df",
     "841587b7174fb38fb7b3626e",
     "f41a9ba9ff296ebdbe3fdd8b1c27dcdb",
     "506cc2136c15238b0f24f61b520fb5e6"},
    {// case2
     "3be1d5fe92f786d0eee2d830e3507c22",
     "d2e398f74ce4c02f36c65507ac",
     "48bd18b8aeb88d3e90786bf17ef7d7e23362d5cddb9d2d5d2aeedfd637d88973ad1bb80ee0e27b3cb460adb68b767fc354574fa17cabcff7326fc9f1693344c68ed242517687ca204b11d800c3f4e60265b82d99e43d021b5d6b",
     "00cabd0cc8b34bf45d3dd403",
     "bc628d92c7961ce62a7d78c60a",
     "080828887ee53e27"},
    {// case3
     "8adf79d97bf600f2661a388f5e983f34",
     "c8e23a6c8b256856439c3e9c01383812e3842f2c93bb4cea965fda454f285cfb1547b6b26114bbf9289e1c184c526faba5dcec",
     "77b341f83c71d048d9a422d70fb635e3d2dc14b03cc089917540cfd84cced9a0bd3a200af36a97c205380e7f0483d058",
     "5308ed747cd7f02283a57797",
     "e2e99c720427c27c0e2075fc9a57453d8c5de7f9e9d66694418026da8f598c1aa8815748c547fea937194df16743aec3d940c6",
     "46018aac9a5ec9dc05029d0c663c"},
    {// case4
     "37495abb9133deb3fed1c29c713364bd",
     "f49ba75fa91bc00d25928939247a24b9",
     "3baf6b9ea623a4d881a984c3e6dfeb9ffe6d4fe66d37ef577832b52e0892fac415a2695dd04e5dc5328f60945e8ae93c63bdf60469b634f1ca75593abc87e69c2d0670643319581bcbe7b72e75a7ec1a8eb4b8916eb0d2f1cf88",
     "23",
     "f686b17fc839c247690121f507a35bf8",
     "30c931d79cc25b58c151858ba392"},
    {// case5
     "5f41d52b894f659077b23f8609cbaaa94eeeb95258d3f14c",
     "86c0139ebfbc9b39ca0c66b65c826c4e",
     "",
     "f559a8c732c634229619809b",
     "2f4f84b828008b4594aa41692c60f9ad",
     "4f37c23f"},
    {// case6
     "0419d280a95ede28bbcd196461c15f4cd096ae3d1340221a",
     "a2fe17cffc1aad1510c05aa3cc0d0053",
     "",
     "a1ad9a56f8162f63d936bb2f",
     "5282d40702e6f4fcc55c18f86c862c97",
     "cef414ea"},
    {// case7
     "65cddc40db54aea9a182f2263ee37e59c85fcecc94e8c945",
     "210c971b62963be27d48633e07c92af0",
     "980552058a183a98feed8b36e022b3a4bcb18b1c706101c8eb87eaa01586ac4e6d70d4a8f69b6e96569ef7a6d9b1d3c0",
     "650d7dc44b7f90267ed3c2ab",
     "d4a04a08b4de73f94567f1051e6ef433",
     "a733d2bc98d4a1bc"},
    {// case8
     "5945afe17dd686a6eb743188eabd42086c17c2a01a09bc77",
     "c1cceb90b0d5738dde4c827080bd906b",
     "f7d06a6a0488c1a78cfdbe2eefd6ee334a0f720cfc8678fcdb08eaabc3c2f743b4c8bd3ea2bcb35ca5f07bddb50e8ee8",
     "c19870a10452660b2ca1d5d3",
     "e3b24b178090ae25040d499d97196840",
     "c81e535a37aea434"},
    {// case9
     "c2235e29f4189d5ecaf4ec8078bd8f9d2a1659d6a27de8b116c0137ef7fa07d2",
     "50d46abd8d2e16d8ba1f4564766f871b",
     "",
     "e1374f54756eb19a7bd6d4bc",
     "34298441c5b7355115addec0640cad79",
     "e0c66a1482990e95"},
    {// case10
     "0cc76e053172c41c1e16bf6f1b64f05d8b28a3fe0923214a616e7398be384140",
     "69563e3cd5c24cff9376a387bab2994a",
     "ad0feb101d76201182d7eb4f96034cf59b57998b",
     "ce9a1cfbbd75fe666478741c",
     "f2c2ad8d0b0fc03ec87ecad12420e2f3",
     "fbd22101464e1b3af51232a8"},
    {// case11
     "5c9d723f652adf2161eb423c7fc06bb6833c1082b6f474303be85f047c83364d",
     "a33d2690edc76cd5d8ad87405c1a0445",
     "72c964b6dcb58adee3676646803ff1d0bf4dc2a0",
     "b8d8e234883fcea64406a769",
     "c80bf1927e0a0ce88ff02b73f1723164",
     "4ed4776c18a245a537e7f6d4"},
    {// case12
     "30ae230207257fc66b0ac8e8dde274eee2b65a5094ed59a861f29aa48ca52301",
     "9155b54f7e22ba99ded2d01a9910af08",
     "a72ad911cbda40a1a16295715cf7c088375e1616",
     "3afbce7bb80c70b8367f981a",
     "3bf3507dfbedeacaf1a0510632e81be0",
     "775d84dfd9502aa48a13c827"}};

static const EVP_CIPHER *get_block_mode(uint32_t key_length)
{
    switch (key_length)
    {
    case 16:
        return EVP_aes_128_gcm();
    case 24:
        return EVP_aes_192_gcm();
    case 32:
        return EVP_aes_256_gcm();
    default:
        return NULL;
    }
}

static bool aes_gcm_encryption(const AesGcmTestVector& test_vector)
{
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    uint32_t key_len = get_len(test_vector.key);
    uint8_t key[key_len > 0 ? key_len : 1];
    Str2Hex(test_vector.key, key, key_len);

    uint32_t plaintext_len = get_len(test_vector.plaintext);
    uint8_t plaintext[plaintext_len > 0 ? plaintext_len : 1];
    Str2Hex(test_vector.plaintext, plaintext, plaintext_len);

    uint32_t aad_len = get_len(test_vector.aad);
    uint8_t aad[aad_len > 0 ? aad_len : 1];
    Str2Hex(test_vector.aad, aad, aad_len);

    uint32_t iv_len = get_len(test_vector.iv);
    uint8_t iv[iv_len > 0 ? iv_len : 1];
    Str2Hex(test_vector.iv, iv, iv_len);

    uint32_t ciphertext_len = get_len(test_vector.ciphertext);
    uint8_t ciphertext[ciphertext_len > 0 ? ciphertext_len : 1];
    Str2Hex(test_vector.ciphertext, ciphertext, ciphertext_len);

    uint32_t tag_len = get_len(test_vector.tag);
    uint8_t tag[tag_len > 0 ? tag_len : 1];
    Str2Hex(test_vector.tag, tag, tag_len);

    uint8_t _ciphertext[get_len(test_vector.plaintext) + get_len(test_vector.aad)];
    memset(_ciphertext, 0, get_len(test_vector.plaintext) + get_len(test_vector.aad));
    uint8_t _tag[get_len(test_vector.tag)];
    memset(_tag, 0, get_len(test_vector.tag));
    (void)aes_gcm_encrypt(key,
                          _ciphertext,
                          get_block_mode(get_len(test_vector.key)),
                          plaintext,
                          get_len(test_vector.plaintext),
                          aad,
                          get_len(test_vector.aad),
                          iv,
                          get_len(test_vector.iv),
                          _tag,
                          get_len(test_vector.tag));

    return (memcmp(ciphertext, _ciphertext, get_len(test_vector.ciphertext)) == 0 && 
            memcmp(tag, _tag, get_len(test_vector.tag)) == 0);
}

static bool aes_gcm_decryption(const AesGcmTestVector& test_vector)
{
    auto get_len = [](const char* hex) -> uint32_t {
        return (uint32_t)(strlen(hex) / 2);
    };

    uint32_t key_len = get_len(test_vector.key);
    uint8_t key[key_len > 0 ? key_len : 1];
    Str2Hex(test_vector.key, key, key_len);

    uint32_t plaintext_len = get_len(test_vector.plaintext);
    uint8_t plaintext[plaintext_len > 0 ? plaintext_len : 1];
    Str2Hex(test_vector.plaintext, plaintext, plaintext_len);

    uint32_t aad_len = get_len(test_vector.aad);
    uint8_t aad[aad_len > 0 ? aad_len : 1];
    Str2Hex(test_vector.aad, aad, aad_len);

    uint32_t iv_len = get_len(test_vector.iv);
    uint8_t iv[iv_len > 0 ? iv_len : 1];
    Str2Hex(test_vector.iv, iv, iv_len);

    uint32_t ciphertext_len = get_len(test_vector.ciphertext);
    uint8_t ciphertext[ciphertext_len > 0 ? ciphertext_len : 1];
    Str2Hex(test_vector.ciphertext, ciphertext, ciphertext_len);

    uint32_t tag_len = get_len(test_vector.tag);
    uint8_t tag[tag_len > 0 ? tag_len : 1];
    Str2Hex(test_vector.tag, tag, tag_len);

    uint8_t _plaintext[get_len(test_vector.plaintext)];
    memset(_plaintext, 0, get_len(test_vector.plaintext));
    (void)aes_gcm_decrypt(key,
                          _plaintext,
                          get_block_mode(get_len(test_vector.key)),
                          ciphertext,
                          get_len(test_vector.ciphertext),
                          aad,
                          get_len(test_vector.aad),
                          iv,
                          get_len(test_vector.iv),
                          tag,
                          get_len(test_vector.tag));

    return (memcmp(plaintext, _plaintext, get_len(test_vector.plaintext)) == 0);
}

/***
 * setup1. load key, iv, aad
 * setup2. decrypt ciphertext or encrypt plaintext
 * setup3. compare mac and crypto result
 */
bool aes_gcm_crypto_test()
{
    log_i("%s start", __func__);
    int index = 1;
    for (const auto &test_vector : aes_gcm_crypto_test_vectors)
    {
        if (!aes_gcm_encryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[aad]: [%s]", test_vector.aad);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            log_e("[tag]: [%s]", test_vector.tag);
            continue;
        }

        if (!aes_gcm_decryption(test_vector))
        {
            log_e("self test failed");
            log_e("[key]: [%s]", test_vector.key);
            log_e("[plaintext]: [%s]", test_vector.plaintext);
            log_e("[aad]: [%s]", test_vector.aad);
            log_e("[iv]: [%s]", test_vector.iv);
            log_e("[ciphertext]: [%s]", test_vector.ciphertext);
            log_e("[tag]: [%s]", test_vector.tag);
            continue;
        }

        index++;
    }

    if (index != sizeof(aes_gcm_crypto_test_vectors) / sizeof(aes_gcm_crypto_test_vectors[0]) + 1)
    {
        return false;
    }
    log_i("%s end", __func__);
    return true;
}
