#include "enclave_self_test.h"

using namespace std;

struct Sm2TestVector {
    const char* P;
    const char* A;
    const char* B;
    const char* X;
    const char* Y;
    const char* Order;
    const char* Cof;
    const char* Msg;
    const char* UserID;
    const char* Priv;
    const char* R;
    const char* S;
};

const Sm2TestVector sm2_sign_verify_test_vectors[] = {
};

static EC_GROUP *create_EC_group(const char *p_hex, const char *a_hex,
                                 const char *b_hex, const char *x_hex,
                                 const char *y_hex, const char *order_hex,
                                 const char *cof_hex)
{
    BIGNUM *p = NULL;
    BIGNUM *a = NULL;
    BIGNUM *b = NULL;
    BIGNUM *g_x = NULL;
    BIGNUM *g_y = NULL;
    BIGNUM *order = NULL;
    BIGNUM *cof = NULL;

    EC_POINT *generator = NULL;
    EC_GROUP *group = NULL;

    int ok = 0;

    if (!BN_hex2bn(&p, p_hex) ||
        !BN_hex2bn(&a, a_hex) ||
        !BN_hex2bn(&b, b_hex))
        goto done;

    group = EC_GROUP_new_curve_GFp(p, a, b, NULL);
    generator = EC_POINT_new(group);
    if (!BN_hex2bn(&g_x, x_hex) ||
        !BN_hex2bn(&g_y, y_hex) ||
        !EC_POINT_set_affine_coordinates(group, generator, g_x, g_y, NULL))
        goto done;

    if (!BN_hex2bn(&order, order_hex) ||
        !BN_hex2bn(&cof, cof_hex) ||
        !EC_GROUP_set_generator(group, generator, order, cof))
        goto done;
    ok = 1;

done:
    BN_free(p);
    BN_free(a);
    BN_free(b);
    BN_free(g_x);
    BN_free(g_y);
    EC_POINT_free(generator);
    BN_free(order);
    BN_free(cof);
    if (!ok)
    {
        EC_GROUP_free(group);
        group = NULL;
    }
    return group;
}

static bool sm2_verify_test(const Sm2TestVector& test_vector)
{
    EC_KEY *ec_key = NULL;
    ECDSA_SIG *ecdsa_sig = NULL;

    uint32_t ecdsa_signiture_max_size = 0;
    uint8_t *signature = NULL;
    uint8_t *tmp_sig_ptr = NULL;
    uint32_t sig_len = 0;

    EC_POINT *pt = NULL;
    EC_GROUP *ec_group = NULL;

    bool ret = false;
    bool result = false;

    auto get_param = [&](const char* hex) {
        string str(hex);
        vector<uint8_t> bytes;
        for (size_t i = 0; i < str.length(); i += 2) {
            string byteString = str.substr(i, 2);
            char byte = (char)strtol(byteString.c_str(), NULL, 16);
            bytes.push_back(byte);
        }
        return bytes;
    };

    auto R_vec = get_param(test_vector.R);
    auto R = R_vec.data();
    auto S_vec = get_param(test_vector.S);
    auto S = S_vec.data();
    auto Priv_vec = get_param(test_vector.Priv);
    auto Priv = Priv_vec.data();

    ec_key = EC_KEY_new();
    if (ec_key == NULL)
    {
        log_e("EC_KEY_new failed.\n");
        goto out;
    }
    ec_group = create_EC_group(test_vector.P,
                               test_vector.A,
                               test_vector.B,
                               test_vector.X,
                               test_vector.Y,
                               test_vector.Order,
                               test_vector.Cof);

    if (ec_group == NULL)
    {
        log_e("create_EC_group failed.\n");
        goto out;
    }

    if (!EC_KEY_set_group(ec_key, ec_group))
    {
        log_e("EC_KEY_set_group failed.\n");
        goto out;
    }

    if (!EC_KEY_set_private_key(ec_key,
                                BN_bin2bn(Priv, Priv_vec.size(),
                                          NULL)))
    {
        log_e("EC_KEY_set_private_key failed.\n");
        goto out;
    }

    pt = EC_POINT_new(ec_group);
    if (pt == NULL)
    {
        log_e("EC_POINT_new failed.\n");
        goto out;
    }

    if (!EC_POINT_mul(ec_group,
                      pt,
                      BN_bin2bn(Priv, Priv_vec.size(), NULL),
                      NULL,
                      NULL,
                      NULL))
    {
        log_e("EC_POINT_mul failed.\n");
        goto out;
    }

    if (!EC_KEY_set_public_key(ec_key, pt))
    {
        log_e("EC_KEY_set_public_key failed.\n");
        goto out;
    }

    ecdsa_sig = ECDSA_SIG_new();
    if (ecdsa_sig == NULL)
    {
        log_e("ECDSA_SIG_new failed.\n");
        goto out;
    }

    ecdsa_signiture_max_size = ECDSA_size(ec_key);
    if (ecdsa_signiture_max_size != 72)
    {
        log_e("ec key error\n");
        goto out;
    }

    signature = (uint8_t *)malloc(ecdsa_signiture_max_size);
    if (signature == NULL)
    {
        log_e("signature malloc failed.\n");
        goto out;
    }

    if (ECDSA_SIG_set0(ecdsa_sig,
                       BN_bin2bn(R, R_vec.size(), NULL),
                       BN_bin2bn(S, S_vec.size(), NULL)) != 1)
    {
        log_e("ECDSA_SIG_set0 failed.\n");
        goto out;
    }

    tmp_sig_ptr = signature;
    sig_len = i2d_ECDSA_SIG(ecdsa_sig, &tmp_sig_ptr);
    if (sig_len <= 0)
    {
        log_e("i2d_ECDSA_SIG failed\n");
        goto out;
    }

    if (sm2_verify(ec_key,
                   EVP_sm3(),
                   (const uint8_t *)test_vector.Msg,
                   strlen(test_vector.Msg),
                   signature,
                   sig_len,
                   &result,
                   (const uint8_t *)(test_vector.UserID),
                   strlen(test_vector.UserID)) != SGX_SUCCESS)
    {
        log_e("sm2_verify failed\n");
        goto out;
    }

    if (result == false)
    {
        log_e("Signature error\n");
        goto out;
    }
    ret = true;

out:
    if (signature)
        free(signature);
    if (ec_key)
        EC_KEY_free(ec_key);
    if (pt)
        EC_POINT_free(pt);
    if (ecdsa_sig)
        ECDSA_SIG_free(ecdsa_sig);
    if (ec_group)
        EC_GROUP_free(ec_group);
    return ret;
}

/***
 * setup1. load key pair
 * setup2. verify msg
 * setup3. compare result
 */
bool sm2_sign_verify_test()
{
    log_i("%s start", __func__);
    int index = 1;
    for (auto &test_vector : sm2_sign_verify_test_vectors)
    {
        if (!sm2_verify_test(test_vector))
        {
            log_e("self test failed");
            log_e("index: %d", index);
            continue;
        }

        index++;
    }

    if (index != sizeof(sm2_sign_verify_test_vectors) / sizeof(sm2_sign_verify_test_vectors[0]) + 1)
    {
        return false;
    }
    log_i("%s end", __func__);
    return true;
}

/***
 * setup1. generate random plaintext
 * setup2. encrypt plaintext
 * setup3. decrypt ciphertext
 * setup3. compare result
 */
bool sm2_crypto_test()
{
    log_i("%s start", __func__);
    int count = 10;

    for (int i = 0; i < count; i++)
    {
        uint16_t rand_len = 0;
        sgx_read_rand((uint8_t *)&rand_len, sizeof(rand_len));
        size_t length = rand_len % 1024 + 1;
        //log_i("sm2_crypto_test length = %lu\n", length);

        // create key
        EC_GROUP *ec_group = EC_GROUP_new_by_curve_name(NID_sm2);
        EC_KEY *ec_key = EC_KEY_new();
        EC_KEY_set_group(ec_key, ec_group);
        EC_KEY_generate_key(ec_key);
        BIO *bio = BIO_new(BIO_s_mem());
        PEM_write_bio_EC_PUBKEY(bio, ec_key);
        PEM_write_bio_ECPrivateKey(bio, ec_key, NULL, NULL, 0, NULL, NULL);

        // encryption
        uint8_t plaintext[length];
        memset(plaintext, 0, length);
        sgx_read_rand(plaintext, length);
        EVP_PKEY *pkey1 = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
        EVP_PKEY_set_alias_type(pkey1, EVP_PKEY_SM2);
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(pkey1, NULL);
        EVP_PKEY_encrypt_init(ectx);
        size_t cipher_len;
        EVP_PKEY_encrypt(ectx, NULL, &cipher_len, plaintext, length);
        uint8_t ciphertext[cipher_len];
        memset(ciphertext, 0, cipher_len);
        EVP_PKEY_encrypt(ectx, ciphertext, &cipher_len, plaintext, length);

        // decryption
        uint8_t _plaintext[length];
        memset(_plaintext, 0, length);
        EVP_PKEY *pkey2 = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        EVP_PKEY_set_alias_type(pkey2, EVP_PKEY_SM2);
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(pkey2, NULL);
        EVP_PKEY_decrypt_init(dctx);
        EVP_PKEY_decrypt(dctx, _plaintext, &length, ciphertext, cipher_len);

        if (memcmp(plaintext, _plaintext, length) != 0)
        {
            log_e("self test failed");
            log_e("[plaintext(%lu)]:", length);
            for (auto &item : plaintext)
                log_i("%02x", item);
            log_i("\n");

            return false;
        }

        EC_GROUP_free(ec_group);
        EC_KEY_free(ec_key);
        BIO_free_all(bio);
        EVP_PKEY_free(pkey1);
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(pkey2);
        EVP_PKEY_CTX_free(dctx);
    }

    log_i("%s end", __func__);
    return true;
}
