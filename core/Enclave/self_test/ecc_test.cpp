#include "enclave_self_test.h"

#include <cstring>

using namespace std;

/**
 * @param Msg message that requires a signature
 * @param Qx Parameter used to generate the public key
 * @param Qy Parameter used to generate the public key
 * @param R Parameter used to concatenate signature
 * @param S Parameter used to concatenate signature
 * @param d Parameter used to generate the private key
 * @param curve EC_key's curve
 * @param digestmode Digest mode to use
 */


struct EccTestVector {
    const char* Msg;
    const char* Qx;
    const char* Qy;
    const char* R;
    const char* S;
    const char* d;
    const char* curve;
    const char* digestmode;
};

const EccTestVector ecc_sign_verify_test_vectors[] = {
};

static int get_curve(int curve)
{
    switch (curve)
    {
    case 224:
        return NID_secp224r1;
    case 256:
        return NID_secp256k1;
    case 384:
        return NID_secp384r1;
    case 521:
        return NID_secp521r1;
    default:
        return NID_undef;
    }
}

static bool ecc_sign_verify(const EccTestVector& test_vector)
{
    /* TODO : ec sign self test was not done */
    EC_KEY *ec_key = NULL;
    ECDSA_SIG *ecdsa_sig = NULL;

    uint32_t ecdsa_signature_max_size = 0;
    uint8_t *_signature = NULL;
    uint8_t *signature = NULL;
    uint8_t *tmp = NULL;
    uint32_t sig_len = 0;

    BIGNUM *Qx = BN_new();
    BIGNUM *Qy = BN_new();
    BIGNUM *R = BN_new();
    BIGNUM *S = BN_new();

    int digestmode = atoi(test_vector.digestmode);
    int curve = atoi(test_vector.curve);
    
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

    auto Msg_vec = get_param(test_vector.Msg);
    auto Msg = Msg_vec.data();

    bool ret = false;
    bool result = false;

    // Get the curve in the test vector and set it in ec_key
    ec_key = EC_KEY_new_by_curve_name(get_curve(curve));
    if (ec_key == NULL)
    {
        goto out;
    }
    ecdsa_sig = ECDSA_SIG_new();
    if (ecdsa_sig == NULL)
    {
        goto out;
    }

    BN_hex2bn(&Qx, test_vector.Qx);
    BN_hex2bn(&Qy, test_vector.Qy);
    BN_hex2bn(&R, test_vector.R);
    BN_hex2bn(&S, test_vector.S);

    // Set the public key of ec_key through Qx and Qy
    if (EC_KEY_set_public_key_affine_coordinates(ec_key, Qx, Qy) != 1)
    {
        log_e("EC_KEY_set_public_key_affine_coordinates failed.\n");
        goto out;
    }
    ecdsa_signature_max_size = ECDSA_size(ec_key);
    {
        if (ecdsa_signature_max_size <= 0)
        {
            log_e("ec key error\n");
            goto out;
        }
    }
    signature = (uint8_t *)malloc(ecdsa_signature_max_size);

    // Concatenate R and S into signature in uint8_t*
    if (ECDSA_SIG_set0(ecdsa_sig, R, S) != 1)
    {
        log_e("ECDSA_SIG_set0 failed.\n");
        goto out;
    }

    tmp = signature;
    sig_len = i2d_ECDSA_SIG(ecdsa_sig, &tmp);
    if (sig_len == 0)
    {
        log_e("i2d_ECDSA_SIG failed\n");
        goto out;
    }

    // Verify the generated signature
    if (ecc_verify(ec_key,
                   get_digestmode(digestmode),
                   Msg,
                   Msg_vec.size(),
                   signature,
                   sig_len,
                   &result) != SGX_SUCCESS)
    {
        log_e("ecc_verify failed\n");
        goto out;
    }

    if (result == false)
    {
        log_e("Signature error\n");
        goto out;
    }

    ret = true;
out:
    if (ec_key)
        EC_KEY_free(ec_key);
    if (ecdsa_sig)
        ECDSA_SIG_free(ecdsa_sig);
    if (Qx)
        BN_free(Qx);
    if (Qy)
        BN_free(Qy);

    memset_s(signature, ecdsa_signature_max_size, 0, ecdsa_signature_max_size);
    SAFE_FREE(signature);

    return ret;
}

/***
 * setup1. load curve
 * setup2. load key pair
 * setup3. verify msg
 * setup4. compare result
 */
bool ecc_sign_verify_test()
{
    log_i("%s start", __func__);
    int index = 1;
    for (auto &test_vector : ecc_sign_verify_test_vectors)
    {
        if (!ecc_sign_verify(test_vector))
        {
            log_e("self test failed");
            log_e("index: %d", index);
            continue;
        }

        index++;
    }

    if (index != sizeof(ecc_sign_verify_test_vectors) / sizeof(ecc_sign_verify_test_vectors[0]) + 1)
    {
        return false;
    }
    log_i("%s end", __func__);
    return true;
}