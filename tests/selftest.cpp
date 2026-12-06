/* ATECC608 simulator self-test: NIST vectors, persistence, two-device interop. */

#include "atecc608_sim.h"
#include "uECC.h"
#include "sha256.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, name) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL: %s (line %d)\n", name, __LINE__); } \
} while (0)

static void toHex(const uint8_t *p, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", p[i]);
    out[2 * n] = 0;
}

static bool hexEq(const uint8_t *digest, const char *expected) {
    char hex[65];
    toHex(digest, 32, hex);
    return strcmp(hex, expected) == 0;
}

/* HKDF-SHA256 computed here from scratch, so the simulator's atcab_kdf is
 * checked against a second implementation rather than against itself. */
static void refHmacSha256(const uint8_t *key, size_t keyLen,
                          const uint8_t *msg, size_t msgLen, uint8_t *out) {
    uint8_t k[64], ipad[64], opad[64], inner[32];
    SHA256_CTX ctx;
    memset(k, 0, sizeof(k));
    if (keyLen > 64) {
        sha256_init(&ctx); sha256_update(&ctx, key, keyLen); sha256_final(&ctx, k);
    } else {
        memcpy(k, key, keyLen);
    }
    for (int i = 0; i < 64; i++) { ipad[i] = (uint8_t)(k[i] ^ 0x36); opad[i] = (uint8_t)(k[i] ^ 0x5C); }
    sha256_init(&ctx); sha256_update(&ctx, ipad, 64);
    if (msgLen) sha256_update(&ctx, msg, msgLen);
    sha256_final(&ctx, inner);
    sha256_init(&ctx); sha256_update(&ctx, opad, 64); sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

/* salt = 0, info = message, one 32-byte expand block */
static void refHkdf(const uint8_t *secret, const uint8_t *info, size_t infoLen, uint8_t *out) {
    uint8_t zeros[32] = {0}, prk[32], block[129];
    refHmacSha256(zeros, 32, secret, 32, prk);
    memcpy(block, info, infoLen);
    block[infoLen] = 0x01;
    refHmacSha256(prk, 32, block, infoLen + 1, out);
}

/* --- host-side scalar multiplication of a PUBLIC point (the MCU-side
 * "Pin = v * peer_pub" step; on ESP32 firmware this is mbedTLS ecp_mul).
 * uECC cannot do it: shared_secret outputs only the X coordinate and its
 * constant-time path returns zero for scalar 1. OpenSSL on the host instead.
 * The point mult is on public data either way — no security in it. --- */
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>

static void testPointMult(const uint8_t *scalarBE32, const uint8_t *pointBE64,
                          uint8_t *outBE64) {
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *k = BN_bin2bn(scalarBE32, 32, nullptr);
    BIGNUM *px = BN_bin2bn(pointBE64, 32, nullptr);
    BIGNUM *py = BN_bin2bn(pointBE64 + 32, 32, nullptr);
    EC_POINT *P = EC_POINT_new(grp);
    EC_POINT *R = EC_POINT_new(grp);
    EC_POINT_set_affine_coordinates(grp, P, px, py, nullptr);
    EC_POINT_mul(grp, R, nullptr, P, k, nullptr);
    if (EC_POINT_is_at_infinity(grp, R)) {
        memset(outBE64, 0, 64);
    } else {
        BIGNUM *rx = BN_new(), *ry = BN_new();
        EC_POINT_get_affine_coordinates(grp, R, rx, ry, nullptr);
        BN_bn2binpad(rx, outBE64, 32);
        BN_bn2binpad(ry, outBE64 + 32, 32);
        BN_free(rx);
        BN_free(ry);
    }
    EC_POINT_free(P);
    EC_POINT_free(R);
    BN_free(px);
    BN_free(py);
    BN_free(k);
    EC_GROUP_free(grp);
}

int main() {
    char directory[] = "/tmp/atecc608-selftest.XXXXXX";
    if (!mkdtemp(directory)) {
        perror("Create self-test directory");
        return 1;
    }
    const std::string pathA = std::string(directory) + "/chip-a.bin";
    const std::string pathB = std::string(directory) + "/chip-b.bin";
    const std::string pathATmp = pathA + ".tmp";
    const std::string pathBTmp = pathB + ".tmp";

    uint8_t pubA[64], pubB[64], sig[64], sig2[64], digest[32], r[32];
    uint8_t serialA[9], serialB[9], buf[64];

    /* S0: calls before init fail */
    CHECK(atcab_sign(0, digest, sig) == ATCA_GEN_FAIL, "sign before init");
    CHECK(atcab_read_serial_number(serialA) == ATCA_GEN_FAIL, "serial before init");
    CHECK(atcab_random(NULL) == ATCA_BAD_PARAM, "random NULL param");

    /* S1: init device A, serial format */
    CHECK(atcab_sim_attach(pathA.c_str()) == ATCA_SUCCESS, "attach A");
    CHECK(atcab_init(NULL) == ATCA_SUCCESS, "init A");
    CHECK(atcab_read_serial_number(serialA) == ATCA_SUCCESS, "read serial A");
    CHECK(serialA[0] == 0x01 && serialA[1] == 0x23 && serialA[4] == 0xEE, "serial layout");
    bool tailRandom = false;
    for (int i = 0; i < 9; i++)
        if (i != 0 && i != 1 && i != 4 && serialA[i]) tailRandom = true;
    CHECK(tailRandom, "serial tail random");

    /* S2: serial stable across release/re-init */
    CHECK(atcab_release() == ATCA_SUCCESS, "release A");
    CHECK(atcab_init(NULL) == ATCA_SUCCESS, "re-init A");
    CHECK(atcab_read_serial_number(buf) == ATCA_SUCCESS && memcmp(buf, serialA, 9) == 0,
          "serial persists");

    /* S3: SHA-256 NIST vectors */
    CHECK(atcab_sha(3, (const uint8_t *)"abc", digest) == ATCA_SUCCESS &&
          hexEq(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "sha256(abc)");
    CHECK(atcab_sha(0, (const uint8_t *)"", digest) == ATCA_SUCCESS &&
          hexEq(digest, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
          "sha256(empty)");
    CHECK(atcab_sha(56, (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                    digest) == ATCA_SUCCESS &&
          hexEq(digest, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
          "sha256(multiblock)");

    /* S4: RNG */
    uint8_t r1[32], r2[32];
    CHECK(atcab_random(r1) == ATCA_SUCCESS && atcab_random(r2) == ATCA_SUCCESS &&
          memcmp(r1, r2, 32) != 0, "random differs");
    bool nz = false;
    for (int i = 0; i < 32; i++) if (r1[i]) nz = true;
    CHECK(nz, "random nonzero");
    atcab_sim_seed_rng(0x1234);
    atcab_random(r1);
    atcab_sim_seed_rng(0x1234);
    atcab_random(r2);
    CHECK(memcmp(r1, r2, 32) == 0, "seeded rng reproducible");

    /* S5: keygen */
    CHECK(atcab_genkey(0, pubA) == ATCA_SUCCESS, "genkey slot 0");
    CHECK(uECC_valid_public_key(pubA, uECC_secp256r1()) == 1, "pubkey on curve");
    CHECK(atcab_get_pubkey(0, buf) == ATCA_SUCCESS && memcmp(buf, pubA, 64) == 0,
          "get_pubkey matches genkey");
    CHECK(atcab_get_pubkey(3, buf) == ATCA_GEN_FAIL, "get_pubkey empty slot fails");

    /* S6: sign/verify */
    const uint8_t *msg = (const uint8_t *)"mesh auth test message";
    CHECK(atcab_sha(23, msg, digest) == ATCA_SUCCESS, "sha digest for sign");
    CHECK(atcab_sign(0, digest, sig) == ATCA_SUCCESS, "sign");
    bool verified = false;
    CHECK(atcab_verify_extern(digest, sig, pubA, &verified) == ATCA_SUCCESS && verified,
          "verify ok");
    digest[0] ^= 0x01;
    CHECK(atcab_verify_extern(digest, sig, pubA, &verified) == ATCA_SUCCESS && !verified,
          "verify tampered digest fails");
    digest[0] ^= 0x01;
    sig[0] ^= 0x01;
    CHECK(atcab_verify_extern(digest, sig, pubA, &verified) == ATCA_SUCCESS && !verified,
          "verify tampered sig fails");
    sig[0] ^= 0x01;
    CHECK(atcab_verify_extern(digest, sig, pubA, NULL) == ATCA_BAD_PARAM,
          "verify NULL param");
    /* off-curve public key must never verify, however valid the signature */
    uint8_t badKey[64];
    memcpy(badKey, pubA, 64);
    badKey[63] ^= 0x01;   /* almost certainly off-curve */
    CHECK(atcab_verify_extern(digest, sig, badKey, &verified) == ATCA_SUCCESS && !verified,
          "verify rejects off-curve key");

    /* S7: random nonce per signature (like the real chip's TRNG-based Sign) */
    CHECK(atcab_sign(0, digest, sig2) == ATCA_SUCCESS, "sign again");
    CHECK(atcab_verify_extern(digest, sig2, pubA, &verified) == ATCA_SUCCESS && verified,
          "verify second signature");

    /* S8: ECDH both directions agree */
    uint8_t pub1[64], s0[32], s1[32];
    CHECK(atcab_genkey(1, pub1) == ATCA_SUCCESS, "genkey slot 1");
    CHECK(atcab_ecdh(0, pub1, s0) == ATCA_SUCCESS && atcab_ecdh(1, pubA, s1) == ATCA_SUCCESS,
          "ecdh both directions");
    CHECK(memcmp(s0, s1, 32) == 0, "ecdh secrets match");
    nz = false;
    for (int i = 0; i < 32; i++) if (s0[i]) nz = true;
    CHECK(nz, "ecdh secret nonzero");
    uint8_t badPub[64];
    memcpy(badPub, pub1, 64);
    badPub[63] ^= 0x01;   /* almost certainly off-curve */
    CHECK(atcab_ecdh(0, badPub, s0) == ATCA_BAD_PARAM, "ecdh rejects bad point");

    /* S9: key slots are write-only */
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 0, 0, buf, 32) == ATCA_GEN_FAIL,
          "key slot read blocked");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 0, 0, digest, 32) == ATCA_GEN_FAIL,
          "key slot write blocked");

    /* S10: data slots */
    for (int i = 0; i < 32; i++) digest[i] = (uint8_t)(i * 7 + 1);
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 5, 0, digest, 32) == ATCA_SUCCESS,
          "slot 5 write");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 5, 8, buf, 16) == ATCA_SUCCESS &&
          memcmp(buf, digest + 8, 16) == 0, "slot 5 offset read");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 5, 30, digest, 4) == ATCA_BAD_PARAM,
          "slot bounds reject");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 16, 0, digest, 4) == ATCA_BAD_PARAM,
          "slot id reject");

    /* S11: counters */
    uint32_t c = 99;
    CHECK(atcab_counter_read(0, &c) == ATCA_SUCCESS && c == 0, "counter starts 0");
    for (int i = 0; i < 5; i++) atcab_counter_increment(0, &c);
    CHECK(c == 5, "counter increments");
    /* pinned to silicon, not the macro: index 2 must not exist */
    CHECK(atcab_counter_read(2, &c) == ATCA_BAD_PARAM, "counter id reject");

    /* S12: persistence across release/re-init */
    uint8_t pub2[64];
    const uint8_t marker[] = "NODE-A-IDENTITY";
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 7, 0, marker, sizeof(marker)) == ATCA_SUCCESS,
          "slot 7 marker write");
    CHECK(atcab_genkey(2, pub2) == ATCA_SUCCESS, "genkey slot 2");
    atcab_counter_increment(1, &c);
    atcab_release();
    atcab_init(NULL);
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 7, 0, buf, sizeof(marker)) == ATCA_SUCCESS &&
          memcmp(buf, marker, sizeof(marker)) == 0, "marker persists");
    CHECK(atcab_get_pubkey(2, buf) == ATCA_SUCCESS && memcmp(buf, pub2, 64) == 0,
          "key persists");
    CHECK(atcab_counter_read(1, &c) == ATCA_SUCCESS && c == 1, "counter persists");
    CHECK(atcab_read_serial_number(buf) == ATCA_SUCCESS && memcmp(buf, serialA, 9) == 0,
          "serial persists");

    /* S13: device B differs, cross-device sign/verify + ECDH */
    atcab_sim_attach(pathB.c_str());
    atcab_init(NULL);
    CHECK(atcab_read_serial_number(serialB) == ATCA_SUCCESS && memcmp(serialA, serialB, 9) != 0,
          "two devices distinct serials");
    CHECK(atcab_genkey(0, pubB) == ATCA_SUCCESS, "genkey B slot 0");
    const uint8_t *msgB = (const uint8_t *)"message from B";
    uint8_t digestB[32], sigB[64], sB[32];
    atcab_sha(15, msgB, digestB);
    CHECK(atcab_sign(0, digestB, sigB) == ATCA_SUCCESS, "B signs");
    CHECK(atcab_ecdh(0, pubA, sB) == ATCA_SUCCESS, "B ecdh with A pubkey");

    atcab_sim_attach(pathA.c_str());
    atcab_init(NULL);
    CHECK(atcab_verify_extern(digestB, sigB, pubB, &verified) == ATCA_SUCCESS && verified,
          "A verifies B signature");
    uint8_t sA[32];
    CHECK(atcab_ecdh(0, pubB, sA) == ATCA_SUCCESS && memcmp(sA, sB, 32) == 0,
          "cross-device ecdh match");

    /* S14: config/OTP zones */
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_CONFIG, 0, 0, buf, 4) == ATCA_SUCCESS &&
          memcmp(buf, serialA, 4) == 0, "config zone SN bytes 0-3");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_CONFIG, 0, 8, buf, 5) == ATCA_SUCCESS &&
          memcmp(buf, serialA + 4, 5) == 0, "config zone SN bytes 8-12");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_CONFIG, 0, 0, digest, 4) == ATCA_GEN_FAIL,
          "config write blocked");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_OTP, 0, 0, digest, 32) == ATCA_SUCCESS &&
          atcab_read_bytes_zone(ATCA_ZONE_OTP, 0, 0, buf, 32) == ATCA_SUCCESS &&
          memcmp(buf, digest, 32) == 0, "otp roundtrip");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_CONFIG, 0, 127, buf, 1) == ATCA_SUCCESS &&
          atcab_read_bytes_zone(ATCA_ZONE_CONFIG, 0, 127, buf, 2) == ATCA_BAD_PARAM,
          "config end boundary");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_CONFIG, 0, 1, buf, SIZE_MAX) == ATCA_BAD_PARAM,
          "config read rejects overflowing range");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_OTP, 0, 1, buf, SIZE_MAX) == ATCA_BAD_PARAM,
          "otp read rejects overflowing range");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_OTP, 0, SIZE_MAX, buf, 1) == ATCA_BAD_PARAM,
          "otp write rejects overflowing range");

    /* S15: factory reset */
    atcab_sim_factory_reset();
    CHECK(atcab_counter_read(0, &c) == ATCA_SUCCESS && c == 0, "reset clears counters");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 5, 0, buf, 32) == ATCA_SUCCESS, "read slot 5");
    bool zeroed = true;
    for (int i = 0; i < 32; i++) if (buf[i]) zeroed = false;
    CHECK(zeroed, "reset clears slots");
    (void)r;

    /* S16: attach invalidates the session, so stale state can't be written
     * to the newly attached file */
    atcab_sim_attach(pathB.c_str());
    CHECK(atcab_read_serial_number(buf) == ATCA_GEN_FAIL, "attach invalidates session");
    CHECK(atcab_init(NULL) == ATCA_SUCCESS, "re-init after attach");
    CHECK(atcab_read_serial_number(buf) == ATCA_SUCCESS && memcmp(buf, serialB, 9) == 0,
          "attach switched device");

    /* S17: ECDH into TempKey, KDF out of it — the shared secret never reaches
     * the host. This is the path the mesh auth design needs. */
    uint8_t pubA2[64], rawA[32], keyA[32], keyB[32], expected[32], other[32], slotCopy[32];
    static const uint8_t INFO1[] = "epoch-1";
    static const uint8_t INFO2[] = "epoch-2";
    /* the info length rides in the top byte of details, the message location
     * (INPUT) in the low byte — cryptoauthlib packs it, silicon requires it */
    const uint32_t det1 = KDF_DETAILS_HKDF_MSG_LOC_INPUT |
                          ((uint32_t)(sizeof(INFO1) - 1u) << 24);
    const uint32_t det2 = KDF_DETAILS_HKDF_MSG_LOC_INPUT |
                          ((uint32_t)(sizeof(INFO2) - 1u) << 24);
    const uint8_t kdfOut = KDF_MODE_ALG_HKDF | KDF_MODE_SOURCE_TEMPKEY | KDF_MODE_TARGET_OUTPUT;

    atcab_sim_attach(pathA.c_str());
    atcab_init(NULL);
    CHECK(atcab_genkey(0, pubA2) == ATCA_SUCCESS, "A rekey for KDF tests");
    /* host-visible variant, only so the test can compute the expected HKDF */
    CHECK(atcab_ecdh(0, pubB, rawA) == ATCA_SUCCESS, "A ecdh to host for reference");

    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pubB, NULL, NULL) == ATCA_SUCCESS, "ecdh into TempKey");
    CHECK(atcab_kdf(kdfOut, 0, det1, INFO1, keyA, NULL) == ATCA_SUCCESS, "kdf out of TempKey");

    refHkdf(rawA, INFO1, sizeof(INFO1) - 1u, expected);
    CHECK(memcmp(keyA, expected, 32) == 0, "kdf matches HKDF-SHA256(salt=0, info)");
    CHECK(memcmp(keyA, rawA, 32) != 0, "kdf output is not the raw secret");

    /* the same secret can be aimed at a data slot instead of TempKey */
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_EEPROM_SLOT,
                          (uint16_t)(5u << 8), pubB, NULL, NULL) == ATCA_SUCCESS,
          "ecdh into data slot");
    CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 5, 0, slotCopy, 32) == ATCA_SUCCESS &&
          memcmp(slotCopy, rawA, 32) == 0, "slot holds the shared secret");

    /* the peer derives the identical key from its own side of the exchange */
    atcab_sim_attach(pathB.c_str());
    atcab_init(NULL);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pubA2, NULL, NULL) == ATCA_SUCCESS, "B ecdh into TempKey");
    CHECK(atcab_kdf(kdfOut, 0, det1, INFO1, keyB, NULL) == ATCA_SUCCESS, "B kdf out of TempKey");
    CHECK(memcmp(keyA, keyB, 32) == 0, "both nodes derive the same key");
    CHECK(memcmp(keyB, rawA, 32) != 0, "derived key differs from the secret");

    /* a different info value yields an independent key from the same secret */
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pubA2, NULL, NULL) == ATCA_SUCCESS, "B ecdh again");
    CHECK(atcab_kdf(kdfOut, 0, det2, INFO2, other, NULL) == ATCA_SUCCESS, "kdf second info");
    CHECK(memcmp(other, keyB, 32) != 0, "different info gives a different key");

    /* --- epoch rotation: the mesh rekey chain. The MCU multiplies the epoch
     * counter into the PEER's public key (public data — here host-side via
     * uECC), the chip consumes the rotated point and hashes it in place.
     * uECC_shared_secret yields only X(v*P); decompression rebuilds the point,
     * and either sign of Y gives the same ECDH secret. Same v on both sides
     * -> same key; rotated v -> new key. --- */
    uint8_t scalar1[32] = {0}, scalar2[32] = {0};
    scalar1[31] = 1;
    scalar2[31] = 2;
    uint8_t pin1[64], pin2[64], pinA1[64], pinA2[64], keyA2[32], keyB2[32];
    testPointMult(scalar1, pubB, pin1);
    CHECK(memcmp(pin1, pubB, 32) == 0, "1*P has P's X coordinate");
    testPointMult(scalar2, pubB, pin2);

    atcab_sim_attach(pathA.c_str());
    atcab_init(NULL);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pin1, NULL, NULL) == ATCA_SUCCESS, "A epoch1 ecdh");
    CHECK(atcab_kdf(kdfOut, 0, det1, INFO1, keyA, NULL) == ATCA_SUCCESS, "A epoch1 kdf");
    /* reference: the sim's host-visible ecdh exposes the TempKey secret, so
     * K must equal HKDF(X(d_A * (v*P_B))) exactly */
    uint8_t rawRef[32];
    CHECK(atcab_ecdh(0, pin1, rawRef) == ATCA_SUCCESS, "A ecdh host reference");
    refHkdf(rawRef, INFO1, sizeof(INFO1) - 1u, expected);
    CHECK(memcmp(keyA, expected, 32) == 0, "K = HKDF of the scaled secret");

    atcab_sim_attach(pathB.c_str());
    atcab_init(NULL);
    testPointMult(scalar1, pubA2, pinA1);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pinA1, NULL, NULL) == ATCA_SUCCESS, "B epoch1 ecdh");
    CHECK(atcab_kdf(kdfOut, 0, det1, INFO1, keyB, NULL) == ATCA_SUCCESS, "B epoch1 kdf");
    CHECK(memcmp(keyA, keyB, 32) == 0, "same v on both sides -> same key");

    atcab_sim_attach(pathA.c_str());
    atcab_init(NULL);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pin2, NULL, NULL) == ATCA_SUCCESS, "A epoch2 ecdh");
    CHECK(atcab_kdf(kdfOut, 0, det2, INFO2, keyA2, NULL) == ATCA_SUCCESS, "A epoch2 kdf");
    atcab_sim_attach(pathB.c_str());
    atcab_init(NULL);
    testPointMult(scalar2, pubA2, pinA2);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pinA2, NULL, NULL) == ATCA_SUCCESS, "B epoch2 ecdh");
    CHECK(atcab_kdf(kdfOut, 0, det2, INFO2, keyB2, NULL) == ATCA_SUCCESS, "B epoch2 kdf");
    CHECK(memcmp(keyA2, keyB2, 32) == 0, "epoch2 keys agree");
    CHECK(memcmp(keyA2, keyA, 32) != 0, "epoch rotation changes the key");
    CHECK(memcmp(keyA2, keyB, 32) != 0, "mismatched v gives different keys");

    /* a details byte without MSG_LOC_INPUT must fail: silicon would read the
     * message from a data slot instead of the caller's buffer */
    atcab_sim_attach(pathA.c_str());
    atcab_init(NULL);
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY,
                          0, pin1, NULL, NULL) == ATCA_SUCCESS, "ecdh for msgloc test");
    CHECK(atcab_kdf(kdfOut, 0, (uint32_t)(sizeof(INFO1) - 1u) << 24, INFO1, other, NULL)
          == ATCA_BAD_PARAM, "kdf without MSG_LOC_INPUT rejected");

    /* TempKey is volatile: a fresh init drops it and the KDF has nothing to use */
    atcab_init(NULL);
    CHECK(atcab_kdf(kdfOut, 0, det1, INFO1, other, NULL) == ATCA_GEN_FAIL,
          "kdf without a source secret fails");

    /* modes silicon has but the sim does not model must fail loudly, not quietly */
    CHECK(atcab_kdf(KDF_MODE_ALG_PRF | KDF_MODE_SOURCE_TEMPKEY | KDF_MODE_TARGET_OUTPUT,
                    0, det1, INFO1, other, NULL) == ATCA_GEN_FAIL, "prf mode unsupported");
    CHECK(atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_OUTPUT_ENC,
                          0, pubA2, NULL, NULL) == ATCA_GEN_FAIL, "encrypted ecdh unsupported");

    /* An unwritable staging path must leave the current state and backing file intact. */
    const uint8_t savedData[32] = {0x42};
    const uint8_t replacement[32] = {0x24};
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 7, 0, savedData, sizeof(savedData)) == ATCA_SUCCESS,
          "save data before storage failure");
    CHECK(atcab_write_bytes_zone(ATCA_ZONE_OTP, 0, 0, savedData, sizeof(savedData)) == ATCA_SUCCESS,
          "save OTP before storage failure");
    bool storageBlocked = mkdir(pathATmp.c_str(), 0700) == 0;
    CHECK(storageBlocked, "block storage writes");
    if (storageBlocked) {
        c = 99;
        CHECK(atcab_counter_increment(0, &c) == ATCA_GEN_FAIL && c == 99 &&
              atcab_counter_read(0, &c) == ATCA_SUCCESS && c == 0,
              "failed increment preserves the counter and output buffer");
        memcpy(buf, pubA2, sizeof(pubA2));
        CHECK(atcab_genkey(0, buf) == ATCA_GEN_FAIL && memcmp(buf, pubA2, sizeof(pubA2)) == 0 &&
              atcab_get_pubkey(0, buf) == ATCA_SUCCESS && memcmp(buf, pubA2, sizeof(pubA2)) == 0,
              "failed key generation preserves the current key and output buffer");
        CHECK(atcab_write_bytes_zone(ATCA_ZONE_DATA, 7, 0, replacement, sizeof(replacement)) == ATCA_GEN_FAIL,
              "data write reports storage failure");
        CHECK(atcab_write_bytes_zone(ATCA_ZONE_OTP, 0, 0, replacement, sizeof(replacement)) == ATCA_GEN_FAIL &&
              atcab_read_bytes_zone(ATCA_ZONE_OTP, 0, 0, buf, sizeof(savedData)) == ATCA_SUCCESS &&
              memcmp(buf, savedData, sizeof(savedData)) == 0, "failed write preserves OTP");

        const uint16_t slot7Target = 7u << 8;
        CHECK(atcab_ecdh_base(ECDH_MODE_COPY_EEPROM_SLOT, slot7Target, pubB, NULL, NULL)
              == ATCA_GEN_FAIL, "ECDH to slot reports storage failure");
        CHECK(atcab_kdf(KDF_MODE_ALG_HKDF | KDF_MODE_SOURCE_SLOT | KDF_MODE_TARGET_SLOT,
                        slot7Target | 7u, det1, INFO1, NULL, NULL) == ATCA_GEN_FAIL,
              "KDF to slot reports storage failure");
        CHECK(atcab_read_bytes_zone(ATCA_ZONE_DATA, 7, 0, buf, sizeof(savedData)) == ATCA_SUCCESS &&
              memcmp(buf, savedData, sizeof(savedData)) == 0, "failed writes preserve data slot");

        atcab_sim_factory_reset();
        CHECK(rmdir(pathATmp.c_str()) == 0, "restore storage writes");
        CHECK(atcab_init(NULL) == ATCA_SUCCESS && atcab_get_pubkey(0, buf) == ATCA_SUCCESS &&
              memcmp(buf, pubA2, sizeof(pubA2)) == 0, "failed factory reset preserves persisted key");
        CHECK(atcab_counter_increment(0, &c) == ATCA_SUCCESS && c == 1 &&
              atcab_init(NULL) == ATCA_SUCCESS && atcab_counter_read(0, &c) == ATCA_SUCCESS && c == 1,
              "retry persists a single increment");
    }

    atcab_release();
    remove(pathA.c_str());
    remove(pathB.c_str());
    remove(pathATmp.c_str());
    remove(pathBTmp.c_str());
    rmdir(directory);

    if (g_fail == 0) {
        printf("ALL TESTS PASSED (%d checks)\n", g_pass);
        return 0;
    }
    printf("%d passed, %d FAILED\n", g_pass, g_fail);
    return 1;
}
