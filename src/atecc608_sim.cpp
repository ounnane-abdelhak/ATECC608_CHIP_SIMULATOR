#include "atecc608_sim.h"
#include "uECC.h"
#include "sha256.h"

#include <cstdio>
#include <cstring>
#include <ctime>

#ifdef ESP32
#include <esp_system.h>
/* esp_random() moved out of esp_system.h in IDF 5.x; esp_system.h no longer
 * pulls it in, so naming it here is what keeps the board build honest. */
#include <esp_random.h>
#endif

namespace {

const uint8_t MAGIC[8] = {'A', '6', '0', '8', 'S', 'I', 'M', '1'};

struct SimState {
    uint8_t  serial[9];
    uint8_t  slots[ATECC608_SIM_NUM_SLOTS][ATECC608_SIM_SLOT_SIZE];
    uint8_t  otp[64];
    uint8_t  keySlot[ATECC608_SIM_NUM_SLOTS];   /* 1 = slot holds a private key */
    uint32_t counters[ATECC608_SIM_NUM_COUNTERS];
};

SimState g_state;
char     g_path[256] = "atecc608_sim_storage.bin";
bool     g_ready = false;

/* splitmix64; NOT a TRNG like the real chip, only a dev sim */
uint64_t g_rngState;
bool     g_rngSeeded = false;
uint64_t g_rngBuf = 0;
int      g_rngLeft = 0;

uint64_t rngNext() {
    uint64_t z = (g_rngState += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

uint8_t rngByte() {
    if (g_rngLeft == 0) { g_rngBuf = rngNext(); g_rngLeft = 8; }
    g_rngLeft--;
    return (uint8_t)(g_rngBuf >> (8 * g_rngLeft));
}

void rngSeedDefault() {
    if (g_rngSeeded) return;
#ifdef ESP32
    g_rngState = ((uint64_t)esp_random() << 32) ^ esp_random();
#else
    g_rngState = (uint64_t)time(nullptr) ^ ((uint64_t)clock() << 24)
               ^ (uint64_t)(uintptr_t)&g_state;
#endif
    g_rngSeeded = true;
}

int uEccRng(uint8_t *dest, unsigned size) {
    for (unsigned i = 0; i < size; i++) dest[i] = rngByte();
    return 1;
}

bool stateCommit(const SimState &state) {
    char tmp[280];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return false;
    bool ok = fwrite(MAGIC, 1, sizeof(MAGIC), f) == sizeof(MAGIC)
           && fwrite(&state, sizeof(state), 1, f) == 1;
    if (fclose(f) != 0) ok = false;
    if (ok && rename(tmp, g_path) == 0) {
        g_state = state;
        return true;
    }
    remove(tmp);
    return false;
}

bool stateLoad() {
    FILE *f = fopen(g_path, "rb");
    if (!f) return false;
    uint8_t magic[sizeof(MAGIC)];
    SimState state;
    bool ok = fread(magic, 1, sizeof(MAGIC), f) == sizeof(MAGIC)
           && memcmp(magic, MAGIC, sizeof(MAGIC)) == 0
           && fread(&state, sizeof(state), 1, f) == 1;
    fclose(f);
    if (ok) g_state = state;
    return ok;
}

/* Returns whether the fresh state reached storage. A caller that ignores this
 * has handed out a serial number and a key slot that will not exist after the
 * next power cycle. */
bool stateCreate() {
    rngSeedDefault();
    SimState state = {};
    state.serial[0] = 0x01;   /* part family */
    state.serial[1] = 0x23;
    state.serial[4] = 0xEE;
    for (int i = 0; i < 9; i++)
        if (i != 0 && i != 1 && i != 4) state.serial[i] = rngByte();
    return stateCommit(state);
}

bool rangeFits(size_t offset, size_t length, size_t capacity) {
    return offset <= capacity && length <= capacity - offset;
}

bool slotBoundsOk(uint16_t slot, size_t offset, size_t length) {
    return slot < ATECC608_SIM_NUM_SLOTS
        && rangeFits(offset, length, ATECC608_SIM_SLOT_SIZE);
}

/* TempKey: the part's volatile working register. Deliberately outside
 * SimState — it is never persisted, and clears on sleep, as on silicon. */
uint8_t g_tempKey[ATECC608_SIM_TEMPKEY_SIZE];
bool    g_tempKeyValid = false;

void tempKeyClear() {
    memset(g_tempKey, 0, sizeof(g_tempKey));
    g_tempKeyValid = false;
}

/* HMAC-SHA256, present only to build the HKDF that atcab_kdf needs. */
void hmacSha256(const uint8_t *key, size_t keyLen,
                const uint8_t *msg, size_t msgLen, uint8_t *out) {
    uint8_t k[64], ipad[64], opad[64], inner[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;

    memset(k, 0, sizeof(k));
    if (keyLen > sizeof(k)) {
        sha256_init(&ctx);
        sha256_update(&ctx, key, keyLen);
        sha256_final(&ctx, k);              /* keys longer than a block fold down */
    } else if (keyLen) {
        memcpy(k, key, keyLen);
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5C);
    }
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    if (msgLen) sha256_update(&ctx, msg, msgLen);
    sha256_final(&ctx, inner);
    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner, sizeof(inner));
    sha256_final(&ctx, out);
}

} // namespace

extern "C" {

ATCA_STATUS atcab_sim_attach(const char *storage_path) {
    if (!storage_path || strlen(storage_path) >= sizeof(g_path)) return ATCA_BAD_PARAM;
    strcpy(g_path, storage_path);
    g_ready = false;   /* force re-init, so stale state can't be written to the new file */
    return ATCA_SUCCESS;
}

void atcab_sim_seed_rng(uint64_t seed) {
    g_rngState = seed;
    g_rngSeeded = true;
    g_rngLeft = 0;   /* drop buffered bytes from the old stream */
}

void atcab_sim_factory_reset(void) {
    if (!g_ready) {
        remove(g_path);
    } else if (stateCreate()) {
        tempKeyClear();
    }
}

ATCA_STATUS atcab_init(ATCAIfaceCfg *cfg) {
    (void)cfg;
    rngSeedDefault();
    g_ready = false;
    tempKeyClear();      /* TempKey does not survive a power cycle */
    /* A new identity must reach storage before the simulator accepts commands. */
    if (!stateLoad() && !stateCreate()) return ATCA_GEN_FAIL;
    uECC_set_rng(uEccRng);
    g_ready = true;
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_release(void) {
    if (!g_ready) return ATCA_GEN_FAIL;
    tempKeyClear();
    g_ready = false;
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_wakeup(void) { return g_ready ? ATCA_SUCCESS : ATCA_GEN_FAIL; }
ATCA_STATUS atcab_idle(void)    { return g_ready ? ATCA_SUCCESS : ATCA_GEN_FAIL; }

ATCA_STATUS atcab_sleep(void) {
    if (!g_ready) return ATCA_GEN_FAIL;
    tempKeyClear();      /* silicon clears TempKey when the part sleeps */
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_read_serial_number(uint8_t *serial_number) {
    if (!serial_number) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    memcpy(serial_number, g_state.serial, sizeof(g_state.serial));
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_random(uint8_t *rand_out) {
    if (!rand_out) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    rngSeedDefault();
    for (int i = 0; i < 32; i++) rand_out[i] = rngByte();
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_genkey(uint16_t key_id, uint8_t *public_key) {
    if (!public_key || key_id >= ATECC608_SIM_NUM_SLOTS) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    SimState state = g_state;
    uint8_t generated_public_key[64];
    if (!uECC_make_key(generated_public_key, state.slots[key_id], uECC_secp256r1()))
        return ATCA_GEN_FAIL;
    state.keySlot[key_id] = 1;
    if (!stateCommit(state)) return ATCA_GEN_FAIL;
    memcpy(public_key, generated_public_key, sizeof(generated_public_key));
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_get_pubkey(uint16_t key_id, uint8_t *public_key) {
    if (!public_key || key_id >= ATECC608_SIM_NUM_SLOTS) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    if (!g_state.keySlot[key_id]) return ATCA_GEN_FAIL;
    if (!uECC_compute_public_key(g_state.slots[key_id], public_key, uECC_secp256r1()))
        return ATCA_GEN_FAIL;
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_sign(uint16_t key_id, const uint8_t *msg, uint8_t *signature) {
    if (!msg || !signature || key_id >= ATECC608_SIM_NUM_SLOTS) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    if (!g_state.keySlot[key_id]) return ATCA_GEN_FAIL;
    if (!uECC_sign(g_state.slots[key_id], msg, 32, signature, uECC_secp256r1()))
        return ATCA_GEN_FAIL;
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_verify_extern(const uint8_t *message, const uint8_t *signature,
                                const uint8_t *public_key, bool *is_verified) {
    if (!message || !signature || !public_key || !is_verified) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    /* Silicon rejects a point off the curve; don't rely on the verify math
     * happening to fail for one. */
    if (!uECC_valid_public_key(public_key, uECC_secp256r1())) {
        *is_verified = false;
        return ATCA_SUCCESS;
    }
    *is_verified = uECC_verify(public_key, message, 32, signature, uECC_secp256r1()) == 1;
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_ecdh_base(uint8_t mode, uint16_t key_id, const uint8_t *public_key,
                            uint8_t *pms, uint8_t *out_nonce) {
    uint8_t secret[ATECC608_SIM_SLOT_SIZE];
    uint8_t source = (uint8_t)(key_id & 0x00FFu);
    bool fromTempKey = (mode & ECDH_MODE_SOURCE_MASK) == ECDH_MODE_SOURCE_TEMPKEY;
    const uint8_t *priv = NULL;
    ATCA_STATUS status = ATCA_SUCCESS;

    do {
        if (!public_key) { status = ATCA_BAD_PARAM; break; }
        if (!g_ready) { status = ATCA_GEN_FAIL; break; }
        /* Encrypted I/O needs the config zone the sim does not provision. */
        if (mode & ECDH_MODE_OUTPUT_ENC) { status = ATCA_GEN_FAIL; break; }

        if (fromTempKey) {
            if (!g_tempKeyValid) { status = ATCA_GEN_FAIL; break; }
            priv = g_tempKey;
        } else {
            if (source >= ATECC608_SIM_NUM_SLOTS) { status = ATCA_BAD_PARAM; break; }
            if (!g_state.keySlot[source]) { status = ATCA_GEN_FAIL; break; }
            priv = g_state.slots[source];
        }
        if (!uECC_valid_public_key(public_key, uECC_secp256r1())) { status = ATCA_BAD_PARAM; break; }
        if (!uECC_shared_secret(public_key, priv, secret, uECC_secp256r1())) {
            status = ATCA_GEN_FAIL; break;
        }

        if ((mode & ECDH_MODE_COPY_MASK) == ECDH_MODE_COPY_TEMP_KEY) {
            /* The whole point: the shared secret lands in TempKey, not on the bus. */
            memcpy(g_tempKey, secret, sizeof(secret));
            g_tempKeyValid = true;
        } else if ((mode & ECDH_MODE_COPY_MASK) == ECDH_MODE_COPY_EEPROM_SLOT) {
            uint8_t dest = (uint8_t)(key_id >> 8);
            if (dest >= ATECC608_SIM_NUM_SLOTS || g_state.keySlot[dest]) {
                status = ATCA_GEN_FAIL; break;
            }
            status = atcab_write_bytes_zone(ATCA_ZONE_DATA, dest, 0, secret, sizeof(secret));
            if (status != ATCA_SUCCESS) break;
        } else if (pms) {
            memcpy(pms, secret, sizeof(secret));
        }
        if (out_nonce) memset(out_nonce, 0, ATECC608_SIM_SLOT_SIZE);
    } while (false);

    memset(secret, 0, sizeof(secret));
    return status;
}

ATCA_STATUS atcab_ecdh(uint16_t key_id, const uint8_t *public_key, uint8_t *pms) {
    if (!pms) return ATCA_BAD_PARAM;
    return atcab_ecdh_base(ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_COMPATIBLE,
                           key_id, public_key, pms, NULL);
}

ATCA_STATUS atcab_kdf(uint8_t mode, uint16_t key_id, const uint32_t details,
                      const uint8_t *message, uint8_t *out_data, uint8_t *out_nonce) {
    uint8_t source[ATECC608_SIM_SLOT_SIZE];
    uint8_t zeros[ATECC608_SIM_SLOT_SIZE];
    uint8_t prk[SHA256_BLOCK_SIZE];
    uint8_t derived[SHA256_BLOCK_SIZE];
    uint8_t info[129];                  /* silicon caps the message at 128 B */
    size_t  infoLen = (size_t)((details >> 24) & 0xFFu);
    ATCA_STATUS status = ATCA_SUCCESS;

    do {
        if (!message) { status = ATCA_BAD_PARAM; break; }
        if (!g_ready) { status = ATCA_GEN_FAIL; break; }
        if (infoLen > 128) { status = ATCA_BAD_PARAM; break; }
        if ((mode & KDF_MODE_ALG_MASK) != KDF_MODE_ALG_HKDF) {
            status = ATCA_GEN_FAIL;             /* PRF and AES are not modelled */
            break;
        }
        /* Silicon reads the message from a data slot unless MSG_LOC_INPUT is
         * set. Enforce it here so firmware cannot develop against a call that
         * would silently misbehave on the real part. */
        if ((details & KDF_DETAILS_HKDF_MSG_LOC_MASK) != KDF_DETAILS_HKDF_MSG_LOC_INPUT) {
            status = ATCA_BAD_PARAM;
            break;
        }

        if ((mode & KDF_MODE_SOURCE_MASK) == KDF_MODE_SOURCE_TEMPKEY) {
            if (!g_tempKeyValid) { status = ATCA_GEN_FAIL; break; }
            memcpy(source, g_tempKey, sizeof(source));
        } else if ((mode & KDF_MODE_SOURCE_MASK) == KDF_MODE_SOURCE_SLOT) {
            uint8_t slot = (uint8_t)(key_id & 0x00FFu);
            if (slot >= ATECC608_SIM_NUM_SLOTS) { status = ATCA_BAD_PARAM; break; }
            memcpy(source, g_state.slots[slot], sizeof(source));
        } else {
            status = ATCA_GEN_FAIL;             /* upper TempKey / alternate buffer */
            break;
        }

        /* HKDF-SHA256 with a zero salt, then a single expand block — the
         * derive the part performs. The message is the info parameter. */
        memset(zeros, 0, sizeof(zeros));
        hmacSha256(zeros, sizeof(zeros), source, sizeof(source), prk);
        memcpy(info, message, infoLen);
        info[infoLen] = 0x01;
        hmacSha256(prk, sizeof(prk), info, infoLen + 1, derived);

        if ((mode & KDF_MODE_TARGET_MASK) == KDF_MODE_TARGET_OUTPUT) {
            if (!out_data) { status = ATCA_BAD_PARAM; break; }
            memcpy(out_data, derived, sizeof(derived));
        } else if ((mode & KDF_MODE_TARGET_MASK) == KDF_MODE_TARGET_TEMPKEY) {
            memcpy(g_tempKey, derived, sizeof(derived));
            g_tempKeyValid = true;
        } else if ((mode & KDF_MODE_TARGET_MASK) == KDF_MODE_TARGET_SLOT) {
            uint8_t dest = (uint8_t)(key_id >> 8);
            if (dest >= ATECC608_SIM_NUM_SLOTS || g_state.keySlot[dest]) {
                status = ATCA_GEN_FAIL; break;
            }
            status = atcab_write_bytes_zone(ATCA_ZONE_DATA, dest, 0, derived, sizeof(derived));
            if (status != ATCA_SUCCESS) break;
        } else {
            status = ATCA_GEN_FAIL;             /* alternate buffer / encrypted out */
            break;
        }
        if (out_nonce) memset(out_nonce, 0, ATECC608_SIM_SLOT_SIZE);
    } while (false);

    memset(source, 0, sizeof(source));
    memset(prk, 0, sizeof(prk));
    memset(info, 0, sizeof(info));
    memset(derived, 0, sizeof(derived));
    return status;
}

ATCA_STATUS atcab_sha(uint16_t length, const uint8_t *message, uint8_t *digest) {
    if (!digest || (length && !message)) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, message, length);
    sha256_final(&ctx, digest);
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_read_bytes_zone(uint8_t zone, uint16_t slot, size_t offset,
                                  uint8_t *data, size_t length) {
    if (!data) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;

    if (zone == ATCA_ZONE_CONFIG) {
        uint8_t cfg[128];
        if (!rangeFits(offset, length, sizeof(cfg))) return ATCA_BAD_PARAM;
        memset(cfg, 0, sizeof(cfg));
        memcpy(cfg, g_state.serial, 4);          /* SN[0..3] at bytes 0-3 */
        memcpy(cfg + 8, g_state.serial + 4, 5);  /* SN[4..8] at bytes 8-12 */
        memcpy(data, cfg + offset, length);
        return ATCA_SUCCESS;
    }
    if (zone == ATCA_ZONE_OTP) {
        if (!rangeFits(offset, length, sizeof(g_state.otp))) return ATCA_BAD_PARAM;
        memcpy(data, g_state.otp + offset, length);
        return ATCA_SUCCESS;
    }
    if (zone != ATCA_ZONE_DATA) return ATCA_BAD_PARAM;
    if (!slotBoundsOk(slot, offset, length)) return ATCA_BAD_PARAM;
    if (g_state.keySlot[slot]) return ATCA_GEN_FAIL;  /* private keys never leave */
    memcpy(data, g_state.slots[slot] + offset, length);
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_write_bytes_zone(uint8_t zone, uint16_t slot, size_t offset_bytes,
                                   const uint8_t *data, size_t length) {
    if (!data) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;

    if (zone == ATCA_ZONE_OTP) {
        if (!rangeFits(offset_bytes, length, sizeof(g_state.otp))) return ATCA_BAD_PARAM;
        SimState state = g_state;
        memcpy(state.otp + offset_bytes, data, length);
        return stateCommit(state) ? ATCA_SUCCESS : ATCA_GEN_FAIL;
    }
    if (zone != ATCA_ZONE_DATA) return ATCA_GEN_FAIL;  /* config not writable in sim */
    if (!slotBoundsOk(slot, offset_bytes, length)) return ATCA_BAD_PARAM;
    if (g_state.keySlot[slot]) return ATCA_GEN_FAIL;   /* keys only via genkey */
    SimState state = g_state;
    memcpy(state.slots[slot] + offset_bytes, data, length);
    return stateCommit(state) ? ATCA_SUCCESS : ATCA_GEN_FAIL;
}

ATCA_STATUS atcab_counter_read(uint16_t counter_id, uint32_t *counter_value) {
    if (!counter_value || counter_id >= ATECC608_SIM_NUM_COUNTERS) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    *counter_value = g_state.counters[counter_id];
    return ATCA_SUCCESS;
}

ATCA_STATUS atcab_counter_increment(uint16_t counter_id, uint32_t *counter_value) {
    if (counter_id >= ATECC608_SIM_NUM_COUNTERS) return ATCA_BAD_PARAM;
    if (!g_ready) return ATCA_GEN_FAIL;
    SimState state = g_state;
    state.counters[counter_id]++;
    if (!stateCommit(state)) return ATCA_GEN_FAIL;
    if (counter_value) *counter_value = state.counters[counter_id];
    return ATCA_SUCCESS;
}

} // extern "C"
