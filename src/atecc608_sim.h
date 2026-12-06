#ifndef ATECC608_SIM_H
#define ATECC608_SIM_H

/* ATECC608 simulator. Function names/signatures mirror cryptoauthlib's
 * atca_basic.h so firmware can swap to the real chip + library unchanged. */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int ATCA_STATUS;
typedef struct ATCAIfaceCfg ATCAIfaceCfg;   /* opaque; ignored by the sim */

/* status codes: cryptoauthlib atca_status.h */
#define ATCA_SUCCESS                (0)
#define ATCA_GEN_FAIL               (-31)
#define ATCA_BAD_PARAM              (-30)
#define ATCA_COMM_FAIL              (-16)
#define ATCA_RX_NO_RESPONSE         (-25)

/* zone selects: cryptoauthlib calib_command.h */
#define ATCA_ZONE_CONFIG            ((uint8_t)0x00)
#define ATCA_ZONE_OTP               ((uint8_t)0x01)
#define ATCA_ZONE_DATA              ((uint8_t)0x02)

/* ECDH command mode bits: cryptoauthlib calib_command.h */
#define ECDH_PREFIX_MODE            ((uint8_t)0x00)
#define ECDH_MODE_SOURCE_MASK       ((uint8_t)0x01)
#define ECDH_MODE_SOURCE_EEPROM_SLOT ((uint8_t)0x00)
#define ECDH_MODE_SOURCE_TEMPKEY    ((uint8_t)0x01)
#define ECDH_MODE_OUTPUT_MASK       ((uint8_t)0x02)
#define ECDH_MODE_OUTPUT_CLEAR      ((uint8_t)0x00)
#define ECDH_MODE_OUTPUT_ENC        ((uint8_t)0x02)
#define ECDH_MODE_COPY_MASK         ((uint8_t)0x0C)
#define ECDH_MODE_COPY_COMPATIBLE   ((uint8_t)0x00)
#define ECDH_MODE_COPY_EEPROM_SLOT  ((uint8_t)0x04)
#define ECDH_MODE_COPY_TEMP_KEY     ((uint8_t)0x08)
#define ECDH_MODE_COPY_OUTPUT_BUFFER ((uint8_t)0x0C)

/* KDF command mode bits: cryptoauthlib calib_command.h */
#define KDF_MODE_SOURCE_MASK        ((uint8_t)0x03)
#define KDF_MODE_SOURCE_TEMPKEY     ((uint8_t)0x00)
#define KDF_MODE_SOURCE_TEMPKEY_UP  ((uint8_t)0x01)
#define KDF_MODE_SOURCE_SLOT        ((uint8_t)0x02)
#define KDF_MODE_SOURCE_ALTKEYBUF   ((uint8_t)0x03)
#define KDF_MODE_TARGET_MASK        ((uint8_t)0x1C)
#define KDF_MODE_TARGET_TEMPKEY     ((uint8_t)0x00)
#define KDF_MODE_TARGET_TEMPKEY_UP  ((uint8_t)0x04)
#define KDF_MODE_TARGET_SLOT        ((uint8_t)0x08)
#define KDF_MODE_TARGET_ALTKEYBUF   ((uint8_t)0x0C)
#define KDF_MODE_TARGET_OUTPUT      ((uint8_t)0x10)
#define KDF_MODE_TARGET_OUTPUT_ENC  ((uint8_t)0x14)
#define KDF_MODE_ALG_MASK           ((uint8_t)0x60)
#define KDF_MODE_ALG_PRF            ((uint8_t)0x00)
#define KDF_MODE_ALG_AES            ((uint8_t)0x20)
#define KDF_MODE_ALG_HKDF           ((uint8_t)0x40)
/* details[7:0]: where the KDF message comes from. Silicon reads it from a
 * data slot unless MSG_LOC_INPUT is set — the sim rejects anything else. */
#define KDF_DETAILS_HKDF_MSG_LOC_MASK    ((uint32_t)0x03)
#define KDF_DETAILS_HKDF_MSG_LOC_INPUT   ((uint32_t)0x02)

#define ATECC608_SIM_NUM_SLOTS      16
#define ATECC608_SIM_SLOT_SIZE      32
#define ATECC608_SIM_NUM_COUNTERS   2   /* silicon has Counter0/Counter1 only */
#define ATECC608_SIM_TEMPKEY_SIZE   32  /* volatile scratch, as on silicon */

ATCA_STATUS atcab_init(ATCAIfaceCfg *cfg);        /* cfg ignored, NULL ok */
ATCA_STATUS atcab_release(void);
ATCA_STATUS atcab_wakeup(void);
ATCA_STATUS atcab_idle(void);
ATCA_STATUS atcab_sleep(void);

ATCA_STATUS atcab_read_serial_number(uint8_t *serial_number);   /* 9 bytes */
ATCA_STATUS atcab_random(uint8_t *rand_out);                    /* 32 bytes */

/* P-256 in slots; public_key/signature are raw big-endian: 64B X||Y, 64B r||s */
ATCA_STATUS atcab_genkey(uint16_t key_id, uint8_t *public_key);
ATCA_STATUS atcab_get_pubkey(uint16_t key_id, uint8_t *public_key);
ATCA_STATUS atcab_sign(uint16_t key_id, const uint8_t *msg, uint8_t *signature);
ATCA_STATUS atcab_verify_extern(const uint8_t *message, const uint8_t *signature,
                                 const uint8_t *public_key, bool *is_verified);
ATCA_STATUS atcab_ecdh(uint16_t key_id, const uint8_t *public_key, uint8_t *pms);
ATCA_STATUS atcab_ecdh_base(uint8_t mode, uint16_t key_id, const uint8_t *public_key,
                            uint8_t *pms, uint8_t *out_nonce);

ATCA_STATUS atcab_sha(uint16_t length, const uint8_t *message, uint8_t *digest);

/* Derive key material from a shared secret without the secret crossing the
 * bus: ECDH with ECDH_MODE_COPY_TEMP_KEY leaves it in TempKey, then KDF with
 * KDF_MODE_SOURCE_TEMPKEY derives from it in place. */
ATCA_STATUS atcab_kdf(uint8_t mode, uint16_t key_id, const uint32_t details,
                      const uint8_t *message, uint8_t *out_data, uint8_t *out_nonce);

ATCA_STATUS atcab_read_bytes_zone(uint8_t zone, uint16_t slot, size_t offset,
                                  uint8_t *data, size_t length);
ATCA_STATUS atcab_write_bytes_zone(uint8_t zone, uint16_t slot, size_t offset_bytes,
                                   const uint8_t *data, size_t length);

ATCA_STATUS atcab_counter_read(uint16_t counter_id, uint32_t *counter_value);
ATCA_STATUS atcab_counter_increment(uint16_t counter_id, uint32_t *counter_value);

/* sim-only, no real-lib equivalent: remove these calls at swap time */
ATCA_STATUS atcab_sim_attach(const char *storage_path);  /* call before init */
void        atcab_sim_seed_rng(uint64_t seed);           /* deterministic RNG */
void        atcab_sim_factory_reset(void);               /* wipe state file  */

#ifdef __cplusplus
}
#endif

#endif /* ATECC608_SIM_H */
