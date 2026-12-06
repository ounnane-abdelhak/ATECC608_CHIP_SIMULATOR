# ATECC608 Simulator

An ATECC608A is a secure-element chip that can store cryptographic keys and
sign messages for an ESP32. **ATECC608 Simulator is an Arduino library that
gives your sketch a software version of that chip**, so you can develop and
test it before connecting the hardware.

The simulator implements selected CryptoAuthLib `atcab_*` commands, such as
`atcab_genkey()` and `atcab_sign()`, on the ESP32 or a PC. It stores the
simulated chip's serial number, key slots, and counters in a file. The Arduino
example uses LittleFS on the ESP32 to keep that state across resets.

## Arduino on ESP32

1. Copy this folder into your Arduino sketchbook's `libraries/` directory.
   The copied folder should directly contain `library.properties` and `src/`.
2. Select your ESP32 board in the Arduino IDE. Open **File → Examples →
   ATECC608 Simulator → ReadSerial**.
3. Upload the sketch and open Serial Monitor at 115200 baud. The example prints
   the simulator's serial number and stores its state in LittleFS.

The example expects a formatted LittleFS partition. To initialize a blank
partition on a development board, temporarily use `LittleFS.begin(true)` in
the sketch. This formats the partition if mounting fails.

To use the simulator in your own sketch, include `<atecc608_sim.h>` and
mount LittleFS. Call `atcab_sim_attach("/littlefs/my_chip.bin")` to select the
state file, then call `atcab_init(nullptr)` before using the chip commands.
The [ReadSerial sketch](examples/ReadSerial/ReadSerial.ino) shows these steps
and checks the return values.

## Linux demo

From this folder, use CMake 3.16+ and a C/C++ compiler.

```sh
cmake -S . -B build
cmake --build build
./build/atecc608_demo
```

The demo generates a P-256 key in slot 0, signs a message, and verifies the
signature. Run it again to see the same serial number and key reused from
`atecc608_demo.bin` in your working directory. To create another simulated chip,
give the demo a different state file.

```sh
./build/atecc608_demo second_chip.bin
```

To use the simulator from your own CMake project, copy this folder into it and
link the simulator target. Include `<atecc608_sim.h>` in your code.

```cmake
add_subdirectory(Simulator)
target_link_libraries(my_app PRIVATE atecc608_sim::atecc608_sim)
```

Call `atcab_init(NULL)` before using the chip API. You can call
`atcab_sim_attach("my_chip.bin")` before initialization to select a storage file.
The default is `atecc608_sim_storage.bin` in the process's working directory.

## Run the self-test

Install OpenSSL development headers (for example, `libssl-dev` on Debian or
`openssl-devel` on Fedora), then run these commands from this folder.

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build
(cd build && ctest --output-on-failure)
```

OpenSSL provides reference calculations for the self-test. The simulator library
and demos build with their bundled dependencies.

## Supported commands

| Commands | Simulated behavior |
| --- | --- |
| `atcab_init`, `atcab_release`, `atcab_wakeup`, `atcab_idle`, `atcab_sleep` | Device lifecycle. Init, release, and sleep clear TempKey. |
| `atcab_read_serial_number`, `atcab_random` | 9-byte serial number and 32 bytes of simulated randomness. |
| `atcab_genkey`, `atcab_get_pubkey` | P-256 keys in slots 0–15. Public keys are 64-byte big-endian `X || Y`. |
| `atcab_sign`, `atcab_verify_extern` | ECDSA over a 32-byte digest. Signatures are 64-byte big-endian `r || s`. |
| `atcab_ecdh`, `atcab_ecdh_base` | P-256 ECDH. The base command can read from a slot or TempKey and write to the host, TempKey, or a data slot. |
| `atcab_kdf` | HKDF-SHA256 with zero salt and one expand block. The source can be TempKey or a slot, and the target can be the host, TempKey, or a data slot. |
| `atcab_sha` | SHA-256. |
| `atcab_read_bytes_zone`, `atcab_write_bytes_zone` | DATA and OTP access, with a read-only CONFIG zone. Private key slots reject byte reads and writes. |
| `atcab_counter_read`, `atcab_counter_increment` | Two persistent counters. |

Simulator controls include `atcab_sim_attach(path)` to select a backing file,
`atcab_sim_seed_rng(seed)` for repeatable tests, and `atcab_sim_factory_reset()`
to wipe the selected chip. The API operates on one active device per process.

To exercise the ECDH → TempKey → KDF sequence, pass
`ECDH_MODE_SOURCE_EEPROM_SLOT | ECDH_MODE_COPY_TEMP_KEY` to `atcab_ecdh_base()`.
Then call `atcab_kdf()` with `KDF_MODE_ALG_HKDF | KDF_MODE_SOURCE_TEMPKEY |
KDF_MODE_TARGET_OUTPUT` and set `details` to
`KDF_DETAILS_HKDF_MSG_LOC_INPUT | ((uint32_t)info_len << 24)`. Check the return
status after each command.

## Swapping to the real chip

1. Connect the ATECC608A to the ESP32's I²C bus and verify the chip's address.
   The usual default is `0x60` in 7-bit notation.
2. Build the sketch with CryptoAuthLib and its ESP32 I²C transport. Replace
   `#include <atecc608_sim.h>` with `#include <cryptoauthlib.h>`. Link one chip
   backend, since both libraries export `atcab_*` functions.
3. Remove the `atcab_sim_*` calls and any LittleFS setup used solely for simulator
   storage. Pass an I²C configuration to `atcab_init()` and check its result.
4. Provision the physical chip's slots for your sketch (for example, slot 0 as
   the signing key). Verify the slot permissions, command modes, and return
   codes on the board before locking the configuration.

For CryptoAuthLib versions that provide the default ATECC608A I²C config,
copy the default config, adjust it for your board and chip, then call
`initChip()` from `setup()`. [CryptoAuthLib](https://github.com/MicrochipTech/cryptoauthlib)

```cpp
#include <cryptoauthlib.h>
#include <atca_cfgs.h>

static ATCAIfaceCfg chipConfig = cfg_atecc608a_i2c_default;

ATCA_STATUS initChip() {
    return atcab_init(&chipConfig);
}
```

## Scope and dependencies

Use test keys. Simulated private keys are stored in plaintext, and the RNG is
intended for testing. The API models a subset of chip commands. Verify protocol
behavior, slot provisioning, locking, and cryptographic behavior against
physical hardware before deployment.

P-256 uses Kenneth MacKay's [micro-ecc](https://github.com/kmackay/micro-ecc),
with the [BSD 2-Clause license](LICENSE.micro-ecc). SHA-256 uses
[Brad Conte's public-domain implementation](https://github.com/B-Con/crypto-algorithms).
