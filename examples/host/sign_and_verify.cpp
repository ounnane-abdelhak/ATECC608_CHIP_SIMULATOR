#include <atecc608_sim.h>
#include <cstdio>

static bool succeeded(ATCA_STATUS status, const char *operation) {
    if (status == ATCA_SUCCESS) return true;
    std::fprintf(stderr, "%s failed (%d)\n", operation, status);
    return false;
}

int main(int argc, char **argv) {
    if (argc > 2) {
        std::fprintf(stderr, "Usage: %s [demo-state-file]\n", argv[0]);
        return 2;
    }
    const char *path = argc == 2 ? argv[1] : "atecc608_demo.bin";
    if (!succeeded(atcab_sim_attach(path), "Select storage") ||
        !succeeded(atcab_init(nullptr), "Initialize simulator")) {
        std::fprintf(stderr, "Check that the storage directory exists and is writable: %s\n", path);
        return 1;
    }

    uint8_t serial[9], public_key[64], digest[32], signature[64];
    const uint8_t message[] = "Hello from the ATECC608 simulator";
    const uint16_t slot = 0;
    bool verified = false;

    if (!succeeded(atcab_read_serial_number(serial), "Read serial number")) return 1;
    if (atcab_get_pubkey(slot, public_key) == ATCA_SUCCESS) {
        std::puts("Reused the key in slot 0.");
    } else {
        if (!succeeded(atcab_genkey(slot, public_key), "Generate key in slot 0")) return 1;
        std::puts("Generated a key in slot 0.");
    }
    if (!succeeded(atcab_sha(sizeof(message) - 1, message, digest), "Hash message") ||
        !succeeded(atcab_sign(slot, digest, signature), "Sign digest") ||
        !succeeded(atcab_verify_extern(digest, signature, public_key, &verified), "Verify signature") ||
        !succeeded(atcab_release(), "Release simulator")) {
        return 1;
    }
    if (!verified) {
        std::fputs("Signature verification failed.\n", stderr);
        return 1;
    }

    std::printf("Serial number: ");
    for (uint8_t byte : serial) std::printf("%02X", static_cast<unsigned>(byte));
    std::printf("\nSignature verified. Chip state saved in %s\n", path);
    return 0;
}
