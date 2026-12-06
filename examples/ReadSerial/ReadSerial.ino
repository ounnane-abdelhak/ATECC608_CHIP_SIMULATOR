#include <LittleFS.h>
#include <atecc608_sim.h>

void setup() {
    Serial.begin(115200);
    if (!LittleFS.begin()) {
        Serial.println("Could not mount LittleFS. Check the board's LittleFS partition.");
        return;
    }

    ATCA_STATUS status = atcab_sim_attach("/littlefs/atecc608_demo.bin");
    if (status == ATCA_SUCCESS) status = atcab_init(nullptr);

    uint8_t serial[9];
    if (status == ATCA_SUCCESS) status = atcab_read_serial_number(serial);
    if (status != ATCA_SUCCESS) {
        Serial.printf("Simulator failed (%d).\n", status);
        return;
    }

    Serial.print("Serial number: ");
    for (uint8_t byte : serial) Serial.printf("%02X", static_cast<unsigned>(byte));
    Serial.println();
    atcab_release();
}

void loop() {}
