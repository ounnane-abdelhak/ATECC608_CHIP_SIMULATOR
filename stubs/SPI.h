#ifndef SPI_STUB_H
#define SPI_STUB_H
#include <Arduino.h>
struct SPISettings { SPISettings(long, int, int); };
class SPIClass {
public:
  void begin();
  void beginTransaction(SPISettings);
  void endTransaction();
  uint8_t transfer(uint8_t);
};
extern SPIClass SPI;
#endif
