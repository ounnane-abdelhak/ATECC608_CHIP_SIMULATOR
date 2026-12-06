#ifndef LORA_STUB_H
#define LORA_STUB_H
#include <Arduino.h>
class LoRaClass {
public:
  void setPins(int, int, int);
  void setTxPower(int);
  void enableCrc(bool = true);
  int begin(long);
  void setFrequency(long);
  void setSyncWord(int);
  void setSpreadingFactor(int);
  void setSignalBandwidth(long);
  void setCodingRate4(int);
  void idle();
  void sleep();
  int beginPacket();
  int endPacket(bool = false);
  void receive();
  size_t write(const uint8_t*, size_t);
  int parsePacket(int = 0);
  int available();
  int read();
  int packetRssi();
  float packetSnr();
  void onReceive(void(*)(int));
};
extern LoRaClass LoRa;
/* test capture: fired from endPacket with the full frame */
typedef void (*loraTxHook)(const uint8_t*, size_t);
extern loraTxHook loraStub_onTx;
#endif
