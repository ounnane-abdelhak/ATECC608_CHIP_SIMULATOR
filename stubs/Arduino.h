#ifndef ARDUINO_STUB_H
#define ARDUINO_STUB_H
// host-side Arduino stub for the firmware gate tests (not real Arduino)
#include <stdint.h>
#include <stddef.h>
#include <cstdio>
#include <cstring>
class SerialStub {
public:
  template<typename T> void print(T) {}
  template<typename T> void print(T, int) {}
  void println() {}
  template<typename T> void println(T) {}
  template<typename T> void println(T, int) {}
  void begin(unsigned long) {}
  int available() { return 0; }
  int read() { return -1; }
  size_t write(uint8_t) { return 1; }
  size_t write(const char*) { return 1; }
  operator bool() const { return true; }
};
extern SerialStub Serial;
struct EspStub { uint64_t getEfuseMac(); };
extern EspStub ESP;
unsigned long millis();
unsigned long micros();
void delay(unsigned long);
long random(long);
long random(long, long);
void yield();
void pinMode(int, int);
void digitalWrite(int, int);
#define LOW  0
#define HIGH 1
// Print formatting bases, as Arduino.h defines them. Any module that prints a
// number for a human will reach for these, and without them the host gate
// fails to build something the board builds fine — which is the one direction
// of divergence that costs an afternoon.
#define DEC 10
#define HEX 16
#define OCT 8
#define BIN 2
#define MSBFIRST 1
#define SPI_MODE0 0
#endif
