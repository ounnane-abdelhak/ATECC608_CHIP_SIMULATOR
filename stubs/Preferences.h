#ifndef PREFS_STUB_H
#define PREFS_STUB_H
// functional stub: real key->blob storage so provisioning code runs on host
#include <stdint.h>
#include <stddef.h>
#include <cstring>
namespace prefstub {
  struct Entry { char key[16]; uint8_t data[512]; size_t len; bool used; };
  static Entry store[16];
  static Entry* find(const char* k) {
    for (int i = 0; i < 16; i++)
      if (store[i].used && strcmp(store[i].key, k) == 0) return &store[i];
    return nullptr;
  }
  static Entry* alloc(const char* k) {
    for (int i = 0; i < 16; i++) {
      if (!store[i].used) {
        store[i].used = true;
        snprintf(store[i].key, sizeof(store[i].key), "%s", k);
        return &store[i];
      }
    }
    return nullptr;
  }
}
class Preferences {
public:
  bool begin(const char*, bool = false) { return true; }
  void end() {}
  uint32_t getUInt(const char* k, uint32_t d = 0) {
    auto* e = prefstub::find(k); return e && e->len == 4 ? *(uint32_t*)e->data : d;
  }
  uint8_t getUChar(const char* k, uint8_t d = 0) {
    auto* e = prefstub::find(k); return e && e->len == 1 ? e->data[0] : d;
  }
  size_t putUInt(const char* k, uint32_t v) {
    auto* e = prefstub::find(k) ? prefstub::find(k) : prefstub::alloc(k);
    if (!e) return 0; memcpy(e->data, &v, 4); e->len = 4; return 4;
  }
  size_t putUChar(const char* k, uint8_t v) {
    auto* e = prefstub::find(k) ? prefstub::find(k) : prefstub::alloc(k);
    if (!e) return 0; e->data[0] = v; e->len = 1; return 1;
  }
  size_t putBytes(const char* k, const void* v, size_t len) {
    auto* e = prefstub::find(k) ? prefstub::find(k) : prefstub::alloc(k);
    if (!e || len > sizeof(e->data)) return 0;
    memcpy(e->data, v, len); e->len = len; return len;
  }
  size_t getBytes(const char* k, void* out, size_t maxLen) {
    auto* e = prefstub::find(k);
    if (!e || e->len > maxLen) return 0;
    memcpy(out, e->data, e->len); return e->len;
  }
  size_t getBytesLength(const char* k) const {
    auto* e = prefstub::find(k); return e ? e->len : 0;
  }
};
#endif
