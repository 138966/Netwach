#pragma once
#include <cassert>
#include <cstring>
#include <string>

// Dobles para verificar el contrato del sketch; no implementan RPC real.
unsigned long millis();
void delay(unsigned long milliseconds);

struct TestBridge {
  bool started = false;
  void (*callback)(int) = nullptr;
  void begin() { started = true; }
  void provide(const char* name, void (*function)(int)) {
    assert(std::strcmp(name, "set_status") == 0);
    callback = function;
  }
};
TestBridge Bridge;
