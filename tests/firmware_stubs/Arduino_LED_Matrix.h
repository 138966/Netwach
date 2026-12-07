#pragma once
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>

// La firma de loadPixels/renderBitmap sigue la cabecera de la plataforma;
// no reproduce el controlador del hardware ni la implementacion del empaquetado.
#define renderBitmap(bitmap, rows, columns) loadPixels(&bitmap[0][0], rows * columns)
struct Arduino_LED_Matrix {
  int draws = 0;
  uint8_t rendered[8][13] = {};
  void begin() {}
  void loadPixels(uint8_t* pixels, std::size_t count) {
    assert(count == 104);
    std::memcpy(rendered, pixels, count);
    ++draws;
  }
};
