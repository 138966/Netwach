#include <cassert>
#include <cstdio>
#include <limits>

unsigned long testMilliseconds = 0;
unsigned long millis() { return testMilliseconds; }
void delay(unsigned long) {}

#include "../sketch/sketch.ino"

void expect_frame(int status) {
  for (int row = 0; row < 8; ++row) {
    for (int col = 0; col < 13; ++col) {
      assert(matrix.rendered[row][col] == (FRAMES[status][row][col] == '#' ? 1 : 0));
    }
  }
}

int main() {
  setup();
  assert(Bridge.started && Bridge.callback != nullptr);
  expect_frame(4);
  for (int status = 0; status <= 4; ++status) {
    testMilliseconds += 10;
    Bridge.callback(status);
    loop();
    expect_frame(status);
  }
  Bridge.callback(99);
  loop();
  expect_frame(4);
  Bridge.callback(0);
  loop();
  expect_frame(0);
  const int draws = matrix.draws;
  loop();
  assert(matrix.draws == draws);
  testMilliseconds += 15000UL;
  loop();
  expect_frame(0);
  ++testMilliseconds;
  loop();
  expect_frame(4);
  testMilliseconds = std::numeric_limits<unsigned long>::max() - 5UL;
  Bridge.callback(3);
  testMilliseconds = 10UL;
  loop();
  expect_frame(3);
  std::puts("PASS: estados 0-4, pixeles, RPC, valor invalido y espera por perdida de mensajes.");
}
