#include <Arduino_RouterBridge.h>
#include <Arduino_LED_Matrix.h>
#include <atomic>

// Implementacion para la API set_status del puente NetWatch.
// 0 = normal, 1 = anomalia, 2 = dispositivo nuevo, 3 = critico, 4 = espera.
// El callback RPC solo comunica el valor; la matriz se dibuja desde loop().
Arduino_LED_Matrix matrix;
std::atomic<int> requestedStatus{4};
std::atomic<unsigned long> lastMessageMs{0};
int shownStatus = -1;

// Ocho filas de trece pixeles. '#' enciende un pixel y '.' lo apaga.
const char FRAMES[5][8][14] = {
  {".............", "..........#..", ".........##..", "..#.....##...",
   "..##...##....", "...##.##.....", "....###......", ".....#......."},
  {".....###.....", ".....###.....", ".....###.....", ".....###.....",
   "......#......", ".............", ".....###.....", ".....###....."},
  {"....#####....", "...##...##...", "........##...", "......###....",
   ".....##......", ".............", ".....##......", ".....##......"},
  {"..##.....##..", "...##...##...", "....##.##....", ".....###.....",
   ".....###.....", "....##.##....", "...##...##...", "..##.....##.."},
  {".............", ".............", ".............", "..##.##.##...",
   "..##.##.##...", ".............", ".............", "............."}
};

void set_status(int status) {
  requestedStatus.store(status >= 0 && status <= 4 ? status : 4);
  lastMessageMs.store(millis());
}

void show_status(int status) {
  uint8_t pixels[8][13];
  for (int row = 0; row < 8; ++row) {
    for (int col = 0; col < 13; ++col) {
      pixels[row][col] = FRAMES[status][row][col] == '#' ? 1 : 0;
    }
  }
  matrix.renderBitmap(pixels, 8, 13);
}

void setup() {
  matrix.begin();
  show_status(4);
  Bridge.begin();
  Bridge.provide("set_status", set_status);
}

void loop() {
  int status = requestedStatus.load();
  // Si el puente deja de informar, mostrar espera y no conservar "todo bien".
  if (static_cast<unsigned long>(millis() - lastMessageMs.load()) > 15000UL) {
    status = 4;
  }
  if (status != shownStatus) {
    show_status(status);
    shownStatus = status;
  }
  delay(20);
}
