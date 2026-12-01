/*
  TwinProof - UNO Q STM32U585 sketch: physical security state + independent failsafe.

  Linux (QRB2210) decides; this MCU shows the decision and keeps working on its own:
    tp_state(level, silenced, simulated)   set by Linux whenever the security state changes
    tp_hb(seq) -> millis()                 heartbeat from Linux every second
    tp_button  (notify to Linux)           hardware ACK button pressed
    tp_boot    (notify to Linux)           sketch started

  If heartbeats stop for 3 s (backend crashed, Linux hung, router restarted) the MCU switches to a
  FAULT pattern by itself: a silent security monitor must never look "green".

  Outputs
    8x13 LED matrix   check (normal) / warning triangle (suspicious) / X (confirmed) / "?" (fault) / scan bar (learning)
    LED3 RGB (MCU)    green / amber / red / blue
    D2, D3, D4        external green / amber / red LEDs (visible from a distance; 220 ohm to GND)
    D5                active buzzer module (HIGH = on)
    D6                ACK push button to GND (internal pull-up)

  Flash with Arduino App Lab (create an app, paste this sketch; Arduino_RouterBridge and
  Arduino_LED_Matrix ship with the UNO Q core) - see firmware/unoq_mcu/README.md.
*/
#include <Arduino_RouterBridge.h>
#include <Arduino_LED_Matrix.h>

#define FW_VERSION "twinproof-mcu 1.0"

const int PIN_G = 2, PIN_A = 3, PIN_R = 4, PIN_BUZ = 5, PIN_BTN = 6;

enum Level { NORMAL = 0, SUSPICIOUS = 1, CONFIRMED = 2, FAULT = 3, LEARNING = 4 };

Arduino_LED_Matrix matrix;      // if your core names the class ArduinoLEDMatrix, rename it here

volatile int  g_level = NORMAL;
volatile bool g_silenced = false;
volatile bool g_sim = false;
volatile unsigned long g_last_hb = 0;
volatile bool g_ever_hb = false;

// ------------------------------------------------------------------------------- icons (13 x 8)
const char* ICON_OK[8] = {
  ".............",
  "..........##.",
  ".........##..",
  ".##.....##...",
  "..##...##....",
  "...##.##.....",
  "....###......",
  ".....#......."};
const char* ICON_WARN[8] = {
  "......#......",
  ".....###.....",
  ".....#.#.....",
  "....##.##....",
  "....#...#....",
  "...##.#.##...",
  "..#.......#..",
  ".###########."};
const char* ICON_X[8] = {
  "##.........##",
  ".##.......##.",
  "..##.....##..",
  "....##.##....",
  "....##.##....",
  "..##.....##..",
  ".##.......##.",
  "##.........##"};
const char* ICON_FAULT[8] = {
  "....#####....",
  "...##...##...",
  "........##...",
  "......##.....",
  ".....##......",
  ".....##......",
  ".............",
  ".....##......"};

uint8_t frame[104];

void loadIcon(const char** icon, uint8_t on, bool simDot) {
  for (int r = 0; r < 8; r++)
    for (int c = 0; c < 13; c++)
      frame[r * 13 + c] = (icon[r][c] == '#') ? on : 0;
  if (simDot) frame[0] = on;        // top-left dot = data source is SIMULATED
}

void scanBar(unsigned long now) {
  int col = (now / 90) % 13;
  for (int i = 0; i < 104; i++) frame[i] = 0;
  for (int r = 0; r < 8; r++) frame[r * 13 + col] = 7;
}

// ------------------------------------------------------------------------------- RPC
int rpc_hb(int seq) {
  (void)seq;
  g_last_hb = millis();
  g_ever_hb = true;
  return (int)(millis() & 0x7fffffff);
}

bool rpc_state(int level, bool silenced, bool sim) {
  g_level = level;
  g_silenced = silenced;
  g_sim = sim;
  return true;
}

// ------------------------------------------------------------------------------- outputs
void rgb(bool r, bool g, bool b) {
#if defined(LED3_R) && defined(LED3_G) && defined(LED3_B)
  digitalWrite(LED3_R, r ? LOW : HIGH);       // on-board RGB LEDs are active-low
  digitalWrite(LED3_G, g ? LOW : HIGH);
  digitalWrite(LED3_B, b ? LOW : HIGH);
#else
  (void)r; (void)g; (void)b;
#endif
}

void lamps(bool g, bool a, bool r) {
  digitalWrite(PIN_G, g);
  digitalWrite(PIN_A, a);
  digitalWrite(PIN_R, r);
}

void setup() {
  pinMode(PIN_G, OUTPUT); pinMode(PIN_A, OUTPUT); pinMode(PIN_R, OUTPUT);
  pinMode(PIN_BUZ, OUTPUT); digitalWrite(PIN_BUZ, LOW);
  pinMode(PIN_BTN, INPUT_PULLUP);
#if defined(LED3_R) && defined(LED3_G) && defined(LED3_B)
  pinMode(LED3_R, OUTPUT); pinMode(LED3_G, OUTPUT); pinMode(LED3_B, OUTPUT);
#endif
  lamps(true, true, true);               // lamp test while Linux boots
  rgb(false, false, true);

  matrix.begin();
  matrix.setGrayscaleBits(3);
  loadIcon(ICON_FAULT, 3, false);
  matrix.draw(frame);

  Bridge.begin();                        // blocks until arduino-router answers
  Bridge.provide_safe("tp_hb", rpc_hb);
  Bridge.provide_safe("tp_state", rpc_state);
  Bridge.notify("tp_boot", FW_VERSION);
  g_last_hb = millis();
}

unsigned long lastDraw = 0, btnDown = 0;
bool btnPrev = HIGH, btnSent = false;

void loop() {
  unsigned long now = millis();

  // ---- ACK button (debounced, one notification per press)
  bool b = digitalRead(PIN_BTN);
  if (b == LOW && btnPrev == HIGH) btnDown = now;
  if (b == LOW && !btnSent && now - btnDown > 40) {
    Bridge.notify("tp_button");
    btnSent = true;
    g_silenced = true;                   // silence locally at once; Linux confirms via tp_state
  }
  if (b == HIGH) btnSent = false;
  btnPrev = b;

  // ---- failsafe: no heartbeat for 3 s -> FAULT, independent of Linux
  int level = g_level;
  bool fault = (now - g_last_hb > 3000);
  if (fault) level = FAULT;

  bool blinkSlow = (now / 500) % 2;
  bool blinkFast = (now / 150) % 2;

  // ---- lamps, RGB and buzzer
  switch (level) {
    case NORMAL:
      lamps(true, false, false); rgb(false, true, false); digitalWrite(PIN_BUZ, LOW); break;
    case SUSPICIOUS: {
      lamps(false, blinkSlow, false); rgb(true, true, false);
      unsigned long ph = now % 4000;      // two short chirps every 4 s
      bool beep = !g_silenced && (ph < 120 || (ph > 240 && ph < 360));
      digitalWrite(PIN_BUZ, beep);
      break; }
    case CONFIRMED: {
      lamps(false, false, g_silenced ? true : blinkFast); rgb(true, false, false);
      unsigned long ph = now % 1000;      // pulsing alarm until acknowledged
      digitalWrite(PIN_BUZ, !g_silenced && ph < 450);
      break; }
    case LEARNING:
      lamps(blinkSlow, false, false); rgb(false, false, blinkSlow); digitalWrite(PIN_BUZ, LOW); break;
    default:  // FAULT
      lamps(false, blinkSlow, false); rgb(false, false, blinkSlow); digitalWrite(PIN_BUZ, LOW); break;
  }

  // ---- matrix (redraw at ~12 Hz)
  if (now - lastDraw > 80) {
    lastDraw = now;
    switch (level) {
      case NORMAL:     loadIcon(ICON_OK, 4, g_sim); break;
      case SUSPICIOUS: loadIcon(ICON_WARN, blinkSlow || g_silenced ? 7 : 2, g_sim); break;
      case CONFIRMED:  loadIcon(ICON_X, (blinkFast && !g_silenced) ? 1 : 7, g_sim); break;
      case LEARNING:   scanBar(now); break;
      default:         loadIcon(ICON_FAULT, blinkSlow ? 6 : 1, false); break;
    }
    matrix.draw(frame);
  }
}
