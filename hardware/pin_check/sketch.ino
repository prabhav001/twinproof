// Bench test for the header UART. Wiring: one jumper from D1 (TX) to D0 (RX).
// Result on the board's small LED: fast blink = Serial1 loopback OK, slow blink = failed.

const int LED = LED_BUILTIN;

bool loopbackOk() {
  while (Serial1.available()) Serial1.read();  // drop any boot/console noise
  Serial1.print("TP\n");
  Serial1.flush();
  String got;
  unsigned long start = millis();
  while (millis() - start < 200) {
    while (Serial1.available()) got += (char)Serial1.read();
  }
  return got.indexOf("TP") >= 0;
}

void blinkFor(int periodMs, unsigned long totalMs) {
  unsigned long start = millis();
  while (millis() - start < totalMs) {
    digitalWrite(LED, HIGH);
    delay(periodMs / 2);
    digitalWrite(LED, LOW);
    delay(periodMs / 2);
  }
}

void setup() {
  pinMode(LED, OUTPUT);
  Serial1.begin(115200);
}

void loop() {
  blinkFor(loopbackOk() ? 200 : 2000, 4000);
}
