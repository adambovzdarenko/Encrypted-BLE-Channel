/*
  BleSerialChat - Encrypted BLE Serial example for Arduino Uno / Nano.

  Chat between the serial monitor and a PC script or web page through a
  BLE serial module. All protocol logic lives in EncryptedBleSerial.h;
  this sketch only moves bytes and stores the session number.

  Setup:
    1. Copy key.example.h to key.h in this folder and put your key there
       (python3 ble_secure.py --genkey creates key.h for you).
    2. Module TXD -> BT_RX_PIN, module RXD <- BT_TX_PIN through a 1k/2k divider.
    3. Serial monitor: USB_BAUD, line ending "Newline" or "Both NL & CR".

  Serial monitor:
    any text      -> encrypted and sent over BLE
    !<hex packet> -> decrypted locally (testing without BLE)
*/

#include <SoftwareSerial.h>
#include <EEPROM.h>
#include <EncryptedBleSerial.h>

#if __has_include("key.h")
#include "key.h"
#else
#error "Copy key.example.h to key.h and put your own key there"
#endif

// ============================ Configuration ============================

const uint8_t BT_RX_PIN = 10;               // to module TXD
const uint8_t BT_TX_PIN = 11;               // to module RXD (via divider)
const long    BT_BAUD   = 9600;             // UART speed of the BLE module
const long    USB_BAUD  = 9600;             // serial monitor speed

const int EEPROM_SESSION_ADDR = 0;          // 4 bytes for the session number

const unsigned long LINE_TIMEOUT_MS = 1000; // drop a line that never gets its '\n'
const unsigned long TX_QUIET_MS     = 30;   // send only after BLE input is quiet

const bool DEBUG = true;                    // print hex packets

// =======================================================================

SoftwareSerial BT(BT_RX_PIN, BT_TX_PIN);
ebs::Channel channel(EBS_KEY, ebs::DIR_FROM_DEVICE, ebs::DIR_TO_DEVICE);

char btBuf[ebs::MAX_HEX + 1];
char usbBuf[ebs::MAX_HEX + 2];              // +1 for the '!' prefix
ebs::LineReader btReader(btBuf, sizeof(btBuf), LINE_TIMEOUT_MS);
ebs::LineReader usbReader(usbBuf, sizeof(usbBuf), LINE_TIMEOUT_MS);

uint8_t plain[ebs::MAX_PLAINTEXT + 1];      // decrypted incoming message

// An outgoing message waits in usbBuf until the BLE line is quiet.
// The serial monitor is not read meanwhile, so the buffer stays intact.
bool pending = false;

// The session number grows on every start, so nonces never repeat after a reset.
void startNewSession() {
  uint32_t session;
  EEPROM.get(EEPROM_SESSION_ADDR, session);
  session++;
  EEPROM.put(EEPROM_SESSION_ADDR, session);
  channel.startSession(session);
}

void printError(const char *text) {
  Serial.print(F("! "));
  Serial.println(text);
}

void reportDrop(ebs::LineReader::Event e) {
  if (e == ebs::LineReader::DROPPED_TOO_LONG) printError("line too long, dropped");
  if (e == ebs::LineReader::DROPPED_TIMEOUT)  printError("incomplete line, dropped");
}

// Hex characters go straight to the module (and to the monitor in DEBUG mode).
void writeHex(char c, void *) {
  BT.write(c);
  if (DEBUG) Serial.write(c);
}

void handlePacket(const char *hex, size_t len) {
  if (DEBUG) {
    Serial.print(F("  rx "));
    Serial.write(hex, len);
    Serial.println();
  }
  int n = channel.decrypt(hex, len, plain, ebs::MAX_PLAINTEXT);
  if (n < 0) {
    printError(ebs::resultText(n));
    return;
  }
  plain[n] = 0;
  Serial.print(F("< "));
  Serial.println((char *)plain);
  memset(plain, 0, sizeof(plain));
}

void handleUsbLine() {
  const char *line = usbReader.line();
  size_t len = usbReader.length();

  if (line[0] == '!') {
    handlePacket(line + 1, len - 1);
    usbReader.clear();
  } else if (len > ebs::MAX_PLAINTEXT) {
    printError(ebs::resultText(ebs::ERR_TOO_LONG));
    usbReader.clear();
  } else {
    pending = true;
  }
}

// SoftwareSerial cannot send and receive at the same time,
// so send only when the BLE side has been quiet for a moment.
void sendPendingIfQuiet() {
  if (!pending || btReader.receiving()) return;
  if (millis() - btReader.lastByteMs() < TX_QUIET_MS) return;

  const uint8_t *msg = (const uint8_t *)usbReader.line();
  size_t len = usbReader.length();

  Serial.print(F("> "));
  Serial.write(msg, len);
  Serial.println();
  if (DEBUG) Serial.print(F("  tx "));

  int n = channel.encrypt(msg, len, writeHex, nullptr);
  if (n == ebs::ERR_SESSION_EXHAUSTED) {
    startNewSession();
    n = channel.encrypt(msg, len, writeHex, nullptr);
  }
  if (n >= 0) BT.write('\n');
  if (DEBUG) Serial.println();
  if (n < 0) printError(ebs::resultText(n));

  usbReader.clear();
  pending = false;
}

void setup() {
  Serial.begin(USB_BAUD);
  BT.begin(BT_BAUD);
  startNewSession();
  Serial.print(F("Ready, session "));
  Serial.println(channel.session());
}

void loop() {
  while (BT.available()) {
    ebs::LineReader::Event e = btReader.feed(BT.read(), millis());
    if (e == ebs::LineReader::LINE) handlePacket(btReader.line(), btReader.length());
    else reportDrop(e);
  }
  while (!pending && Serial.available()) {
    ebs::LineReader::Event e = usbReader.feed(Serial.read(), millis());
    if (e == ebs::LineReader::LINE) handleUsbLine();
    else reportDrop(e);
  }
  reportDrop(btReader.poll(millis()));
  reportDrop(usbReader.poll(millis()));
  sendPendingIfQuiet();
}
