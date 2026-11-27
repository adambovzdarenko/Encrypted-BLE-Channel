# Encrypted BLE Serial

A small, portable C++ library for end-to-end encrypted messaging over a
transparent BLE serial link.

Cheap BLE serial modules (HM-10, HC-06 clones and similar) pass data over the
air as plain text, so anyone nearby with a BLE sniffer can read it. This
library encrypts every message on the sending side and decrypts it on the
receiving side. The module in the middle only ever sees ciphertext.

```
client (PC, phone)  ──BLE──▶  BLE serial module  ──UART──▶  your device
   encrypts                    sees only hex                 decrypts
```

## Features

- **ChaCha20-Poly1305** authenticated encryption: messages cannot be read or
  silently modified
- **Replay protection**: a recorded packet sent again is rejected
- **Platform independent**: plain C++11, no OS or framework dependencies,
  works anywhere you can read and write a serial port
- **Small**: fixed-size buffers, no heap; runs even on an 8-bit AVR with 2 KB RAM
- **Reference clients** in Python (PC) and JavaScript (Web Bluetooth page)

## Repository layout

| Path | What it is |
|---|---|
| `src/` | The library: protocol, encryption, replay protection, line framing |
| `extras/python/` | PC client and key generator |
| `extras/web/` | Web Bluetooth chat page (Chrome, Edge, Bluefy on iPhone) |
| `examples/BleSerialChat/` | Reference firmware for Arduino Uno / Nano |

## Requirements

- A C++11 compiler for your target
- The `ChaChaPoly` implementation from the
  [Crypto library by Rhys Weatherley](https://github.com/rweather/arduinolibs/tree/master/libraries/Crypto).
  Despite living in an Arduino repository, it is plain C++ and builds with any
  compiler. Only these files are needed:
  `Crypto.cpp`, `ChaCha.cpp`, `ChaChaPoly.cpp`, `Poly1305.cpp`, `Cipher.cpp`,
  `AuthenticatedCipher.cpp` (plus their headers and the `utility/` folder).
- On the device: a serial port connected to the BLE module, and a place to keep
  one growing 32-bit number across resets (EEPROM, flash, RTC, file)

## Building

The library is one `.cpp` file. Add `src/` and the Crypto files to your project.

**Any desktop or embedded toolchain (example with g++):**

```bash
CRYPTO=path/to/arduinolibs/libraries/Crypto
g++ -std=c++11 -Isrc -I$CRYPTO app.cpp src/EncryptedBleSerial.cpp \
    $CRYPTO/Crypto.cpp $CRYPTO/ChaCha.cpp $CRYPTO/ChaChaPoly.cpp \
    $CRYPTO/Poly1305.cpp $CRYPTO/Cipher.cpp $CRYPTO/AuthenticatedCipher.cpp
```

The same file list works with CMake, ESP-IDF, STM32CubeIDE, PlatformIO and
similar build systems.

**Arduino IDE:** the repository is also a valid Arduino library. Install it
with Sketch → Include Library → Add .ZIP Library, and install Crypto from the
Library Manager.

## Usage

```cpp
#include <EncryptedBleSerial.h>

// 32-byte pre-shared key, the same on every side
extern const uint8_t KEY[32];

// On the device: send with DIR_FROM_DEVICE, receive with DIR_TO_DEVICE
ebs::Channel channel(KEY, ebs::DIR_FROM_DEVICE, ebs::DIR_TO_DEVICE);

void start() {
  // Must be larger than the session used before the last reset
  channel.startSession(loadIncrementAndSaveSession());
}

void sendMessage(const uint8_t *msg, size_t len) {
  char hex[ebs::MAX_HEX + 1];
  int n = channel.encrypt(msg, len, hex, sizeof(hex));
  if (n == ebs::ERR_SESSION_EXHAUSTED) { start(); n = channel.encrypt(msg, len, hex, sizeof(hex)); }
  if (n > 0) { serialWrite(hex, n); serialWrite("\n", 1); }
}

// Feed every received byte here
char lineBuf[ebs::MAX_HEX + 1];
ebs::LineReader reader(lineBuf, sizeof(lineBuf), 1000 /* ms */);

void onByte(char c) {
  if (reader.feed(c, nowMs()) != ebs::LineReader::LINE) return;

  uint8_t text[ebs::MAX_PLAINTEXT];
  int len = channel.decrypt(reader.line(), reader.length(), text, sizeof(text));
  if (len < 0) log("rejected: %s", ebs::resultText(len));
  else handleMessage(text, len);
}

// Call regularly to drop unfinished lines (noise, lost packets)
void tick() { reader.poll(nowMs()); }
```

`serialWrite`, `nowMs`, `log`, `handleMessage` and the session storage are
yours to provide for your platform.

### API summary

| Call | Purpose |
|---|---|
| `Channel(key, txDir, rxDir)` | Create a channel. The key must stay valid |
| `startSession(n)` | Start sending with session `n` (must grow across resets) |
| `encrypt(msg, len, out, size)` | Encrypt into a hex string. Returns length or error |
| `encrypt(msg, len, sink, ctx)` | Same, but passes each hex character to a callback (no buffer, saves RAM) |
| `decrypt(hex, len, out, size)` | Verify and decrypt a hex line. Returns length or error |
| `resetPeer()` | Forget the last packet seen from the other side |
| `resultText(code)` | Human-readable error |
| `LineReader` | Splits a byte stream into lines, drops `\r`, too-long and stale lines |

Errors are negative values of `ebs::Result`: `ERR_TOO_LONG`, `ERR_LENGTH`,
`ERR_NOT_HEX`, `ERR_REPLAY`, `ERR_BAD_TAG`, `ERR_BUFFER`, `ERR_SESSION_EXHAUSTED`.

Message size is `EBS_MAX_PLAINTEXT` (default 64 bytes). Define it before
including the header to change it; every side must use the same value.

## Protocol

Each message is one line of hex text ending with `\n`:

```
[session 4 bytes][counter 4 bytes][ciphertext N bytes][tag 16 bytes]
```

The 12-byte ChaCha20-Poly1305 nonce is rebuilt by the receiver and never sent:

```
[direction 1 byte][0 0 0][session 4 bytes][counter 4 bytes]
```

- **Direction** is `0x01` towards the device and `0x02` from it, so the two
  sides never produce the same nonce with the same key.
- **Session** grows on every start of a sender.
- **Counter** grows with every message in a session.
- The receiver accepts a packet only if the tag is valid and
  `(session, counter)` is greater than in the last accepted packet.
- Integers are big-endian. No associated data is used.

Hex text doubles the size but keeps framing trivial: a packet can never contain
a stray `\n`, and it survives BLE splitting data into 20-byte pieces. The format
is simple enough to implement in any language with a ChaCha20-Poly1305
library; the Python and JavaScript clients are about 50 lines each.

## Clients

### Python (PC)

```bash
pip install bleak cryptography
python3 extras/python/ble_secure.py --genkey                    # creates key.txt and key.h
python3 extras/python/ble_secure.py --addr AA:BB:CC:DD:EE:FF    # chat over BLE
python3 extras/python/ble_secure.py --encrypt "hello"           # make a test packet
python3 extras/python/ble_secure.py --decrypt <hex>             # open a device packet
```

The key is read from `--key-file`, the `EBS_KEY` environment variable or
`key.txt`. The address can also come from `EBS_ADDR`.

### Web page (phone or desktop)

`extras/web/index.html` is a single file. Host it on any HTTPS address
(Web Bluetooth requires HTTPS), open it in Chrome/Edge or in Bluefy on iPhone,
paste the key and press Connect. It shows every packet in hex and the decrypted
text under it. The key is kept in the browser only.

## Reference firmware: Arduino

`examples/BleSerialChat` bridges the Arduino serial monitor and the encrypted
BLE link. It shows a complete integration on a very small target: SoftwareSerial,
session number in EEPROM, sending only when the line is quiet, about 74% of an
Uno's RAM.

Wiring (any MCU follows the same idea):

| BLE module | Device | Note |
|---|---|---|
| VCC | 5V or 3.3V | Most modules have their own 3.3 V regulator |
| GND | GND | Must be shared |
| TXD | UART RX | |
| RXD | UART TX | Use a divider if your device has 5 V logic |

For 5 V boards, a 1 kΩ / 2 kΩ divider brings TX down to about 3.3 V:

```
TX ──[1 kΩ]──┬── module RXD
             │
          [2 kΩ]
             │
            GND
```

Put your key into `key.h` next to the sketch (`--genkey` creates it).

## Generating a key

```bash
python3 extras/python/ble_secure.py --genkey
```

Creates `key.txt` (hex, for the Python and web clients) and `key.h`
(C array, for firmware). Both are in `.gitignore`. **Never commit them.**

## Security notes

- The key is **pre-shared**. Anyone with physical access to a device can read
  it from the firmware.
- The key in `examples/BleSerialChat/key.example.h` is public and **for testing only**.
- The session number must grow after every reset of a sender. If it repeats,
  nonces repeat and security breaks.
- A receiver tracks one peer. Use one client at a time, and do not start two
  clients within the same second (clock-based sessions would collide).
- This is a learning project and has not been audited.

## Troubleshooting

**The client sees the module but cannot connect ("Host is down").**
Many modules sold as "HC-06" are BLE clones, not classic Bluetooth. Classic
tools like `rfcomm` do not work with them; use the Python or web client.

**"wrong packet length".** The other side sent plain text.

**"bad tag: wrong key or modified packet".** The keys differ.

**Nothing arrives from the device.** Check that GND is shared and that the
module's RXD gets about 3.3 V when idle. Near 0 V usually means the wire is on
the wrong pin.

**Garbage instead of text.** The UART baud rate does not match the module
(try 9600, then 38400 and 115200).

**The web page does not connect on iPhone.** Use Bluefy, not Safari, and close
other apps connected to the module: it accepts only one connection.
