# Encrypted BLE Serial

End-to-end encrypted communication between a PC or phone and a microcontroller
over a cheap BLE serial module (HM-10 / HC-06 style, service `FFE0`,
characteristic `FFE1`). Messages are protected with ChaCha20-Poly1305 and
include replay protection, so the module only ever sees ciphertext.

```
PC / phone (encrypts) --BLE--> module (sees only hex) --UART--> microcontroller (decrypts)
```

## Layout

| Path | What it is |
|---|---|
| `src/` | Portable C++ protocol core. No Arduino dependencies, builds for any board or OS |
| `examples/BleSerialChat/` | Arduino Uno / Nano example: serial monitor <-> BLE |
| `extras/python/ble_secure.py` | PC client (Linux, macOS, Windows) |
| `extras/web/index.html` | Web Bluetooth chat page (Chrome, Edge, Bluefy on iPhone) |

## Protocol

Each message is one line of hex text ending with `\n`:

```
[session 4 bytes][counter 4 bytes][ciphertext N bytes][tag 16 bytes]
```

The 12-byte nonce is rebuilt by the receiver and never sent:

```
[direction 1][0 0 0][session 4][counter 4]
```

- The direction byte differs per direction (`0x01` to the device, `0x02` from it),
  so the two sides never use the same nonce.
- The session grows on every start (EEPROM on Arduino, clock on PC and web),
  and the counter grows with every message, so a nonce is never reused.
- The receiver accepts a packet only if `(session, counter)` is greater than
  the last accepted one and the tag is valid.
- Messages are up to 64 bytes (`EBS_MAX_PLAINTEXT`, can be raised on bigger boards).

## Quick start

1. **Key.** `python3 extras/python/ble_secure.py --genkey` creates `key.txt` and `key.h`.
   Copy `key.h` into `examples/BleSerialChat/`. Both files are in `.gitignore`.
2. **Arduino.** Install the `Crypto` library by Rhys Weatherley. Install this
   repository as a library (Sketch -> Include Library -> Add .ZIP Library) and open
   the `BleSerialChat` example.
3. **Wiring.** Module TXD -> D10, module RXD <- D11 through a 1 kΩ / 2 kΩ divider
   (the module uses 3.3 V logic), VCC -> 5V, GND -> GND.
4. **PC.** `pip install bleak cryptography`, then
   `python3 extras/python/ble_secure.py --addr AA:BB:CC:DD:EE:FF`.
5. **Phone.** Host `extras/web/index.html` on any HTTPS address (e.g. GitHub Pages),
   open it in Bluefy, paste the key from `key.txt`, press Connect.

Testing without BLE: `ble_secure.py --encrypt "text"` prints a packet to paste
into the serial monitor with a leading `!`.

## Using the core on other boards

```cpp
#include <EncryptedBleSerial.h>

ebs::Channel channel(KEY, ebs::DIR_FROM_DEVICE, ebs::DIR_TO_DEVICE);
channel.startSession(sessionThatGrowsAfterEveryReset);

char hex[ebs::MAX_HEX + 1];
int n = channel.encrypt(msg, msgLen, hex, sizeof(hex));   // send hex + '\n'

uint8_t text[ebs::MAX_PLAINTEXT];
int len = channel.decrypt(line, lineLen, text, sizeof(text));
if (len < 0) puts(ebs::resultText(len));
```

`ebs::LineReader` splits incoming bytes into lines and drops noise.

## Security notes

- The key is pre-shared. Anyone with physical access to a device can read it
  from its firmware.
- Never commit `key.h` or `key.txt`. The key in `key.example.h` is public and
  for testing only.
- If the session number cannot grow (for example, EEPROM is wiped), nonces may
  repeat. Do not start two PC clients within the same second.
