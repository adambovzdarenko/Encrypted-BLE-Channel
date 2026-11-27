/*
  Encrypted BLE Serial - portable protocol core.

  No Arduino dependencies: only <stdint.h>, <stddef.h> and the ChaChaPoly class
  from the "Crypto" library by Rhys Weatherley (also builds outside Arduino).
  Any board or OS that can read and write a serial port can use it.

  Packet (hex text, one per line):  [session 4][counter 4][ciphertext N][tag 16]
  Nonce (rebuilt, never sent):      [direction 1][0 0 0][session 4][counter 4]
*/
#ifndef ENCRYPTED_BLE_SERIAL_H
#define ENCRYPTED_BLE_SERIAL_H

#include <stdint.h>
#include <stddef.h>
#include <ChaChaPoly.h>

#ifndef EBS_MAX_PLAINTEXT
#define EBS_MAX_PLAINTEXT 64   // can be raised on boards with more RAM (max 255 - 24)
#endif

namespace ebs {

const uint8_t  KEY_LEN       = 32;
const uint8_t  NONCE_LEN     = 12;
const uint8_t  HEADER_LEN    = 8;
const uint8_t  TAG_LEN       = 16;
const uint8_t  MAX_PLAINTEXT = EBS_MAX_PLAINTEXT;
const uint8_t  MAX_PACKET    = HEADER_LEN + MAX_PLAINTEXT + TAG_LEN;
const uint16_t MAX_HEX       = MAX_PACKET * 2;

// Default direction bytes. Every side must use the same pair.
const uint8_t DIR_TO_DEVICE   = 0x01;   // PC / phone -> device
const uint8_t DIR_FROM_DEVICE = 0x02;   // device -> PC / phone

enum Result {
  OK                    = 0,
  ERR_TOO_LONG          = -1,   // message longer than MAX_PLAINTEXT
  ERR_LENGTH            = -2,   // packet has a wrong length
  ERR_NOT_HEX           = -3,   // packet is not hex text
  ERR_REPLAY            = -4,   // packet was already seen or is older
  ERR_BAD_TAG           = -5,   // wrong key or modified packet
  ERR_BUFFER            = -6,   // output buffer too small
  ERR_SESSION_EXHAUSTED = -7    // counter used up, start a new session
};

const char *resultText(int result);

// Receives the hex packet one character at a time (lets you write straight
// to a serial port without a buffer).
typedef void (*CharSink)(char c, void *context);

class Channel {
public:
  // The key must stay valid while the channel is used.
  Channel(const uint8_t *key, uint8_t txDirection, uint8_t rxDirection);

  // Call once at start. The caller must make the session number grow across
  // restarts (EEPROM, flash, clock), otherwise nonces would repeat.
  void startSession(uint32_t session);
  uint32_t session() const { return session_; }

  // Encrypts msg and writes the hex packet to out (zero-terminated, no '\n').
  // Returns the number of hex characters or a negative Result.
  int encrypt(const uint8_t *msg, size_t len, char *out, size_t outSize);

  // Same, but passes every hex character to sink (no '\n' at the end).
  // Saves RAM on small boards. Returns the number of characters or a negative Result.
  int encrypt(const uint8_t *msg, size_t len, CharSink sink, void *context);

  // Checks and decrypts a hex packet into out (not zero-terminated).
  // Returns the plaintext length or a negative Result.
  int decrypt(const char *hex, size_t hexLen, uint8_t *out, size_t outSize);

  // Forget the last packet seen from the other side.
  void resetPeer() { havePeer_ = false; }

private:
  void setupCipher(uint8_t direction, uint32_t session, uint32_t counter);

  const uint8_t *key_;
  uint8_t txDir_;
  uint8_t rxDir_;
  uint32_t session_;
  uint32_t counter_;
  bool havePeer_;
  uint32_t peerSession_;
  uint32_t peerCounter_;
  uint8_t packet_[MAX_PACKET];
  ChaChaPoly cipher_;
};

// Collects characters into lines that end with '\n'.
// Ignores '\r', drops lines that are too long or never finished.
class LineReader {
public:
  enum Event { NONE, LINE, DROPPED_TOO_LONG, DROPPED_TIMEOUT };

  // buf holds at most size - 1 characters plus the terminating zero.
  LineReader(char *buf, size_t size, uint32_t timeoutMs);

  Event feed(char c, uint32_t nowMs);   // after LINE, read line() before the next feed
  Event poll(uint32_t nowMs);           // call regularly to drop stale lines

  const char *line() const { return buf_; }
  size_t length() const { return len_; }
  bool receiving() const { return len_ > 0 || overflow_; }
  uint32_t lastByteMs() const { return lastByteMs_; }
  void clear();

private:
  char *buf_;
  size_t size_;
  size_t len_;
  uint32_t timeoutMs_;
  uint32_t lastByteMs_;
  bool overflow_;
  bool ready_;
};

}  // namespace ebs

#endif
