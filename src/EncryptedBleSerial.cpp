#include "EncryptedBleSerial.h"
#include <string.h>

namespace ebs {

static void put32(uint8_t *p, uint32_t v) {
  p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

static uint32_t get32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static int8_t hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Clears memory in a way the compiler cannot optimise away.
static void wipe(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

const char *resultText(int result) {
  switch (result) {
    case OK:                    return "ok";
    case ERR_TOO_LONG:          return "message too long";
    case ERR_LENGTH:            return "wrong packet length";
    case ERR_NOT_HEX:           return "not a hex packet";
    case ERR_REPLAY:            return "replayed or old packet";
    case ERR_BAD_TAG:           return "bad tag: wrong key or modified packet";
    case ERR_BUFFER:            return "buffer too small";
    case ERR_SESSION_EXHAUSTED: return "session exhausted, start a new one";
    default:                    return "unknown error";
  }
}

// ------------------------------- Channel --------------------------------

Channel::Channel(const uint8_t *key, uint8_t txDirection, uint8_t rxDirection)
  : key_(key), txDir_(txDirection), rxDir_(rxDirection),
    session_(0), counter_(0), havePeer_(false), peerSession_(0), peerCounter_(0) {}

void Channel::startSession(uint32_t session) {
  session_ = session;
  counter_ = 0;
}

void Channel::setupCipher(uint8_t direction, uint32_t session, uint32_t counter) {
  uint8_t nonce[NONCE_LEN] = { direction, 0, 0, 0 };
  put32(nonce + 4, session);
  put32(nonce + 8, counter);
  cipher_.clear();
  cipher_.setKey(key_, KEY_LEN);
  cipher_.setIV(nonce, NONCE_LEN);
}

struct BufferSink {
  char *out;
  size_t pos;
};

static void writeToBuffer(char c, void *context) {
  BufferSink *b = (BufferSink *)context;
  b->out[b->pos++] = c;
}

int Channel::encrypt(const uint8_t *msg, size_t len, char *out, size_t outSize) {
  if (len > MAX_PLAINTEXT) return ERR_TOO_LONG;
  if (outSize < (HEADER_LEN + len + TAG_LEN) * 2 + 1) return ERR_BUFFER;
  BufferSink sink = { out, 0 };
  int n = encrypt(msg, len, writeToBuffer, &sink);
  out[n > 0 ? n : 0] = 0;
  return n;
}

int Channel::encrypt(const uint8_t *msg, size_t len, CharSink sink, void *context) {
  static const char digits[] = "0123456789abcdef";

  if (len > MAX_PLAINTEXT) return ERR_TOO_LONG;
  size_t total = HEADER_LEN + len + TAG_LEN;
  if (counter_ == 0xFFFFFFFFUL) return ERR_SESSION_EXHAUSTED;

  counter_++;
  put32(packet_, session_);
  put32(packet_ + 4, counter_);

  setupCipher(txDir_, session_, counter_);
  cipher_.encrypt(packet_ + HEADER_LEN, msg, len);
  cipher_.computeTag(packet_ + HEADER_LEN + len, TAG_LEN);
  cipher_.clear();

  for (size_t i = 0; i < total; i++) {
    sink(digits[packet_[i] >> 4], context);
    sink(digits[packet_[i] & 0x0f], context);
  }
  return (int)(total * 2);
}

int Channel::decrypt(const char *hex, size_t hexLen, uint8_t *out, size_t outSize) {
  if (hexLen % 2 != 0 || hexLen < 2 * (HEADER_LEN + TAG_LEN) || hexLen > MAX_HEX) {
    return ERR_LENGTH;
  }
  size_t total = hexLen / 2;
  for (size_t i = 0; i < total; i++) {
    int8_t hi = hexValue(hex[i * 2]);
    int8_t lo = hexValue(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return ERR_NOT_HEX;
    packet_[i] = (uint8_t)((hi << 4) | lo);
  }

  size_t len = total - HEADER_LEN - TAG_LEN;
  if (outSize < len) return ERR_BUFFER;

  uint32_t session = get32(packet_);
  uint32_t counter = get32(packet_ + 4);

  // Replay protection: (session, counter) must only grow
  if (havePeer_ && (session < peerSession_ ||
                    (session == peerSession_ && counter <= peerCounter_))) {
    return ERR_REPLAY;
  }

  setupCipher(rxDir_, session, counter);
  cipher_.decrypt(out, packet_ + HEADER_LEN, len);
  bool ok = cipher_.checkTag(packet_ + HEADER_LEN + len, TAG_LEN);
  cipher_.clear();

  if (!ok) {
    wipe(out, len);   // never hand out unverified data
    return ERR_BAD_TAG;
  }

  // Update replay state only after the tag is verified
  havePeer_ = true;
  peerSession_ = session;
  peerCounter_ = counter;
  return (int)len;
}

// ------------------------------ LineReader -------------------------------

LineReader::LineReader(char *buf, size_t size, uint32_t timeoutMs)
  : buf_(buf), size_(size), len_(0), timeoutMs_(timeoutMs),
    lastByteMs_(0), overflow_(false), ready_(false) {
  clear();
}

void LineReader::clear() {
  wipe(buf_, size_);
  len_ = 0;
  overflow_ = false;
  ready_ = false;
}

LineReader::Event LineReader::feed(char c, uint32_t nowMs) {
  if (ready_) clear();
  lastByteMs_ = nowMs;

  if (c == '\r') return NONE;
  if (c == '\n') {
    if (overflow_) {
      clear();
      return DROPPED_TOO_LONG;
    }
    if (len_ == 0) return NONE;
    buf_[len_] = 0;
    ready_ = true;
    return LINE;
  }
  if (len_ < size_ - 1) buf_[len_++] = c;
  else overflow_ = true;
  return NONE;
}

LineReader::Event LineReader::poll(uint32_t nowMs) {
  if (!ready_ && receiving() && nowMs - lastByteMs_ > timeoutMs_) {
    clear();
    return DROPPED_TIMEOUT;
  }
  return NONE;
}

}  // namespace ebs
