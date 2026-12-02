#pragma once

#include <RNG.h>
#include <stddef.h>
#include <stdint.h>

#if defined(ARDUINO)
#include <Arduino.h>
#endif

namespace libmeshtastic_leaf {

// The platforms the Crypto library reads a hardware generator on. Anywhere
// else its pool starts from a constant and the build time, which every board
// flashed with the same binary shares. STM32WL is left out: the library never
// points its RNG handle at the peripheral or clocks it, so what it reads there
// cannot be trusted. Its built-in radio supplies noise instead.
#if (defined(__arm__) && defined(__SAM3X8E__)) || defined(ESP8266) ||          \
    defined(ESP32)
constexpr bool PLATFORM_HAS_TRNG = true;
#else
constexpr bool PLATFORM_HAS_TRNG = false;
#endif

namespace detail {
// Latches once real entropy is in the pool; never cleared.
inline bool entropyStirred(bool stirred = false) {
  static bool seen = false;
  seen = seen || stirred;
  return seen;
}
} // namespace detail

// Everything an attacker must not predict. Never randomSeed(): on ESP32 that
// downgrades the core random(). See ARCHITECTURE.md.
inline void ensureEntropy() {
  static bool started = false;
  if (!started) {
    started = true;
    CryptRNG.begin("libmeshtastic_leaf");
  }
}

// Bytes that are all alike carry nothing. A radio without a noise source,
// SX128x among them, reads back zero every time.
inline bool looksLikeNoise(const uint8_t *in, size_t len) {
  for (size_t i = 1; i < len; i++) {
    if (in[i] != in[0]) {
      return true;
    }
  }
  return false;
}

// Whether anything unpredictable is behind the pool yet: a hardware generator,
// or entropy stirred in. Without it keys and nonces follow from the build.
inline bool hasEntropy() {
  return PLATFORM_HAS_TRNG || detail::entropyStirred();
}

inline void fillRandom(uint8_t *out, size_t len) {
  ensureEntropy();
  CryptRNG.rand(out, len);
}

// Entropy from a source this header has no access to, such as radio noise or
// the chip's own generator. It counts towards hasEntropy() unless every byte
// is the same, so hand it only what an attacker cannot predict.
inline void stirEntropy(const uint8_t *in, size_t len) {
  ensureEntropy();
  CryptRNG.stir(in, len);
  detail::entropyStirred(looksLikeNoise(in, len));
}

inline uint32_t randomUint32() {
  uint32_t value = 0;
  fillRandom(reinterpret_cast<uint8_t *>(&value), sizeof(value));
  return value;
}

} // namespace libmeshtastic_leaf
