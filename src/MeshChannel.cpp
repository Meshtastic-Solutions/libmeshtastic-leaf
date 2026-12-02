
#include "MeshChannel.h"
#include <string.h>

namespace libmeshtastic_leaf {

MeshChannel::MeshChannel() : hash_(0), aead_(false) {
  memset(name_, 0, sizeof(name_));
}

// Folded into the hash of an AES-CCM channel, so it never shares a hash with
// the AES-CTR channel of the same name and key.
static constexpr uint8_t AEAD_HASH_MASK = 0xAE;

uint8_t MeshChannel::xorHash(const uint8_t *data, size_t len) {
  uint8_t hash = 0;
  for (size_t i = 0; i < len; i++) {
    hash ^= data[i];
  }
  return hash;
}

ChannelHash MeshChannel::calculateHash(const char *name, const CryptoKey &key,
                                       bool aead) {
  uint8_t h = 0;
  if (name && name[0]) {
    h = xorHash(reinterpret_cast<const uint8_t *>(name), strlen(name));
  }

  if (key.isValid()) {
    h ^= xorHash(key.bytes, key.length);
  }

  if (aead) {
    h ^= AEAD_HASH_MASK;
  }

  return h;
}

void MeshChannel::expandPSK(const uint8_t *psk, size_t pskLen,
                            CryptoKey &outKey) {
  memset(outKey.bytes, 0, sizeof(outKey.bytes));

  if (pskLen == 0) {
    outKey.length = 0;
    return;
  }

  if (pskLen == 1) {
    uint8_t pskIndex = psk[0];

    if (pskIndex == 0) {
      outKey.length = 0;
      return;
    }

    memcpy(outKey.bytes, DEFAULT_PSK, sizeof(DEFAULT_PSK));
    outKey.length = sizeof(DEFAULT_PSK);

    if (pskIndex > 1) {
      outKey.bytes[sizeof(DEFAULT_PSK) - 1] += (pskIndex - 1);
    }
    return;
  }

  size_t copyLen =
      (pskLen <= sizeof(outKey.bytes)) ? pskLen : sizeof(outKey.bytes);
  memcpy(outKey.bytes, psk, copyLen);

  outKey.length = pskLen <= 16 ? 16 : 32;
}

void MeshChannel::rename(const char *name) {
  // Through a copy, so renaming to getName() does not wipe its own input.
  char next[MAX_CHANNEL_NAME_LEN + 1] = {0};
  if (name && name[0]) {
    strncpy(next, name, MAX_CHANNEL_NAME_LEN);
  }
  memcpy(name_, next, sizeof(name_));
  hash_ = calculateHash(name_, key_, aead_);
}

bool MeshChannel::setChannel(const uint8_t *psk, size_t pskLen,
                             const char *name, bool aead) {
  expandPSK(psk, pskLen, key_);
  aead_ = aead && key_.isValid();
  rename(name);

  crypto_.setKey(key_);

  return true;
}

void MeshChannel::setDefaultChannel() {
  // Default channel uses PSK index 1 (the default public key)
  uint8_t defaultPskIndex = 1;
  setChannel(&defaultPskIndex, 1, "");
}

} // namespace libmeshtastic_leaf
