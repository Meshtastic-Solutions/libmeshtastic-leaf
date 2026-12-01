
#pragma once

#include "MeshTypes.h"

#include <AES.h>
#include <CTR.h>

namespace libmeshtastic_leaf {

class MeshCrypto {
public:
  MeshCrypto();
  ~MeshCrypto();

  void setKey(const CryptoKey &key);

  void encrypt(NodeNum fromNode, uint64_t packetId, uint8_t *bytes,
               size_t numBytes);

  void decrypt(NodeNum fromNode, uint64_t packetId, uint8_t *bytes,
               size_t numBytes);

  // AES-CCM channels: the channel nonce, a 12 byte tag after the ciphertext,
  // and from and to as associated data. crypt needs numBytes plus
  // MESHTASTIC_AEAD_OVERHEAD.
  bool encryptCCM(NodeNum fromNode, NodeNum toNode, uint64_t packetId,
                  const uint8_t *plain, size_t numBytes, uint8_t *crypt);

  // cryptLen counts the tag. False if the tag does not check out.
  bool decryptCCM(NodeNum fromNode, NodeNum toNode, uint64_t packetId,
                  const uint8_t *crypt, size_t cryptLen, uint8_t *plain);

private:
  void initNonce(NodeNum fromNode, uint64_t packetId);

  void encryptAESCtr(uint8_t *bytes, size_t numBytes);

  CryptoKey key_;       ///< Current encryption key
  uint8_t nonce_[16];   ///< 128-bit nonce
  CTR<AES128> *ctr128_; ///< CTR mode for AES128
  CTR<AES256> *ctr256_; ///< CTR mode for AES256
};

} // namespace libmeshtastic_leaf
