
#include "MeshCrypto.h"
#include "MeshNonce.h"
#include "third_party/aes-ccm.h"
#include <string.h>

namespace libmeshtastic_leaf {

MeshCrypto::MeshCrypto() { memset(nonce_, 0, sizeof(nonce_)); }

void MeshCrypto::setKey(const CryptoKey &key) { key_ = key; }

void MeshCrypto::initNonce(NodeNum fromNode, uint64_t packetId) {
  buildMeshNonce(fromNode, packetId, 0, nonce_);
}

// On the stack, so copies of a channel share nothing and the key schedule is
// wiped when it goes out of scope.
template <typename Cipher>
static void aesCtr(const CryptoKey &key, const uint8_t nonce[16],
                   uint8_t *bytes, size_t numBytes) {
  CTR<Cipher> ctr;
  ctr.setKey(key.bytes, key.length);
  ctr.setIV(nonce, 16);
  ctr.setCounterSize(4);
  ctr.encrypt(bytes, bytes, numBytes);
}

void MeshCrypto::encryptAESCtr(uint8_t *bytes, size_t numBytes) const {
  if (key_.length == 16) {
    aesCtr<AES128>(key_, nonce_, bytes, numBytes);
  } else if (key_.length == 32) {
    aesCtr<AES256>(key_, nonce_, bytes, numBytes);
  }
}

void MeshCrypto::encrypt(NodeNum fromNode, uint64_t packetId, uint8_t *bytes,
                         size_t numBytes) {
  if (!key_.isValid() || numBytes == 0) {
    return; // No encryption if key is not set
  }
  initNonce(fromNode, packetId);
  encryptAESCtr(bytes, numBytes);
}

void MeshCrypto::decrypt(NodeNum fromNode, uint64_t packetId, uint8_t *bytes,
                         size_t numBytes) {
  // CTR is symmetric.
  encrypt(fromNode, packetId, bytes, numBytes);
}

// The firmware's associated data: from then to, little endian.
static void buildAad(NodeNum fromNode, NodeNum toNode, uint8_t aad[8]) {
  for (uint8_t i = 0; i < 4; i++) {
    aad[i] = (uint8_t)(fromNode >> (8 * i));
    aad[4 + i] = (uint8_t)(toNode >> (8 * i));
  }
}

bool MeshCrypto::encryptCCM(NodeNum fromNode, NodeNum toNode, uint64_t packetId,
                            const uint8_t *plain, size_t numBytes,
                            uint8_t *crypt) {
  if (!key_.isValid()) {
    return false;
  }
  initNonce(fromNode, packetId);
  uint8_t aad[8];
  buildAad(fromNode, toNode, aad);
  // CCM takes the first 13 bytes of the channel nonce.
  return aes_ccm_ae(key_.bytes, key_.length, nonce_, MESHTASTIC_AEAD_OVERHEAD,
                    plain, numBytes, aad, sizeof(aad), crypt,
                    crypt + numBytes) == 0;
}

bool MeshCrypto::decryptCCM(NodeNum fromNode, NodeNum toNode, uint64_t packetId,
                            const uint8_t *crypt, size_t cryptLen,
                            uint8_t *plain) {
  if (!key_.isValid() || cryptLen <= MESHTASTIC_AEAD_OVERHEAD) {
    return false;
  }
  initNonce(fromNode, packetId);
  uint8_t aad[8];
  buildAad(fromNode, toNode, aad);
  const size_t plainLen = cryptLen - MESHTASTIC_AEAD_OVERHEAD;
  return aes_ccm_ad(key_.bytes, key_.length, nonce_, MESHTASTIC_AEAD_OVERHEAD,
                    crypt, plainLen, aad, sizeof(aad), crypt + plainLen, plain);
}

} // namespace libmeshtastic_leaf
