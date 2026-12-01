
#include "MeshCrypto.h"
#include "MeshNonce.h"
#include "third_party/aes-ccm.h"
#include <string.h>

namespace libmeshtastic_leaf {

MeshCrypto::MeshCrypto() : ctr128_(nullptr), ctr256_(nullptr) {
  memset(nonce_, 0, sizeof(nonce_));
}

MeshCrypto::~MeshCrypto() {
  delete ctr128_;
  delete ctr256_;
}

void MeshCrypto::setKey(const CryptoKey &key) { key_ = key; }

void MeshCrypto::initNonce(NodeNum fromNode, uint64_t packetId) {
  buildMeshNonce(fromNode, packetId, 0, nonce_);
}

void MeshCrypto::encryptAESCtr(uint8_t *bytes, size_t numBytes) {
  delete ctr128_;
  delete ctr256_;
  ctr128_ = nullptr;
  ctr256_ = nullptr;

  if (key_.length == 16) {
    ctr128_ = new CTR<AES128>();
    ctr128_->setKey(key_.bytes, 16);
    ctr128_->setIV(nonce_, 16);
    ctr128_->setCounterSize(4);

    ctr128_->encrypt(bytes, bytes, numBytes);
  } else if (key_.length == 32) {
    ctr256_ = new CTR<AES256>();
    ctr256_->setKey(key_.bytes, 32);
    ctr256_->setIV(nonce_, 16);
    ctr256_->setCounterSize(4);

    ctr256_->encrypt(bytes, bytes, numBytes);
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
