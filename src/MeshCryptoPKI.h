
#pragma once

#include "MeshSigning.h"
#include "MeshTypes.h"

namespace libmeshtastic_leaf {

class MeshCryptoPKI {
public:
  MeshCryptoPKI();
  ~MeshCryptoPKI();

  // A keypair the mesh will accept, retried until usable. False means there is
  // no entropy yet (see hasEntropy()) or the source is broken; do not fall
  // back to the buffer contents.
  static bool generateKeyPair(uint8_t pubKey[32], uint8_t privKey[32]);

  // Whether a public key is one the mesh will accept, applying the same rules
  // as generateKeyPair. Use it on a key loaded back from storage.
  static bool isUsablePublicKey(const uint8_t pubKey[32]);

  // The private key is clamped first, as the firmware does since 2.8.2, so a
  // key stored unclamped gives the public key of its clamped form.
  static bool regeneratePublicKey(uint8_t pubKey[32],
                                  const uint8_t privKey[32]);

  // Clamped on the way in, so key agreement and signing use one key.
  void setPrivateKey(const uint8_t privKey[32]);

  // XEdDSA over the buffer buildSigningBuffer() lays out: the addressing, the
  // whole Data envelope and the payload.
  bool signPacket(const SignedFields &fields, const uint8_t *payload,
                  size_t payloadLen, uint8_t signature[64]);

  // Checks the signature on a received packet. No node database here, so the
  // caller picks the key to trust. See the PKI section of README.md.
  static bool verifyPacket(const uint8_t pubKey[32], const MeshPacket &packet);

  // Routing.ack_proof: HMAC-SHA256 under the PKI shared key over
  // "ack" | from | to | request_id | routing, cut to ACK_PROOF_SIZE bytes.
  // from and to are the ack's own, and routing is the encoded Routing
  // message without the proof.
  bool computeAckProof(const uint8_t peerPublic[32], NodeNum ackFrom,
                       NodeNum ackTo, PacketId requestId,
                       const uint8_t *routing, size_t routingLen,
                       uint8_t proof[ACK_PROOF_SIZE]);

  // The AES-CCM nonce. Public so a test can pin the layout.
  static void initNonce(NodeNum fromNode, uint64_t packetId,
                        uint32_t extraNonce, uint8_t nonce[13]);

  bool hasPrivateKey() const;

  bool encrypt(NodeNum toNode, NodeNum fromNode, const uint8_t remotePublic[32],
               uint64_t packetId, const uint8_t *plain, size_t plainLen,
               uint8_t *crypt);

  bool decrypt(NodeNum fromNode, const uint8_t remotePublic[32],
               uint64_t packetId, const uint8_t *crypt, size_t cryptLen,
               uint8_t *plain);

private:
  bool deriveSharedKey(const uint8_t remotePublic[32], uint8_t sharedKey[32]);
  void clearSharedKeys();

  static void sha256Hash(uint8_t *data, size_t len);

  uint8_t privateKey_[32]; ///< This node's private key
  uint8_t signPrivateKey_[64];
  uint8_t signPublicKey_[32];
  bool hasKey_; ///< True if private key is set

  // An X25519 costs real time on a small MCU and anyone can make this node
  // run one, so the last few shared keys are kept, matched on the whole peer
  // key as the firmware does.
  static constexpr uint8_t SHARED_KEY_CACHE_SIZE = 4;
  struct SharedKey {
    uint8_t peer[32];
    uint8_t key[32];
    bool used;
  };
  SharedKey sharedKeys_[SHARED_KEY_CACHE_SIZE];
  uint8_t nextSharedKey_;
};

} // namespace libmeshtastic_leaf
