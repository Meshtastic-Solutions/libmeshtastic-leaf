#pragma once

#include "MeshTypes.h"
#include <stdint.h>

namespace libmeshtastic_leaf {

// The Data submessage and the Routing payload an ack carries. Kept apart from
// MeshPacket so encoding a payload does not drag in the crypto engine.
class MeshPayloadCodec {
public:
  static bool encodeDataMessage(meshtastic_PortNum portNum,
                                const uint8_t *payload, size_t payloadLen,
                                uint8_t *outBuffer, size_t &outLen,
                                PacketId requestId = 0,
                                const uint8_t *signature = nullptr);

  // What the firmware signs under its Balanced and Strict policies:
  // broadcasts, plus NodeInfo and position when unicast, since PKI never
  // covers those two. Never a traceroute, which every hop rewrites.
  static bool isSignable(meshtastic_PortNum portNum, NodeNum to);

  // Fills portNum, payload, requestId, the rest of the envelope and the
  // signature. The signature is not checked here; that needs a key, which is
  // the application's to choose. buffer may alias out.payload.
  static bool decodeDataMessage(const uint8_t *buffer, size_t bufLen,
                                MeshPacket &out);

  // An ack is a Routing message reporting success. The generated types stay in
  // the implementation so no public header includes them.
  static bool encodeRoutingAck(uint8_t *outBuffer, size_t &outLen);

  // True for a Routing message that answers a packet: isAck says whether it
  // reports success or carries an error, a nak.
  static bool decodeRouting(const uint8_t *payload, size_t payloadLen,
                            bool &isAck);

  // Appends Routing.ack_proof to an encoded Routing message. The proof covers
  // the bytes before it, so they are left exactly as they are.
  static bool appendAckProof(uint8_t *routing, size_t &routingLen,
                             size_t capacity,
                             const uint8_t proof[ACK_PROOF_SIZE]);

  // Takes Routing.ack_proof out of a received payload, leaving in rest the
  // bytes the proof was computed over. False if there is none, or it is
  // malformed. rest needs room for payloadLen bytes.
  static bool extractAckProof(const uint8_t *payload, size_t payloadLen,
                              uint8_t proof[ACK_PROOF_SIZE], uint8_t *rest,
                              size_t &restLen);

  // A User message, which is what a NodeInfo carries. publicKey may be null.
  static bool encodeUser(NodeNum nodeNum, const char *longName,
                         const char *shortName, const uint8_t *publicKey,
                         uint8_t *outBuffer, size_t &outLen);
};

} // namespace libmeshtastic_leaf
