#include "MeshPayload.h"

#include "generated/meshtastic/leafdata.pb.h"
#include <pb_decode.h>
#include <pb_encode.h>
#include <stdio.h>
#include <string.h>

namespace libmeshtastic_leaf {

bool MeshPayloadCodec::encodeDataMessage(meshtastic_PortNum portNum,
                                         const uint8_t *payload,
                                         size_t payloadLen, uint8_t *outBuffer,
                                         size_t &outLen, PacketId requestId,
                                         const uint8_t *signature) {
  meshtastic_Data data = meshtastic_Data_init_zero;
  data.portnum = portNum;
  data.request_id = requestId;
  if (signature != nullptr) {
    data.xeddsa_signature.size = 64;
    memcpy(data.xeddsa_signature.bytes, signature, 64);
  }
  data.payload.size = payloadLen;

  if (payloadLen > sizeof(data.payload.bytes)) {
    return false;
  }
  memcpy(data.payload.bytes, payload, payloadLen);

  pb_ostream_t stream =
      pb_ostream_from_buffer(outBuffer, MAX_ENCRYPTED_PAYLOAD);
  if (!pb_encode(&stream, meshtastic_Data_fields, &data)) {
    return false;
  }

  outLen = stream.bytes_written;
  return true;
}

bool MeshPayloadCodec::decodeDataMessage(const uint8_t *buffer, size_t bufLen,
                                         MeshPacket &out) {
  meshtastic_Data data = meshtastic_Data_init_zero;

  // Decoded in full before anything is written to out, so buffer may be
  // out.payload itself.
  pb_istream_t stream = pb_istream_from_buffer(buffer, bufLen);
  if (!pb_decode(&stream, meshtastic_Data_fields, &data)) {
    return false;
  }
  static_assert(sizeof(data.payload.bytes) <= sizeof(out.payload),
                "Data.payload must fit MeshPacket.payload");

  out.portNum = data.portnum;
  out.payloadLen = data.payload.size;
  memcpy(out.payload, data.payload.bytes, data.payload.size);
  out.requestId = data.request_id;
  out.replyId = data.reply_id;
  out.emoji = data.emoji;
  out.hasBitfield = data.has_bitfield;
  out.bitfield = data.has_bitfield ? data.bitfield : 0;
  out.wantResponse = data.want_response;

  out.hasSignature = data.xeddsa_signature.size == 64;
  if (out.hasSignature) {
    memcpy(out.signature, data.xeddsa_signature.bytes, 64);
  } else {
    memset(out.signature, 0, sizeof(out.signature));
  }

  return true;
}

bool MeshPayloadCodec::isSignable(meshtastic_PortNum portNum, NodeNum to) {
  if (portNum == meshtastic_PortNum_TRACEROUTE_APP) {
    return false;
  }
  return to == BROADCAST_ADDR || portNum == meshtastic_PortNum_NODEINFO_APP ||
         portNum == meshtastic_PortNum_POSITION_APP;
}

bool MeshPayloadCodec::encodeRoutingAck(uint8_t *outBuffer, size_t &outLen) {
  meshtastic_Routing routing = meshtastic_Routing_init_zero;
  routing.which_variant = meshtastic_Routing_error_reason_tag;
  routing.error_reason = meshtastic_Routing_Error_NONE;

  pb_ostream_t stream =
      pb_ostream_from_buffer(outBuffer, MAX_ENCRYPTED_PAYLOAD);
  if (!pb_encode(&stream, meshtastic_Routing_fields, &routing)) {
    return false;
  }
  outLen = stream.bytes_written;
  return true;
}

bool MeshPayloadCodec::decodeRouting(const uint8_t *payload, size_t payloadLen,
                                     bool &isAck) {
  meshtastic_Routing routing = meshtastic_Routing_init_zero;
  pb_istream_t stream = pb_istream_from_buffer(payload, payloadLen);
  if (!pb_decode(&stream, meshtastic_Routing_fields, &routing)) {
    return false;
  }
  // The firmware reads an empty Routing as success, so this does too.
  if (routing.which_variant == 0) {
    isAck = true;
    return true;
  }
  if (routing.which_variant != meshtastic_Routing_error_reason_tag) {
    return false;
  }
  isAck = routing.error_reason == meshtastic_Routing_Error_NONE;
  return true;
}

static_assert(sizeof(meshtastic_Routing_ack_proof_t::bytes) == ACK_PROOF_SIZE,
              "ACK_PROOF_SIZE must match the generated Routing.ack_proof");

bool MeshPayloadCodec::appendAckProof(uint8_t *routing, size_t &routingLen,
                                      size_t capacity,
                                      const uint8_t proof[ACK_PROOF_SIZE]) {
  if (routingLen > capacity) {
    return false;
  }
  // Appended rather than re-encoded: the receiver cuts the field back out of
  // the bytes as they arrived, so everything before it has to stay put.
  pb_ostream_t stream =
      pb_ostream_from_buffer(routing + routingLen, capacity - routingLen);
  if (!pb_encode_tag(&stream, PB_WT_STRING, meshtastic_Routing_ack_proof_tag) ||
      !pb_encode_string(&stream, proof, ACK_PROOF_SIZE)) {
    return false;
  }
  routingLen += stream.bytes_written;
  return true;
}

bool MeshPayloadCodec::extractAckProof(const uint8_t *payload,
                                       size_t payloadLen,
                                       uint8_t proof[ACK_PROOF_SIZE],
                                       uint8_t *rest, size_t &restLen) {
  // Walked with the parser rather than assumed to be the last field, which it
  // stops being the day Routing gains a field 5.
  pb_istream_t stream = pb_istream_from_buffer(payload, payloadLen);
  size_t fieldStart = 0;
  size_t fieldLen = 0;
  bool found = false;

  while (true) {
    const size_t tagStart = payloadLen - stream.bytes_left;
    uint32_t tag;
    pb_wire_type_t wireType;
    bool eof = false;
    if (!pb_decode_tag(&stream, &wireType, &tag, &eof)) {
      if (eof) {
        break;
      }
      return false;
    }

    if (tag == meshtastic_Routing_ack_proof_tag && wireType == PB_WT_STRING) {
      // Two proofs would mean two possible verdicts. Refuse both.
      if (found) {
        return false;
      }
      pb_istream_t sub;
      if (!pb_make_string_substream(&stream, &sub)) {
        return false;
      }
      if (sub.bytes_left != ACK_PROOF_SIZE ||
          !pb_read(&sub, proof, ACK_PROOF_SIZE) ||
          !pb_close_string_substream(&stream, &sub)) {
        return false;
      }
      found = true;
      fieldStart = tagStart;
      fieldLen = (payloadLen - stream.bytes_left) - tagStart;
      continue;
    }

    if (!pb_skip_field(&stream, wireType)) {
      return false;
    }
  }

  if (!found) {
    return false;
  }
  const size_t tail = payloadLen - (fieldStart + fieldLen);
  memcpy(rest, payload, fieldStart);
  memcpy(rest + fieldStart, payload + fieldStart + fieldLen, tail);
  restLen = fieldStart + tail;
  return true;
}

bool MeshPayloadCodec::encodeUser(NodeNum nodeNum, const char *longName,
                                  const char *shortName,
                                  const uint8_t *publicKey, uint8_t *outBuffer,
                                  size_t &outLen) {
  meshtastic_User user = meshtastic_User_init_zero;

  // The id is the node number as the mesh writes it, "!" then eight hex.
  snprintf(user.id, sizeof(user.id), "!%08x", (unsigned)nodeNum);

  if (longName != nullptr && longName[0] != '\0') {
    strncpy(user.long_name, longName, sizeof(user.long_name) - 1);
  } else {
    snprintf(user.long_name, sizeof(user.long_name), "Meshtastic %04x",
             (unsigned)(nodeNum & 0xFFFF));
  }

  if (shortName != nullptr && shortName[0] != '\0') {
    strncpy(user.short_name, shortName, sizeof(user.short_name) - 1);
  } else {
    snprintf(user.short_name, sizeof(user.short_name), "%04x",
             (unsigned)(nodeNum & 0xFFFF));
  }

  user.hw_model = meshtastic_HardwareModel_PRIVATE_HW;
  user.role = meshtastic_Config_DeviceConfig_Role_CLIENT;

  if (publicKey != nullptr) {
    user.public_key.size = 32;
    memcpy(user.public_key.bytes, publicKey, 32);
  }

  pb_ostream_t stream =
      pb_ostream_from_buffer(outBuffer, MAX_ENCRYPTED_PAYLOAD);
  if (!pb_encode(&stream, meshtastic_User_fields, &user)) {
    return false;
  }
  outLen = stream.bytes_written;
  return true;
}

} // namespace libmeshtastic_leaf
