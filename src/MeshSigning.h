#pragma once

#include "MeshTypes.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace libmeshtastic_leaf {

constexpr size_t XEDDSA_SIGNATURE_SIZE = 64;

/// Leads every signed buffer, so one layout can never be read as another.
constexpr uint8_t XEDDSA_SIGNING_VERSION = 0x01;

/// version | from | id | to | portnum | request_id | reply_id | emoji |
/// bitfield | flags. Fixed length, so the payload boundary never moves.
constexpr size_t XEDDSA_SIGNED_HEADER_LEN = 1 + 8 * 4 + 1;

constexpr uint8_t XEDDSA_FLAG_WANT_RESPONSE = 0x01;
constexpr uint8_t XEDDSA_FLAG_HAS_BITFIELD = 0x02;

/// What Data.xeddsa_signature costs on the air: a tag, a length and the bytes.
constexpr size_t XEDDSA_SIGNATURE_FIELD_LEN = 2 + XEDDSA_SIGNATURE_SIZE;

/// Everything a signature covers besides the payload: the addressing and the
/// whole Data envelope. The hop fields and the channel are left out, since
/// relays rewrite the first and the wire carries only a hash of the second.
struct SignedFields {
  NodeNum from;
  PacketId id;
  NodeNum to;
  uint32_t portnum;
  PacketId requestId;
  PacketId replyId;
  uint32_t emoji;
  uint8_t bitfield;
  bool hasBitfield;
  bool wantResponse;
};

inline SignedFields signedFieldsOf(const MeshPacket &packet) {
  SignedFields f;
  f.from = packet.header.from;
  f.id = packet.header.id;
  f.to = packet.header.to;
  f.portnum = (uint32_t)packet.portNum;
  f.requestId = packet.requestId;
  f.replyId = packet.replyId;
  f.emoji = packet.emoji;
  f.bitfield = packet.bitfield;
  f.hasBitfield = packet.hasBitfield;
  f.wantResponse = packet.wantResponse;
  return f;
}

namespace detail {
inline uint8_t *putLE32(uint8_t *out, uint32_t v) {
  for (uint8_t i = 0; i < 4; i++) {
    out[i] = (uint8_t)(v >> (8 * i));
  }
  return out + 4;
}
} // namespace detail

// The bytes an XEdDSA signature covers, laid out as firmware 2.8.1 and later
// build them. Returns the length written, or 0 if out is too small.
inline size_t buildSigningBuffer(const SignedFields &f, const uint8_t *payload,
                                 size_t payloadLen, uint8_t *out,
                                 size_t outSize) {
  const size_t total = XEDDSA_SIGNED_HEADER_LEN + payloadLen;
  if (out == nullptr || total > outSize ||
      (payloadLen > 0 && payload == nullptr)) {
    return 0;
  }

  uint8_t *w = out;
  *w++ = XEDDSA_SIGNING_VERSION;
  w = detail::putLE32(w, f.from);
  w = detail::putLE32(w, f.id);
  w = detail::putLE32(w, f.to);
  w = detail::putLE32(w, f.portnum);
  w = detail::putLE32(w, f.requestId);
  w = detail::putLE32(w, f.replyId);
  w = detail::putLE32(w, f.emoji);
  // An absent bitfield signs as zero; the flags byte records whether it was
  // there, so stripping it is not the same as sending it empty.
  w = detail::putLE32(w, f.hasBitfield ? f.bitfield : 0);
  *w++ = (uint8_t)((f.wantResponse ? XEDDSA_FLAG_WANT_RESPONSE : 0) |
                   (f.hasBitfield ? XEDDSA_FLAG_HAS_BITFIELD : 0));
  if (payloadLen > 0) {
    memcpy(w, payload, payloadLen);
  }
  return total;
}

} // namespace libmeshtastic_leaf
