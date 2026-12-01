
#include "libmeshtastic_leaf.h"

#include "MeshEntropy.h"
#include <string.h>

namespace libmeshtastic_leaf {

// RadioLib callbacks carry no context, so this is file scope: one instance per
// process. Sent and received share the DIO1 action, split by the TX state.
static volatile bool radioIrqFlag = false;

static void onRadioIrq() { radioIrqFlag = true; }

libmeshtastic_leaf::libmeshtastic_leaf()
    : phy_(nullptr), channelSet_(false), channelNamed_(false),
      pkiKeyLookup_(nullptr), receiveCallback_(nullptr), initialized_(false),
      rxLen_(0), rxPending_(false), lastRssi_(0), lastSnr_(0.0f),
      reliableBroadcastAttempts_(3), reliableUnicastAttempts_(5),
      sendAcks_(true), signing_(true), nodeNum_(0), hasPublicKey_(false),
      nodeInfoIntervalMsec_(DEFAULT_NODE_INFO_SECS * 1000UL),
      nextNodeInfoMsec_(0), lastSendResult_(SendResult::OK),
      dutyCycleLimit_(100.0f), dutyCycleSet_(false), carrierSense_(true),
      cwMin_(3), cwMax_(8), slotTimeMsec_(0), txState_(TxState::IDLE),
      txLen_(0), txId_(0), txAirtimeMsec_(0), backoffUntilMsec_(0),
      txDeadlineMsec_(0) {
  memset(&pending_, 0, sizeof(pending_));
  memset(&ack_, 0, sizeof(ack_));
  memset(rxBuffer_, 0, sizeof(rxBuffer_));
  memset(txBuffer_, 0, sizeof(txBuffer_));
  memset(publicKey_, 0, sizeof(publicKey_));
  memset(longName_, 0, sizeof(longName_));
  memset(shortName_, 0, sizeof(shortName_));
}

libmeshtastic_leaf::~libmeshtastic_leaf() { end(); }

bool libmeshtastic_leaf::begin(const MeshConfig &config, PhysicalLayer *phy) {
  if (phy == nullptr) {
    return false;
  }

  config_ = config;
  phy_ = phy;

  // A key handed in before begin() still decides the node number, so the
  // order the application calls these in does not matter.
  if (hasPublicKey_) {
    nodeNum_ = MeshNodeId::nodeNumFromPublicKey(publicKey_, sizeof(publicKey_));
  }

  // A channel set before begin() stands; falling back to the public one here
  // would send everything under a published key. An unnamed channel is called
  // after the preset, which is only known now.
  if (!channelSet_) {
    setDefaultChannel();
  } else if (!channelNamed_) {
    channel_.rename(resolveChannelName(""));
  }

  if (!applyRfConfig()) {
    return false;
  }

  slotTimeMsec_ = MeshRegion::slotTimeMsec(
      config_.radio.preset, MeshRegion::isWideLoRa(config_.radio.region));

  // Radio noise for the pool. Where the Crypto library has no hardware
  // generator it is the only entropy there is, unless the sketch stirred some
  // in, and a radio without a noise source reads back zeros. Running on
  // without any would make packet ids, and so cipher nonces, repeat each boot.
  uint8_t noise[32];
  for (uint8_t i = 0; i < sizeof(noise); i++) {
    noise[i] = phy_->randomByte();
  }
  stirEntropy(noise, sizeof(noise));
  memset(noise, 0, sizeof(noise));
  if (!hasEntropy()) {
    return false;
  }

  // The node number is what makes two nodes back off differently; the pool
  // only adds to it.
  rng_.seed(nodeNum_ ^ randomUint32());
  airtime_.reset(millis());
  history_.clear();
  stopRetransmission();
  ack_.queued = false;
  // Announce shortly after startup, then on the interval.
  nextNodeInfoMsec_ = millis() + 15000;
  txState_ = TxState::IDLE;

  // The region's limit, unless the application set its own.
  if (!dutyCycleSet_) {
    const RegionInfo *region = MeshRegion::getRegion(config_.radio.region);
    dutyCycleLimit_ = region ? region->dutyCycle : 100.0f;
  }

  radioIrqFlag = false;
  phy_->setPacketReceivedAction(onRadioIrq);
  if (phy_->startReceive() != RADIOLIB_ERR_NONE) {
    return false;
  }

  initialized_ = true;
  return true;
}

bool libmeshtastic_leaf::applyRfConfig() {
  const RadioConfig &rf = config_.radio;

  const bool wideLora = MeshRegion::isWideLoRa(rf.region);
  const ModemParams params = MeshRegion::getModemParams(rf.preset, wideLora);

  // SF, bandwidth and coding rate are set atomically. Every RadioLib LoRa
  // driver implements this, so no per-chip code is needed here.
  DataRate_t dr = {};
  dr.lora.spreadingFactor = params.sf;
  dr.lora.bandwidth = params.bw;
  dr.lora.codingRate = params.cr;
  if (phy_->setDataRate(dr, RADIOLIB_MODEM_LORA) != RADIOLIB_ERR_NONE) {
    return false;
  }

  // An explicit frequency wins, then a one-based slot the band has, otherwise
  // the region's own rule: its pinned slot, or a hash of the channel name.
  float freq = rf.frequency;
  if (freq <= 0.0f) {
    freq = MeshRegion::getFrequency(rf.region, rf.preset, channel_.getName(),
                                    rf.channelNum);
  }
  freq += rf.frequencyOffset;
  if (phy_->setFrequency(freq) != RADIOLIB_ERR_NONE) {
    return false;
  }

  // A one-byte sync word maps to the LoRa sync word on every driver
  uint8_t syncWord = MESHTASTIC_SYNC_WORD;
  if (phy_->setSyncWord(&syncWord, 1) != RADIOLIB_ERR_NONE) {
    return false;
  }

  const uint16_t preamble = MeshRegion::isWideLoRa(rf.region)
                                ? WIDE_LORA_PREAMBLE_LENGTH
                                : DEFAULT_PREAMBLE_LENGTH;
  if (phy_->setPreambleLength(preamble) != RADIOLIB_ERR_NONE) {
    return false;
  }

  int8_t power =
      rf.txPower != 0 ? rf.txPower : MeshRegion::getPowerLimit(rf.region);
  phy_->checkOutputPower(power, &power);
  return phy_->setOutputPower(power) == RADIOLIB_ERR_NONE;
}

void libmeshtastic_leaf::end() {
  if (phy_) {
    phy_->clearPacketReceivedAction();
    phy_->sleep();
  }
  initialized_ = false;
  phy_ = nullptr;
}

bool libmeshtastic_leaf::setChannel(const uint8_t *psk, size_t pskLen,
                                    const char *name, bool aead) {
  const bool ok =
      channel_.setChannel(psk, pskLen, resolveChannelName(name), aead);
  if (ok) {
    channelSet_ = true;
    channelNamed_ = name != nullptr && name[0] != '\0';
  }
  if (ok && initialized_) {
    applyRfConfig();
  }
  return ok;
}

void libmeshtastic_leaf::setDefaultChannel() {
  const uint8_t defaultPskIndex = 1;
  setChannel(&defaultPskIndex, 1, "");
}

// An empty channel name means the channel is named after the modem preset.
// The channel hash and the frequency slot both depend on this.
const char *libmeshtastic_leaf::resolveChannelName(const char *name) const {
  if (name != nullptr && name[0] != '\0') {
    return name;
  }
  return MeshRegion::getPresetName(config_.radio.preset);
}

ChannelHash libmeshtastic_leaf::getChannelHash() const {
  return channel_.getHash();
}

bool libmeshtastic_leaf::generateKeyPair(uint8_t pubKey[32],
                                         uint8_t privKey[32]) {
  return MeshCryptoPKI::generateKeyPair(pubKey, privKey);
}

bool libmeshtastic_leaf::isUsablePublicKey(const uint8_t pubKey[32]) {
  return MeshCryptoPKI::isUsablePublicKey(pubKey);
}

void libmeshtastic_leaf::setMyPrivateKey(const uint8_t privKey[32]) {
  pki_.setPrivateKey(privKey);
}

void libmeshtastic_leaf::onReceivePKI(PKIKeyLookup callback) {
  pkiKeyLookup_ = callback;
}

uint32_t libmeshtastic_leaf::sendText(const char *text, NodeNum dest) {
  if (!initialized_ || text == nullptr) {
    return 0;
  }

  size_t textLen = strlen(text);
  return sendData(meshtastic_PortNum_TEXT_MESSAGE_APP,
                  reinterpret_cast<const uint8_t *>(text), textLen, dest,
                  false);
}

uint32_t libmeshtastic_leaf::sendData(meshtastic_PortNum port,
                                      const uint8_t *data, size_t len,
                                      NodeNum dest, bool wantAck) {
  if (!initialized_) {
    return 0;
  }

  PacketHeader header;
  memset(&header, 0, sizeof(header));
  header.to = dest;
  header.from = nodeNum_;
  header.id = MeshPacketCodec::generatePacketId(nodeNum_);
  header.channel = channel_.getHash();
  header.setHopLimit(config_.hopLimit);
  header.setHopStart(config_.hopLimit);
  header.setWantAck(wantAck);

  return sendPacket(header, port, data, len, 0, false, nullptr);
}

uint32_t libmeshtastic_leaf::sendTextPKI(const char *text, NodeNum destNode,
                                         const uint8_t remotePubKey[32]) {
  if (!initialized_ || text == nullptr) {
    return 0;
  }

  size_t textLen = strlen(text);
  return sendDataPKI(meshtastic_PortNum_TEXT_MESSAGE_APP,
                     reinterpret_cast<const uint8_t *>(text), textLen, destNode,
                     remotePubKey, false);
}

uint32_t libmeshtastic_leaf::sendDataPKI(meshtastic_PortNum port,
                                         const uint8_t *data, size_t len,
                                         NodeNum destNode,
                                         const uint8_t remotePubKey[32],
                                         bool wantAck) {
  if (!initialized_ || !pki_.hasPrivateKey()) {
    return 0;
  }

  PacketHeader header;
  memset(&header, 0, sizeof(header));
  header.to = destNode;
  header.from = nodeNum_;
  header.id = MeshPacketCodec::generatePacketId(nodeNum_);
  header.channel = 0; // PKI indicator
  header.setHopLimit(config_.hopLimit);
  header.setHopStart(config_.hopLimit);
  header.setWantAck(wantAck);

  return sendPacket(header, port, data, len, 0, true, remotePubKey);
}

uint32_t libmeshtastic_leaf::sendPacket(PacketHeader &header,
                                        meshtastic_PortNum portNum,
                                        const uint8_t *payload, size_t len,
                                        PacketId requestId, bool usePKI,
                                        const uint8_t *remotePubKey) {
  if (!initialized_ || phy_ == nullptr) {
    return 0;
  }

  if (txState_ != TxState::IDLE) {
    lastSendResult_ = SendResult::TX_BUSY;
    return 0;
  }

  // from == 0 is refused by every receiver, so there is no point transmitting
  // before the public key that defines the node number has been set.
  if (!hasPublicKey_) {
    lastSendResult_ = SendResult::NO_IDENTITY;
    return 0;
  }

  const bool pki = usePKI && remotePubKey != nullptr;

  uint8_t dataMsg[MAX_ENCRYPTED_PAYLOAD];
  size_t dataMsgLen;
  if (!MeshPayloadCodec::encodeDataMessage(portNum, payload, len, dataMsg,
                                           dataMsgLen, requestId)) {
    return 0;
  }

  // Signed as the firmware's Balanced and Strict policies sign, and only when
  // the signature still fits: one that does not would break a packet that is
  // deliverable unsigned. PKI and an AES-CCM channel authenticate the packet
  // already, so neither is signed.
  if (signing_ && !pki && !channel_.isAEAD() && pki_.hasPrivateKey() &&
      MeshPayloadCodec::isSignable(portNum, header.to) &&
      dataMsgLen + XEDDSA_SIGNATURE_FIELD_LEN <= MAX_ENCRYPTED_PAYLOAD) {
    SignedFields fields = {};
    fields.from = header.from;
    fields.id = header.id;
    fields.to = header.to;
    fields.portnum = (uint32_t)portNum;
    fields.requestId = requestId;
    uint8_t signature[XEDDSA_SIGNATURE_SIZE];
    if (pki_.signPacket(fields, payload, len, signature) &&
        !MeshPayloadCodec::encodeDataMessage(
            portNum, payload, len, dataMsg, dataMsgLen, requestId, signature) &&
        !MeshPayloadCodec::encodeDataMessage(portNum, payload, len, dataMsg,
                                             dataMsgLen, requestId)) {
      return 0;
    }
  }

  uint8_t txBuffer[MAX_LORA_PAYLOAD_LEN];
  size_t txLen;

  if (pki) {
    if (!MeshPacketCodec::encodePacketPKI(header, dataMsg, dataMsgLen, pki_,
                                          remotePubKey, txBuffer, txLen)) {
      return 0;
    }
  } else {
    if (!MeshPacketCodec::encodePacket(header, dataMsg, dataMsgLen, channel_,
                                       txBuffer, txLen)) {
      return 0;
    }
  }

  const uint32_t airMsec = phy_->getTimeOnAir(txLen) / 1000;

  if (dutyCycleLimit_ < 100.0f) {
    airtime_.advance(millis());
    const float wouldBe = (float)(airtime_.txMsecLastHour() + airMsec) *
                          100.0f / (float)MeshAirtime::MSEC_PER_HOUR;
    if (wouldBe > dutyCycleLimit_) {
      lastSendResult_ = SendResult::DUTY_CYCLE;
      return 0;
    }
  }

  memcpy(txBuffer_, txBuffer, txLen);
  txLen_ = txLen;
  txId_ = header.id;
  txAirtimeMsec_ = airMsec;
  if (header.wantAck()) {
    startRetransmission(txBuffer, txLen, header.id, header.to, airMsec);
  }
  deferPendingAck(airMsec);
  backoffUntilMsec_ = millis() + computeBackoffMsec();
  txState_ = TxState::BACKOFF;
  lastSendResult_ = SendResult::OK;

  return header.id;
}

uint32_t libmeshtastic_leaf::computeBackoffMsec() {
  if (!carrierSense_) {
    return 0;
  }
  airtime_.advance(millis());
  float util = airtime_.channelUtilizationPercent();
  if (util > 100.0f) {
    util = 100.0f;
  }
  const uint8_t cw = cwMin_ + (uint8_t)((util / 100.0f) * (cwMax_ - cwMin_));
  const uint32_t slots = 1UL << cw;
  return rng_.below(slots) * slotTimeMsec_;
}

void libmeshtastic_leaf::serviceTx() {
  if (txState_ == TxState::BACKOFF) {
    if ((int32_t)(millis() - backoffUntilMsec_) < 0) {
      return;
    }

    // Someone else is mid-transmission: draw a fresh backoff and wait again.
    if (carrierSense_ && phy_->scanChannel() == RADIOLIB_LORA_DETECTED) {
      backoffUntilMsec_ = millis() + computeBackoffMsec();
      phy_->startReceive();
      return;
    }

    radioIrqFlag = false;
    if (phy_->startTransmit(txBuffer_, txLen_) != RADIOLIB_ERR_NONE) {
      lastSendResult_ = SendResult::RADIO_ERROR;
      finishTx();
      return;
    }

    txState_ = TxState::SENDING;
    txDeadlineMsec_ = millis() + txAirtimeMsec_ * 2 + 500;
    return;
  }

  if (txState_ == TxState::SENDING) {
    // The deadline is a backstop for a missed interrupt, not the normal path.
    if (!radioIrqFlag && (int32_t)(millis() - txDeadlineMsec_) < 0) {
      return;
    }
    radioIrqFlag = false;
    phy_->finishTransmit();
    airtime_.logTx(millis(), txAirtimeMsec_);
    finishTx();
  }
}

void libmeshtastic_leaf::finishTx() {
  txState_ = TxState::IDLE;
  txLen_ = 0;
  radioIrqFlag = false;
  phy_->startReceive();
}

void libmeshtastic_leaf::setReliableAttempts(uint8_t broadcast,
                                             uint8_t unicast) {
  reliableBroadcastAttempts_ = broadcast;
  reliableUnicastAttempts_ = unicast;
}

// Firmware timing: twice the airtime, a spread of contention slots, and the
// turnaround a relaying node needs.
uint32_t
libmeshtastic_leaf::retransmissionDelayMsec(uint32_t airtimeMsec) const {
  float util = airtime_.channelUtilizationPercent();
  if (util > 100.0f) {
    util = 100.0f;
  }
  const uint8_t cw = cwMin_ + (uint8_t)((util / 100.0f) * (cwMax_ - cwMin_));
  const uint32_t slots =
      (1UL << cw) + (2UL * cwMax_) + (1UL << ((cwMax_ + cwMin_) / 2));
  return (2UL * airtimeMsec) + (slots * slotTimeMsec_) + PROCESSING_TIME_MSEC;
}

void libmeshtastic_leaf::startRetransmission(const uint8_t *frame, size_t len,
                                             PacketId id, NodeNum to,
                                             uint32_t airtimeMsec) {
  // Recorded even without retries, so the ack can still be matched and its
  // proof checked.
  pending_.id = id;
  pending_.to = to;
  pending_.attemptsLeft = 0;

  const uint8_t attempts = (to == BROADCAST_ADDR) ? reliableBroadcastAttempts_
                                                  : reliableUnicastAttempts_;
  if (attempts <= 1 || len > sizeof(pending_.buffer)) {
    return;
  }

  memcpy(pending_.buffer, frame, len);
  pending_.len = len;
  pending_.airtimeMsec = airtimeMsec;
  pending_.attemptsLeft = attempts - 1;
  pending_.nextTxMsec = millis() + retransmissionDelayMsec(airtimeMsec);
}

void libmeshtastic_leaf::stopRetransmission() { pending_.attemptsLeft = 0; }

// While the radio is busy with another packet an ack cannot arrive, so push
// the retry out by that packet's airtime rather than retrying too early.
void libmeshtastic_leaf::deferPendingAck(uint32_t airtimeMsec) {
  if (pending_.attemptsLeft > 0) {
    pending_.nextTxMsec += airtimeMsec;
  }
}

void libmeshtastic_leaf::serviceRetransmission() {
  if (pending_.attemptsLeft == 0) {
    return;
  }
  if ((int32_t)(millis() - pending_.nextTxMsec) < 0) {
    return;
  }
  if (txState_ != TxState::IDLE) {
    // The previous copy is still waiting for the channel or on the air, so an
    // answer cannot have come yet. Give it a full window rather than firing
    // the moment it lands, as firmware 2.8.3 does.
    if (txId_ == pending_.id) {
      pending_.nextTxMsec =
          millis() + retransmissionDelayMsec(pending_.airtimeMsec);
    }
    return;
  }
  if (dutyCycleLimit_ < 100.0f) {
    airtime_.advance(millis());
    const float wouldBe =
        (float)(airtime_.txMsecLastHour() + pending_.airtimeMsec) * 100.0f /
        (float)MeshAirtime::MSEC_PER_HOUR;
    if (wouldBe > dutyCycleLimit_) {
      stopRetransmission();
      return;
    }
  }

  memcpy(txBuffer_, pending_.buffer, pending_.len);
  txLen_ = pending_.len;
  txId_ = pending_.id;
  txAirtimeMsec_ = pending_.airtimeMsec;
  backoffUntilMsec_ = millis() + computeBackoffMsec();
  txState_ = TxState::BACKOFF;

  pending_.attemptsLeft--;
  pending_.nextTxMsec =
      millis() + retransmissionDelayMsec(pending_.airtimeMsec);
}

// Runs on the raw header, before any decryption, so it also covers packets
// this node has no key for.
bool libmeshtastic_leaf::filterReceived(uint32_t nowMsec) {
  // No whole header to judge; receive() reports it as too short.
  if (rxLen_ < MESHTASTIC_HEADER_LENGTH) {
    return false;
  }

  PacketHeader header;
  MeshPacketCodec::unpackHeader(rxBuffer_, header);

  // The firmware drops both unread. No sender is no packet, and an ack
  // answering the broadcast address would be a broadcast every relay floods.
  if (header.from == 0 || header.from == BROADCAST_ADDR) {
    return true;
  }

  // Hearing our own packet relayed proves it reached the mesh, which is the
  // implicit ack. The header alone identifies it.
  if (header.from == nodeNum_) {
    if (pending_.attemptsLeft > 0 && pending_.id == header.id) {
      stopRetransmission();
    }
    return true;
  }

  // Only looked up here. A packet is recorded once it decodes, so frames
  // nobody can authenticate neither flush the table nor shadow a real packet.
  if (history_.wasSeen(header.from, header.id, nowMsec, false)) {
    return true;
  }

  deferPendingAck(phy_->getTimeOnAir(rxLen_) / 1000);
  return false;
}

void libmeshtastic_leaf::setMyPublicKey(const uint8_t pubKey[32]) {
  memcpy(publicKey_, pubKey, sizeof(publicKey_));
  hasPublicKey_ = true;
  nodeNum_ = MeshNodeId::nodeNumFromPublicKey(publicKey_, sizeof(publicKey_));
}

void libmeshtastic_leaf::setOwner(const char *longName, const char *shortName) {
  if (longName != nullptr) {
    strncpy(longName_, longName, sizeof(longName_) - 1);
    longName_[sizeof(longName_) - 1] = '\0';
  }
  if (shortName != nullptr) {
    strncpy(shortName_, shortName, sizeof(shortName_) - 1);
    shortName_[sizeof(shortName_) - 1] = '\0';
  }
}

void libmeshtastic_leaf::setNodeInfoInterval(uint32_t seconds) {
  if (seconds == 0) {
    nodeInfoIntervalMsec_ = 0;
    return;
  }
  if (seconds < MIN_NODE_INFO_SECS) {
    seconds = MIN_NODE_INFO_SECS;
  }
  nodeInfoIntervalMsec_ = seconds * 1000UL;
}

uint32_t libmeshtastic_leaf::sendNodeInfo() {
  if (!initialized_) {
    return 0;
  }

  uint8_t payload[MAX_ENCRYPTED_PAYLOAD];
  size_t payloadLen = 0;
  if (!MeshPayloadCodec::encodeUser(nodeNum_, longName_, shortName_,
                                    hasPublicKey_ ? publicKey_ : nullptr,
                                    payload, payloadLen)) {
    return 0;
  }

  PacketHeader header;
  memset(&header, 0, sizeof(header));
  header.to = BROADCAST_ADDR;
  header.from = nodeNum_;
  header.id = MeshPacketCodec::generatePacketId(nodeNum_);
  header.channel = channel_.getHash();
  header.setHopLimit(config_.hopLimit);
  header.setHopStart(config_.hopLimit);

  const uint32_t id = sendPacket(header, meshtastic_PortNum_NODEINFO_APP,
                                 payload, payloadLen, 0, false, nullptr);
  // The routine announcement is due a full interval after this one, rather
  // than going out right behind it.
  if (id != 0 && nodeInfoIntervalMsec_ != 0) {
    nextNodeInfoMsec_ = millis() + nodeInfoIntervalMsec_;
  }
  return id;
}

// Announcing is the lowest priority transmission there is, so it only goes
// out when nothing else wants the slot.
void libmeshtastic_leaf::serviceNodeInfo() {
  if (nodeInfoIntervalMsec_ == 0 || txState_ != TxState::IDLE ||
      pending_.attemptsLeft > 0 || ack_.queued) {
    return;
  }
  if ((int32_t)(millis() - nextNodeInfoMsec_) < 0) {
    return;
  }
  // A refusal, usually the duty cycle, waits for the next interval rather
  // than retrying straight away.
  sendNodeInfo();
  nextNodeInfoMsec_ = millis() + nodeInfoIntervalMsec_;
}

void libmeshtastic_leaf::handleDecoded(MeshPacket &packet) {
  if (packet.portNum == meshtastic_PortNum_ROUTING_APP) {
    bool isAck = false;
    if (packet.requestId != 0 && packet.requestId == pending_.id &&
        packet.header.to == nodeNum_ &&
        MeshPayloadCodec::decodeRouting(packet.payload, packet.payloadLen,
                                        isAck)) {
      // A nak ends the wait as surely as an ack, as in the firmware: retrying
      // into a refusal only burns airtime.
      stopRetransmission();
      if (isAck) {
        packet.ackProof = checkAckProof(packet);
      }
    }
    return;
  }

  if (sendAcks_ && packet.header.wantAck() && packet.header.to == nodeNum_) {
    queueAck(packet.header.from, packet.header.id);
  }
}

// Advisory, as in the firmware: the verdict is reported, and the ack has
// stopped the retries whatever it says.
AckProof libmeshtastic_leaf::checkAckProof(const MeshPacket &packet) {
  // Only the node the packet went to can prove receipt. Any other node whose
  // key we hold could mint a proof that checks out against its own key.
  if (pending_.to == BROADCAST_ADDR || packet.header.from != pending_.to) {
    return AckProof::ABSENT;
  }

  uint8_t claimed[ACK_PROOF_SIZE];
  uint8_t routing[MAX_ENCRYPTED_PAYLOAD];
  size_t routingLen = 0;
  if (!MeshPayloadCodec::extractAckProof(packet.payload, packet.payloadLen,
                                         claimed, routing, routingLen)) {
    return AckProof::ABSENT;
  }

  uint8_t peerKey[32];
  uint8_t expected[ACK_PROOF_SIZE];
  if (pkiKeyLookup_ == nullptr || !pkiKeyLookup_(packet.header.from, peerKey) ||
      !pki_.computeAckProof(peerKey, packet.header.from, packet.header.to,
                            packet.requestId, routing, routingLen, expected)) {
    return AckProof::NO_KEY;
  }
  return memcmp(claimed, expected, ACK_PROOF_SIZE) == 0 ? AckProof::VALID
                                                        : AckProof::INVALID;
}

void libmeshtastic_leaf::queueAck(NodeNum to, PacketId requestId) {
  ack_.queued = true;
  ack_.to = to;
  ack_.requestId = requestId;
}

// Sends the queued ack if the transmit slot is free. Returns true when it
// took the slot, so an application frame waits its turn.
bool libmeshtastic_leaf::serviceAck() {
  if (!ack_.queued || txState_ != TxState::IDLE) {
    return false;
  }

  uint8_t routing[MAX_ENCRYPTED_PAYLOAD];
  size_t routingLen;
  if (!MeshPayloadCodec::encodeRoutingAck(routing, routingLen)) {
    ack_.queued = false;
    return false;
  }

  PacketHeader header;
  memset(&header, 0, sizeof(header));
  header.to = ack_.to;
  header.from = nodeNum_;
  header.id = MeshPacketCodec::generatePacketId(nodeNum_);
  header.channel = channel_.getHash();
  header.setHopLimit(config_.hopLimit);
  header.setHopStart(config_.hopLimit);

  // Prove receipt where both ends hold PKI keys, whatever the original was
  // encrypted with: the secret comes from X25519, not from the channel. A
  // sender that cannot check it still takes the ack.
  uint8_t peerKey[32];
  uint8_t proof[ACK_PROOF_SIZE];
  if (pki_.hasPrivateKey() && pkiKeyLookup_ != nullptr &&
      pkiKeyLookup_(ack_.to, peerKey) &&
      pki_.computeAckProof(peerKey, header.from, header.to, ack_.requestId,
                           routing, routingLen, proof)) {
    MeshPayloadCodec::appendAckProof(routing, routingLen, sizeof(routing),
                                     proof);
  }

  const PacketId requestId = ack_.requestId;
  ack_.queued = false;

  return sendPacket(header, meshtastic_PortNum_ROUTING_APP, routing, routingLen,
                    requestId, false, nullptr) != 0;
}

Airtime libmeshtastic_leaf::getAirtime() {
  airtime_.advance(millis());
  Airtime out;
  out.txMsecLastHour = airtime_.txMsecLastHour();
  out.txUtilizationPercent = airtime_.txUtilizationPercent();
  out.channelUtilizationPercent = airtime_.channelUtilizationPercent();
  return out;
}

uint32_t libmeshtastic_leaf::getTimeOnAir(size_t payloadLen) const {
  if (phy_ == nullptr) {
    return 0;
  }
  return phy_->getTimeOnAir(MESHTASTIC_HEADER_LENGTH + payloadLen) / 1000;
}

void libmeshtastic_leaf::setCarrierSense(bool enabled, uint8_t cwMin,
                                         uint8_t cwMax) {
  carrierSense_ = enabled;
  cwMin_ = cwMin;
  cwMax_ = cwMax > cwMin ? cwMax : cwMin;
}

void libmeshtastic_leaf::update() {
  if (!initialized_ || phy_ == nullptr) {
    return;
  }

  serviceTx();
  if (!serviceAck()) {
    serviceRetransmission();
    serviceNodeInfo();
  }

  if (txState_ != TxState::IDLE) {
    return;
  }

  if (radioIrqFlag && !rxPending_) {
    radioIrqFlag = false;

    size_t len = phy_->getPacketLength();
    if (len > sizeof(rxBuffer_)) {
      len = sizeof(rxBuffer_);
    }

    if (len > 0 && phy_->readData(rxBuffer_, len) == RADIOLIB_ERR_NONE) {
      rxLen_ = len;
      lastRssi_ = phy_->getRSSI();
      lastSnr_ = phy_->getSNR();
      airtime_.logRx(millis(), phy_->getTimeOnAir(len) / 1000);

      if (filterReceived(millis())) {
        rxLen_ = 0;
        phy_->startReceive();
        return;
      }

      rxPending_ = true;

      if (receiveCallback_ != nullptr) {
        MeshPacket packet;
        if (receive(packet) == ReceiveResult::OK) {
          receiveCallback_(packet);
        }
      }
    }

    phy_->startReceive();
  }
}

bool libmeshtastic_leaf::available() const { return rxPending_; }

ReceiveResult libmeshtastic_leaf::receive(MeshPacket &packet) {
  if (!rxPending_ || rxLen_ == 0) {
    return ReceiveResult::NO_PACKET;
  }

  rxPending_ = false;
  // Nothing from a previous packet survives into this one.
  packet = MeshPacket();

  const ReceiveResult result = decodeReceived(packet);
  if (result != ReceiveResult::OK) {
    // Nothing unauthenticated, and no plausible length, is left for a caller
    // that skips the result.
    packet = MeshPacket();
    return result;
  }

  // Recorded only now that it has decoded; see filterReceived().
  history_.wasSeen(packet.header.from, packet.header.id, millis());
  handleDecoded(packet);
  return ReceiveResult::OK;
}

ReceiveResult libmeshtastic_leaf::decodeReceived(MeshPacket &packet) {
  if (rxLen_ < MESHTASTIC_HEADER_LENGTH) {
    return ReceiveResult::TOO_SHORT;
  }

  PacketHeader header;
  MeshPacketCodec::unpackHeader(rxBuffer_, header);

  // Only the node a PKI packet is addressed to can decrypt it, and trying
  // costs an X25519, so one for anybody else is not attempted.
  ReceiveResult result = ReceiveResult::DECRYPT_FAILED;
  const bool triedPki = header.isPKI() && header.to == nodeNum_;
  if (triedPki) {
    uint8_t senderPubKey[32];
    if (pkiKeyLookup_ == nullptr || !pkiKeyLookup_(header.from, senderPubKey)) {
      result = ReceiveResult::PKI_KEY_UNKNOWN;
    } else {
      result = MeshPacketCodec::decodePacketPKI(rxBuffer_, rxLen_, pki_,
                                                senderPubKey, packet);
    }
  }

  // A channel whose hash is zero looks like PKI in the header, so the channel
  // gets its turn whenever the hash matches.
  if (result != ReceiveResult::OK && header.channel == channel_.getHash()) {
    const ReceiveResult viaChannel =
        MeshPacketCodec::decodePacket(rxBuffer_, rxLen_, channel_, packet);
    if (viaChannel == ReceiveResult::OK || !triedPki) {
      result = viaChannel;
    }
  }

  if (result != ReceiveResult::OK) {
    return result;
  }

  packet.rxRssi = lastRssi_;
  packet.rxSnr = lastSnr_;
  packet.rxTime = millis();

  // A one in 256 hash collision decrypts to noise that does not parse.
  if (!MeshPayloadCodec::decodeDataMessage(packet.payload, packet.payloadLen,
                                           packet)) {
    return ReceiveResult::DECRYPT_FAILED;
  }
  // Portnum zero is what an empty payload decodes to, so a header with
  // nothing after it gets this far on an AES-CTR channel without the key. The
  // firmware drops it too.
  if (packet.portNum == meshtastic_PortNum_UNKNOWN_APP) {
    return ReceiveResult::DECRYPT_FAILED;
  }
  return ReceiveResult::OK;
}

void libmeshtastic_leaf::onReceive(PacketCallback callback) {
  receiveCallback_ = callback;
}

bool libmeshtastic_leaf::isTransmitting() const {
  return txState_ != TxState::IDLE;
}

} // namespace libmeshtastic_leaf
