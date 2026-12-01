// Host unit tests. See README.md for how to run them.

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "MeshAirtime.h"
#include "MeshLowEntropyKeys.h"
#include "MeshNodeId.h"
#include "MeshNonce.h"
#include "MeshPacketHistory.h"
#include "MeshPayload.h"
#include "MeshRandom.h"
#include "MeshRegion.h"
#include "MeshSigning.h"
#include "MeshTypes.h"
#include "generated/meshtastic/leafdata.pb.h"
#include <pb_decode.h>
#include <pb_encode.h>

using namespace libmeshtastic_leaf;

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) void test_##name()
#define RUN_TEST(name)                                                         \
  do {                                                                         \
    printf("  %s... ", #name);                                                 \
    tests_run++;                                                               \
    test_##name();                                                             \
    tests_passed++;                                                            \
    printf("PASS\n");                                                          \
  } while (0)

#define ASSERT(cond)                                                           \
  do {                                                                         \
    if (!(cond)) {                                                             \
      printf("FAIL\n    Assertion failed: %s\n    at %s:%d\n", #cond,          \
             __FILE__, __LINE__);                                              \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

#define ASSERT_EQ(a, b) ASSERT((a) == (b))
#define ASSERT_NE(a, b) ASSERT((a) != (b))
#define ASSERT_TRUE(x) ASSERT(x)
#define ASSERT_FALSE(x) ASSERT(!(x))
#define ASSERT_STREQ(a, b) ASSERT(strcmp((a), (b)) == 0)

TEST(constants) {
  ASSERT_EQ(MAX_LORA_PAYLOAD_LEN, 255);
  ASSERT_EQ(MESHTASTIC_HEADER_LENGTH, 16);
  ASSERT_EQ(MESHTASTIC_PKC_OVERHEAD, 12);
  ASSERT_EQ(MAX_ENCRYPTED_PAYLOAD, 239);
  ASSERT_EQ(BROADCAST_ADDR, 0xFFFFFFFF);
  ASSERT_EQ(MESHTASTIC_SYNC_WORD, 0x2B);
  ASSERT_EQ(AES_BLOCK_SIZE, 16);
  ASSERT_EQ(CURVE25519_KEY_SIZE, 32);
}

TEST(default_psk) {
  ASSERT_EQ(DEFAULT_PSK[0], 0xd4);
  ASSERT_EQ(DEFAULT_PSK[1], 0xf1);
  ASSERT_EQ(DEFAULT_PSK[15], 0x01);
}

TEST(crypto_key_default) {
  CryptoKey key;
  ASSERT_FALSE(key.isValid());
  ASSERT_FALSE(key.isAES128());
  ASSERT_FALSE(key.isAES256());
  ASSERT_EQ(key.length, 0);
}

TEST(crypto_key_aes128) {
  CryptoKey key;
  key.length = 16;
  ASSERT_TRUE(key.isValid());
  ASSERT_TRUE(key.isAES128());
  ASSERT_FALSE(key.isAES256());
}

TEST(crypto_key_aes256) {
  CryptoKey key;
  key.length = 32;
  ASSERT_TRUE(key.isValid());
  ASSERT_FALSE(key.isAES128());
  ASSERT_TRUE(key.isAES256());
}

TEST(packet_header_size) { ASSERT_EQ(sizeof(PacketHeader), 16); }

TEST(packet_header_hop_limit) {
  PacketHeader header = {};
  header.flags = 0;

  header.setHopLimit(3);
  ASSERT_EQ(header.getHopLimit(), 3);

  header.setHopLimit(7);
  ASSERT_EQ(header.getHopLimit(), 7);

  header.setHopLimit(0);
  ASSERT_EQ(header.getHopLimit(), 0);
}

TEST(packet_header_hop_start) {
  PacketHeader header = {};
  header.flags = 0;

  header.setHopStart(5);
  ASSERT_EQ(header.getHopStart(), 5);

  header.setHopStart(7);
  ASSERT_EQ(header.getHopStart(), 7);

  header.setHopStart(0);
  ASSERT_EQ(header.getHopStart(), 0);
}

TEST(packet_header_want_ack) {
  PacketHeader header = {};
  header.flags = 0;

  ASSERT_FALSE(header.wantAck());

  header.setWantAck(true);
  ASSERT_TRUE(header.wantAck());

  header.setWantAck(false);
  ASSERT_FALSE(header.wantAck());
}

TEST(packet_header_combined_flags) {
  PacketHeader header = {};
  header.flags = 0;

  header.setHopLimit(5);
  header.setHopStart(6);
  header.setWantAck(true);

  ASSERT_EQ(header.getHopLimit(), 5);
  ASSERT_EQ(header.getHopStart(), 6);
  ASSERT_TRUE(header.wantAck());
}

TEST(packet_header_is_pki) {
  PacketHeader header = {};

  header.channel = 0;
  header.to = 0x12345678;
  ASSERT_TRUE(header.isPKI());

  header.channel = 1;
  header.to = 0x12345678;
  ASSERT_FALSE(header.isPKI());

  header.channel = 0;
  header.to = BROADCAST_ADDR;
  ASSERT_FALSE(header.isPKI());
}

TEST(mesh_packet_default) {
  MeshPacket packet;
  ASSERT_EQ(packet.portNum, meshtastic_PortNum_UNKNOWN_APP);
  ASSERT_EQ(packet.payloadLen, 0);
  ASSERT_EQ(packet.rxRssi, 0);
  ASSERT_FALSE(packet.isPKI);
}

TEST(region_us) {
  const RegionInfo *region = MeshRegion::getRegion(REGION_US);
  ASSERT_TRUE(region != nullptr);
  ASSERT_EQ(region->code, REGION_US);
  ASSERT_STREQ(region->name, "US");
  ASSERT_EQ(region->powerLimit, 30);
  ASSERT_TRUE(region->freqStart >= 902.0f && region->freqStart <= 902.1f);
  ASSERT_TRUE(region->freqEnd >= 927.9f && region->freqEnd <= 928.1f);
  ASSERT_FALSE(region->wideLora);
}

TEST(region_eu_868) {
  const RegionInfo *region = MeshRegion::getRegion(REGION_EU_868);
  ASSERT_TRUE(region != nullptr);
  ASSERT_EQ(region->code, REGION_EU_868);
  ASSERT_STREQ(region->name, "EU_868");
  ASSERT_EQ(region->powerLimit, 27);
  ASSERT_EQ(region->dutyCycle, 10);
}

TEST(region_lora24) {
  const RegionInfo *region = MeshRegion::getRegion(REGION_LORA_24);
  ASSERT_TRUE(region != nullptr);
  ASSERT_TRUE(region->wideLora);
  ASSERT_TRUE(region->freqStart >= 2399.0f);
}

TEST(region_name_lookup) {
  ASSERT_STREQ(MeshRegion::getRegionName(REGION_US), "US");
  ASSERT_STREQ(MeshRegion::getRegionName(REGION_EU_868), "EU_868");
  ASSERT_STREQ(MeshRegion::getRegionName(REGION_JP), "JP");
  ASSERT_STREQ(MeshRegion::getRegionName(REGION_ANZ), "ANZ");
}

TEST(region_default_frequency) {
  // The default is the hashed slot for the region's default preset, not the
  // bottom of the band.
  float freq = MeshRegion::getDefaultFrequency(REGION_US);
  ASSERT_TRUE(freq > 906.8749f && freq < 906.8751f);

  const RegionInfo *eu = MeshRegion::getRegion(REGION_EU_868);
  float freq_eu = MeshRegion::getDefaultFrequency(REGION_EU_868);
  ASSERT_TRUE(freq_eu >= eu->freqStart && freq_eu <= eu->freqEnd);
}

TEST(region_power_limit) {
  ASSERT_EQ(MeshRegion::getPowerLimit(REGION_US), 30);
  ASSERT_EQ(MeshRegion::getPowerLimit(REGION_EU_868), 27);
  ASSERT_EQ(MeshRegion::getPowerLimit(REGION_JP), 13);
}

TEST(region_is_wide_lora) {
  ASSERT_FALSE(MeshRegion::isWideLoRa(REGION_US));
  ASSERT_FALSE(MeshRegion::isWideLoRa(REGION_EU_868));
  ASSERT_TRUE(MeshRegion::isWideLoRa(REGION_LORA_24));
}

TEST(region_all_regions) {
  size_t count = 0;
  const RegionInfo *regions = MeshRegion::getAllRegions(count);
  ASSERT_TRUE(regions != nullptr);
  ASSERT_TRUE(count > 20);
}

TEST(modem_preset_long_fast) {
  ModemParams params = MeshRegion::getModemParams(PRESET_LONG_FAST, false);
  ASSERT_EQ(params.sf, 11);
  ASSERT_TRUE(params.bw >= 249.0f && params.bw <= 251.0f);
  ASSERT_EQ(params.cr, 5);
}

TEST(modem_preset_short_fast) {
  ModemParams params = MeshRegion::getModemParams(PRESET_SHORT_FAST, false);
  ASSERT_EQ(params.sf, 7);
  ASSERT_TRUE(params.bw >= 249.0f && params.bw <= 251.0f);
  ASSERT_EQ(params.cr, 5);
}

TEST(modem_preset_long_slow) {
  ModemParams params = MeshRegion::getModemParams(PRESET_LONG_SLOW, false);
  ASSERT_EQ(params.sf, 12);
  ASSERT_TRUE(params.bw >= 124.0f && params.bw <= 126.0f);
  ASSERT_EQ(params.cr, 8);
}

TEST(modem_preset_narrow_and_tiny) {
  ModemParams narrow = MeshRegion::getModemParams(PRESET_NARROW_SLOW, false);
  ASSERT_EQ(narrow.sf, 8);
  ASSERT_TRUE(narrow.bw > 62.0f && narrow.bw < 63.0f);
  ASSERT_EQ(narrow.cr, 6);

  ModemParams tiny = MeshRegion::getModemParams(PRESET_TINY_FAST, false);
  ASSERT_EQ(tiny.sf, 7);
  ASSERT_TRUE(tiny.bw > 15.5f && tiny.bw < 15.7f);
  ASSERT_EQ(tiny.cr, 5);
}

TEST(modem_preset_wide_lora) {
  ModemParams params_normal =
      MeshRegion::getModemParams(PRESET_LONG_FAST, false);
  ModemParams params_wide = MeshRegion::getModemParams(PRESET_LONG_FAST, true);

  ASSERT_TRUE(params_wide.bw > params_normal.bw);
  ASSERT_TRUE(params_wide.bw > 800.0f);
}

TEST(preset_name) {
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_LONG_FAST), "LongFast");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_SHORT_FAST), "ShortFast");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_TINY_SLOW), "TinySlow");
}

TEST(flag_masks) {
  ASSERT_EQ(PACKET_FLAGS_HOP_LIMIT_MASK, 0x07);
  ASSERT_EQ(PACKET_FLAGS_WANT_ACK_MASK, 0x08);
  ASSERT_EQ(PACKET_FLAGS_VIA_MQTT_MASK, 0x10);
  ASSERT_EQ(PACKET_FLAGS_HOP_START_MASK, 0xE0);
  ASSERT_EQ(PACKET_FLAGS_HOP_START_SHIFT, 5);
}

TEST(airtime_starts_empty) {
  MeshAirtime air;
  air.reset(0);
  ASSERT_EQ(air.txMsecLastHour(), 0u);
  ASSERT_TRUE(air.txUtilizationPercent() == 0.0f);
  ASSERT_TRUE(air.channelUtilizationPercent() == 0.0f);
}

TEST(airtime_tx_counts_towards_duty_cycle) {
  MeshAirtime air;
  air.reset(0);
  // 1% of an hour is 36 seconds.
  air.logTx(0, 36000);
  ASSERT_EQ(air.txMsecLastHour(), 36000u);
  float pct = air.txUtilizationPercent();
  ASSERT_TRUE(pct > 0.99f && pct < 1.01f);
}

TEST(airtime_rx_excluded_from_duty_cycle) {
  MeshAirtime air;
  air.reset(0);
  air.logRx(0, 36000);
  ASSERT_EQ(air.txMsecLastHour(), 0u);
  ASSERT_TRUE(air.txUtilizationPercent() == 0.0f);
  // but it does occupy the channel
  ASSERT_TRUE(air.channelUtilizationPercent() > 0.0f);
}

TEST(airtime_tx_expires_after_an_hour) {
  MeshAirtime air;
  air.reset(0);
  air.logTx(0, 36000);
  air.advance(59UL * 60UL * 1000UL);
  ASSERT_EQ(air.txMsecLastHour(), 36000u);
  air.advance(61UL * 60UL * 1000UL);
  ASSERT_EQ(air.txMsecLastHour(), 0u);
}

TEST(airtime_channel_window_is_one_minute) {
  MeshAirtime air;
  air.reset(0);
  air.logRx(0, 6000); // 10% of a minute
  float pct = air.channelUtilizationPercent();
  ASSERT_TRUE(pct > 9.9f && pct < 10.1f);
  air.advance(61UL * 1000UL);
  ASSERT_TRUE(air.channelUtilizationPercent() == 0.0f);
}

TEST(airtime_survives_a_long_idle_gap) {
  MeshAirtime air;
  air.reset(0);
  air.logTx(0, 36000);
  // more than a full hour of silence must not wrap the ring back onto itself
  air.advance(5UL * 60UL * 60UL * 1000UL);
  ASSERT_EQ(air.txMsecLastHour(), 0u);
}

TEST(slot_time_long_fast) {
  // SF11 at 250 kHz: an 8.192 ms symbol, 4.5 of them for the four symbol CAD
  // firmware 2.8.2 sizes the slot on, plus 7.6 ms, truncated.
  ASSERT_EQ(MeshRegion::slotTimeMsec(PRESET_LONG_FAST, false), 44u);
}

TEST(slot_time_shorter_for_faster_preset) {
  ASSERT_TRUE(MeshRegion::slotTimeMsec(PRESET_SHORT_FAST, false) <
              MeshRegion::slotTimeMsec(PRESET_LONG_FAST, false));
}

TEST(slot_time_wide_lora) {
  // SF11 at 812.5 kHz: 2.5206 ms symbols, 8 + 25/32 of them, plus 7.6 ms.
  // Integer division made the 25/32 vanish before firmware 2.8.2.
  ASSERT_EQ(MeshRegion::slotTimeMsec(PRESET_LONG_FAST, true), 29u);
}

TEST(preset_names_match_firmware) {
  // These strings are hashed to pick a frequency slot and to derive the
  // channel hash, so they have to be byte identical to the firmware's.
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_LONG_FAST), "LongFast");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_LONG_MODERATE), "LongMod");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_MEDIUM_SLOW), "MediumSlow");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_NARROW_SLOW), "NarrowSlow");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_LONG_FAST, true), "LongF");
  ASSERT_STREQ(MeshRegion::getPresetName(PRESET_LONG_MODERATE, true), "LongM");
}

TEST(djb2_hash) {
  ASSERT_EQ(MeshRegion::hashName(""), 5381u);
  // 5381 * 33 + 'a'
  ASSERT_EQ(MeshRegion::hashName("a"), 177670u);
}

TEST(slot_width_plain_region) {
  const RegionInfo *us = MeshRegion::getRegion(REGION_US);
  // No spacing and no padding, so a slot is exactly the bandwidth.
  ASSERT_TRUE(us->slotWidth(250.0f) > 0.2499f &&
              us->slotWidth(250.0f) < 0.2501f);
}

TEST(slot_width_includes_padding_and_spacing) {
  // EU_866: 400 kHz spacing plus 37.5 kHz padding either side of a 125 kHz
  // channel gives 0.4 + 0.075 + 0.125 = 0.6 MHz.
  const RegionInfo *eu866 = MeshRegion::getRegion(REGION_EU_866);
  float w = eu866->slotWidth(125.0f);
  ASSERT_TRUE(w > 0.5999f && w < 0.6001f);

  // EU_N_868: no spacing, 10.4 kHz either side of 62.5 kHz gives 0.0833 MHz.
  const RegionInfo *eun = MeshRegion::getRegion(REGION_EU_N_868);
  w = eun->slotWidth(62.5f);
  ASSERT_TRUE(w > 0.0832f && w < 0.0834f);
}

TEST(eu866_lands_on_the_regulatory_channels) {
  // 865.7 / 866.3 / 866.9 / 867.5 MHz, four channels 600 kHz apart.
  const RegionInfo *eu866 = MeshRegion::getRegion(REGION_EU_866);
  ASSERT_EQ(eu866->numSlots(125.0f), 4u);

  float first = eu866->slotFrequency(0, 125.0f);
  ASSERT_TRUE(first > 865.6999f && first < 865.7001f);

  float last = eu866->slotFrequency(3, 125.0f);
  ASSERT_TRUE(last > 867.4999f && last < 867.5001f);
}

TEST(eu_n_868_uses_its_override_slot) {
  // The region pins slot 1, so the channel name must not move it.
  ASSERT_EQ(MeshRegion::getDefaultSlot(REGION_EU_N_868, PRESET_NARROW_SLOW,
                                       "anything"),
            0u);
  float freq =
      MeshRegion::getFrequency(REGION_EU_N_868, PRESET_NARROW_SLOW, "");
  ASSERT_TRUE(freq > 869.4f && freq < 869.65f);
}

TEST(ham_padding_widens_the_channel) {
  // 15.6 kHz coerced to 20 kHz: 0.0022 either side gives 0.02 MHz.
  const RegionInfo *itu = MeshRegion::getRegion(REGION_ITU1_2M);
  float w = itu->slotWidth(15.6f);
  ASSERT_TRUE(w > 0.0199f && w < 0.0201f);
  ASSERT_TRUE(itu->licensedOnly());
}

TEST(us_longfast_default_slot) {
  // The documented default: LongFast on US is slot 20, 906.875 MHz.
  ASSERT_EQ(MeshRegion::getDefaultSlot(REGION_US, PRESET_LONG_FAST, ""), 19u);
  float freq = MeshRegion::getFrequency(REGION_US, PRESET_LONG_FAST, "");
  ASSERT_TRUE(freq > 906.8749f && freq < 906.8751f);
}

TEST(explicit_slot_is_one_based) {
  float slot1 = MeshRegion::getFrequencyForSlot(REGION_US, PRESET_LONG_FAST, 1);
  const RegionInfo *us = MeshRegion::getRegion(REGION_US);
  ASSERT_TRUE(slot1 == us->slotFrequency(0, 250.0f));
  ASSERT_TRUE(MeshRegion::getFrequencyForSlot(REGION_US, PRESET_LONG_FAST, 0) ==
              0.0f);
}

TEST(jp_slots_fit_the_band) {
  // 920.5 to 923.5 MHz at 250 kHz gives 12 slots, all inside the band.
  const RegionInfo *jp = MeshRegion::getRegion(REGION_JP);
  uint32_t slots = jp->numSlots(250.0f);
  ASSERT_EQ(slots, 12u);
  ASSERT_TRUE(jp->slotFrequency(0, 250.0f) >= jp->freqStart);
  ASSERT_TRUE(jp->slotFrequency(slots - 1, 250.0f) <= jp->freqEnd);
}

TEST(every_region_first_slot_inside_band) {
  size_t count = 0;
  const RegionInfo *regions = MeshRegion::getAllRegions(count);
  for (size_t i = 0; i < count; i++) {
    const RegionInfo &r = regions[i];
    if (r.code == REGION_UNSET) {
      continue;
    }
    ModemParams p = MeshRegion::getModemParams(r.defaultPreset, r.wideLora);
    ASSERT_TRUE(r.numSlots(p.bw) > 0);
    float first = r.slotFrequency(0, p.bw);
    ASSERT_TRUE(first >= r.freqStart);
    ASSERT_TRUE(first <= r.freqEnd);
  }
}

TEST(slot_count_rounds_like_the_firmware) {
  // numSlots rounds to nearest, so the last slot can overhang the band edge.
  // The firmware does this, and interoperating wins over correcting it.
  const RegionInfo *ph868 = MeshRegion::getRegion(REGION_PH_868);
  ASSERT_EQ(ph868->numSlots(250.0f), 6u);
  float top = ph868->slotFrequency(5, 250.0f) + 0.125f;
  ASSERT_TRUE(top > ph868->freqEnd);
}

TEST(ham_regions_are_exact_after_padding) {
  // 15.6 kHz padded to 20 kHz gives exactly 100 slots in 2 MHz.
  const RegionInfo *itu1 = MeshRegion::getRegion(REGION_ITU1_2M);
  ASSERT_EQ(itu1->numSlots(15.6f), 100u);
  // 62.5 kHz padded to 100 kHz gives exactly 100 slots in 10 MHz.
  const RegionInfo *itu70 = MeshRegion::getRegion(REGION_ITU1_70CM);
  ASSERT_EQ(itu70->numSlots(62.5f), 100u);
}

TEST(eu_n_868_narrow_slots) {
  // 62.5 kHz padded to 83.3 kHz fits three slots in the 250 kHz band.
  const RegionInfo *eun = MeshRegion::getRegion(REGION_EU_N_868);
  ASSERT_EQ(eun->numSlots(62.5f), 3u);
}

// The slot rules of firmware 2.8.3's resolveFrequencySlot().

TEST(unset_region_has_no_slots) {
  // UNSET is no band, so it has no slots and sits on the first one.
  const RegionInfo *unset = MeshRegion::getRegion(REGION_UNSET);
  ASSERT_EQ(unset->numSlots(250.0f), 0u);
  ASSERT_EQ(MeshRegion::getDefaultSlot(REGION_UNSET, PRESET_LONG_FAST, "x"),
            0u);
}

TEST(explicit_slot_out_of_range_falls_back) {
  // US LongFast has 104 slots. A slot past them is ignored and the channel
  // name decides, rather than tuning outside the band.
  const uint32_t hashed =
      MeshRegion::getDefaultSlot(REGION_US, PRESET_LONG_FAST, "");
  ASSERT_EQ(MeshRegion::resolveSlot(REGION_US, PRESET_LONG_FAST, "", 105),
            hashed);
  ASSERT_EQ(MeshRegion::resolveSlot(REGION_US, PRESET_LONG_FAST, "", 104),
            103u);
  ASSERT_EQ(MeshRegion::resolveSlot(REGION_US, PRESET_LONG_FAST, "", 0),
            hashed);
  ASSERT_TRUE(MeshRegion::getFrequencyForSlot(REGION_US, PRESET_LONG_FAST,
                                              105) == 0.0f);
  ASSERT_TRUE(MeshRegion::getFrequency(REGION_US, PRESET_LONG_FAST, "", 1) ==
              MeshRegion::getFrequencyForSlot(REGION_US, PRESET_LONG_FAST, 1));
}

TEST(pinned_slot_beyond_a_wide_preset_falls_back) {
  // ITU2_70CM pins slot 137 for 62.5 kHz. At 250 kHz the band holds only
  // round(30 / 0.2875) = 104 slots, so the pin is skipped and the name hashed.
  const RegionInfo *itu = MeshRegion::getRegion(REGION_ITU2_70CM);
  ASSERT_EQ(itu->numSlots(250.0f), 104u);
  ASSERT_EQ(MeshRegion::getDefaultSlot(REGION_ITU2_70CM, PRESET_LONG_FAST, ""),
            MeshRegion::hashName("LongFast") % 104u);
  // The preset it was planned for still gets the pin.
  ASSERT_EQ(
      MeshRegion::getDefaultSlot(REGION_ITU2_70CM, PRESET_NARROW_SLOW, "any"),
      136u);
}

TEST(history_first_sighting_is_not_a_duplicate) {
  MeshPacketHistory h;
  ASSERT_FALSE(h.wasSeen(0x1234u, 0xAAAAu, 1000));
  ASSERT_TRUE(h.wasSeen(0x1234u, 0xAAAAu, 1000));
}

TEST(history_distinguishes_sender_and_id) {
  MeshPacketHistory h;
  h.wasSeen(0x1234u, 0xAAAAu, 1000);
  // Same id from a different node is a different packet.
  ASSERT_FALSE(h.wasSeen(0x5678u, 0xAAAAu, 1000));
  // Same node, different id.
  ASSERT_FALSE(h.wasSeen(0x1234u, 0xBBBBu, 1000));
}

TEST(history_peek_does_not_record) {
  MeshPacketHistory h;
  ASSERT_FALSE(h.wasSeen(1u, 1u, 1000, false));
  ASSERT_FALSE(h.wasSeen(1u, 1u, 1000, false));
}

TEST(history_evicts_the_oldest) {
  MeshPacketHistory h;
  // Fill every slot, oldest first.
  for (uint8_t i = 0; i < MeshPacketHistory::CAPACITY; i++) {
    h.wasSeen(100u + i, 1u, 1000 + i);
  }
  // Everything is still known.
  ASSERT_TRUE(h.wasSeen(100u, 1u, 2000, false));

  // One more evicts the oldest, which is the entry stamped 1000. Refreshing
  // it above would defeat the test, so peek was used.
  h.wasSeen(999u, 1u, 3000);
  ASSERT_FALSE(h.wasSeen(100u, 1u, 3000, false));
  ASSERT_TRUE(h.wasSeen(999u, 1u, 3000, false));
}

TEST(history_survives_millis_rollover) {
  MeshPacketHistory h;
  // Stamped just before the 32 bit wrap.
  h.wasSeen(1u, 1u, 0xFFFFFF00u);
  // Now just after it. Unsigned subtraction has to keep this recognisable.
  ASSERT_TRUE(h.wasSeen(1u, 1u, 0x00000100u, false));
}

TEST(history_evicts_by_age_across_the_rollover) {
  MeshPacketHistory h;

  // One entry from just before the wrap, so it holds a huge raw timestamp
  // while actually being the oldest.
  h.wasSeen(0xDEADu, 0xBEEFu, 0xFFFFFF00u);

  // Fill the rest with entries from just after the wrap, all of them newer.
  for (uint8_t i = 1; i < MeshPacketHistory::CAPACITY; i++) {
    h.wasSeen(200u + i, 1u, 0x00000200u + i);
  }

  // Must evict the pre-wrap entry. Comparing raw timestamps would take a
  // post-wrap one instead, those being numerically smaller.
  const uint32_t now = 0x00001000u;
  h.wasSeen(0xFEEDu, 1u, now);

  ASSERT_FALSE(h.wasSeen(0xDEADu, 0xBEEFu, now, false));
  ASSERT_TRUE(h.wasSeen(201u, 1u, now, false));
  ASSERT_TRUE(h.wasSeen(0xFEEDu, 1u, now, false));
}

TEST(history_clear_forgets_everything) {
  MeshPacketHistory h;
  h.wasSeen(1u, 1u, 1000);
  h.clear();
  ASSERT_FALSE(h.wasSeen(1u, 1u, 1000, false));
}

TEST(ack_payload_round_trips) {
  uint8_t routing[256];
  size_t routingLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeRoutingAck(routing, routingLen));
  // error_reason NONE, set explicitly: the bytes the firmware's acks carry.
  ASSERT_EQ(routingLen, 2u);
  ASSERT_EQ(routing[0], 0x18);
  ASSERT_EQ(routing[1], 0x00);
  bool isAck = false;
  ASSERT_TRUE(MeshPayloadCodec::decodeRouting(routing, routingLen, isAck));
  ASSERT_TRUE(isAck);
}

TEST(empty_routing_reads_as_an_ack) {
  // The firmware takes an empty Routing for success, so this does too.
  bool isAck = false;
  ASSERT_TRUE(MeshPayloadCodec::decodeRouting(nullptr, 0, isAck));
  ASSERT_TRUE(isAck);
}

TEST(routing_error_is_a_nak) {
  // error_reason MAX_RETRANSMIT (5): an answer, but not a success.
  const uint8_t nak[] = {0x18, 0x05};
  bool isAck = true;
  ASSERT_TRUE(MeshPayloadCodec::decodeRouting(nak, sizeof(nak), isAck));
  ASSERT_FALSE(isAck);
}

TEST(ack_is_not_confused_with_a_text_payload) {
  // A text message body is not a Routing ack.
  const uint8_t text[] = {'h', 'e', 'l', 'l', 'o'};
  bool isAck = false;
  ASSERT_FALSE(MeshPayloadCodec::decodeRouting(text, sizeof(text), isAck));
}

TEST(ack_proof_appends_and_extracts) {
  uint8_t routing[64];
  size_t routingLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeRoutingAck(routing, routingLen));
  const uint8_t proof[ACK_PROOF_SIZE] = {1, 2, 3, 4, 5, 6, 7, 8};
  ASSERT_TRUE(MeshPayloadCodec::appendAckProof(routing, routingLen,
                                               sizeof(routing), proof));
  // Field 4, length delimited, after the untouched Routing bytes.
  ASSERT_EQ(routingLen, 2u + 2u + ACK_PROOF_SIZE);
  ASSERT_EQ(routing[2], 0x22);
  ASSERT_EQ(routing[3], ACK_PROOF_SIZE);

  // Still an ack to a reader that ignores the proof.
  bool isAck = false;
  ASSERT_TRUE(MeshPayloadCodec::decodeRouting(routing, routingLen, isAck));
  ASSERT_TRUE(isAck);

  uint8_t got[ACK_PROOF_SIZE];
  uint8_t rest[64];
  size_t restLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::extractAckProof(routing, routingLen, got, rest,
                                                restLen));
  ASSERT_EQ(memcmp(got, proof, ACK_PROOF_SIZE), 0);
  // What remains is exactly what the proof was computed over.
  ASSERT_EQ(restLen, 2u);
  ASSERT_EQ(rest[0], 0x18);
  ASSERT_EQ(rest[1], 0x00);
}

TEST(ack_proof_found_ahead_of_other_fields) {
  // The proof is cut out wherever it sits, not assumed to be last.
  const uint8_t routing[] = {0x22, 0x08, 9, 9, 9, 9, 9, 9, 9, 9, 0x18, 0x00};
  uint8_t got[ACK_PROOF_SIZE];
  uint8_t rest[sizeof(routing)];
  size_t restLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::extractAckProof(routing, sizeof(routing), got,
                                                rest, restLen));
  ASSERT_EQ(restLen, 2u);
  ASSERT_EQ(rest[0], 0x18);
  ASSERT_EQ(got[7], 9);
}

TEST(ack_proof_rejects_malformed) {
  uint8_t got[ACK_PROOF_SIZE];
  uint8_t rest[32];
  size_t restLen = 0;

  const uint8_t none[] = {0x18, 0x00};
  ASSERT_FALSE(MeshPayloadCodec::extractAckProof(none, sizeof(none), got, rest,
                                                 restLen));

  // Seven bytes is not a near miss.
  const uint8_t shortProof[] = {0x18, 0x00, 0x22, 0x07, 1, 2, 3, 4, 5, 6, 7};
  ASSERT_FALSE(MeshPayloadCodec::extractAckProof(shortProof, sizeof(shortProof),
                                                 got, rest, restLen));

  // Two proofs would mean two verdicts.
  const uint8_t twice[] = {0x22, 0x08, 1, 1, 1, 1, 1, 1, 1, 1,
                           0x22, 0x08, 2, 2, 2, 2, 2, 2, 2, 2};
  ASSERT_FALSE(MeshPayloadCodec::extractAckProof(twice, sizeof(twice), got,
                                                 rest, restLen));
}

TEST(data_carries_the_request_id) {
  uint8_t routing[256];
  size_t routingLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeRoutingAck(routing, routingLen));

  uint8_t data[256];
  size_t dataLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_ROUTING_APP, routing, routingLen, data, dataLen,
      0x1234ABCDu));

  MeshPacket packet;
  ASSERT_TRUE(MeshPayloadCodec::decodeDataMessage(data, dataLen, packet));
  ASSERT_EQ(packet.portNum, meshtastic_PortNum_ROUTING_APP);
  ASSERT_EQ(packet.requestId, 0x1234ABCDu);
  bool isAck = false;
  ASSERT_TRUE(MeshPayloadCodec::decodeRouting(packet.payload, packet.payloadLen,
                                              isAck));
  ASSERT_TRUE(isAck);
}

TEST(data_portnum_is_not_hardcoded) {
  // sendData used to drop the caller's portnum and send everything as text.
  const uint8_t body[] = {1, 2, 3};
  uint8_t data[256];
  size_t dataLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_POSITION_APP, body, sizeof(body), data, dataLen));

  MeshPacket packet;
  ASSERT_TRUE(MeshPayloadCodec::decodeDataMessage(data, dataLen, packet));
  ASSERT_EQ(packet.portNum, meshtastic_PortNum_POSITION_APP);
}

TEST(request_id_defaults_to_zero) {
  const uint8_t body[] = {9};
  uint8_t data[256];
  size_t dataLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_TEXT_MESSAGE_APP, body, sizeof(body), data, dataLen));

  MeshPacket packet;
  packet.requestId = 0xFFFFFFFFu;
  ASSERT_TRUE(MeshPayloadCodec::decodeDataMessage(data, dataLen, packet));
  ASSERT_EQ(packet.requestId, 0u);
}

TEST(data_envelope_is_decoded) {
  // A reaction from a firmware node: every envelope field the signature
  // covers has to come through, or nothing it signed can be verified.
  meshtastic_Data d = meshtastic_Data_init_zero;
  d.portnum = meshtastic_PortNum_TEXT_MESSAGE_APP;
  d.payload.size = 1;
  d.payload.bytes[0] = 'x';
  d.want_response = true;
  d.reply_id = 0x0A0B0C0Du;
  d.emoji = 1;
  d.has_bitfield = true;
  d.bitfield = 0x03;
  uint8_t data[256];
  pb_ostream_t os = pb_ostream_from_buffer(data, sizeof(data));
  ASSERT_TRUE(pb_encode(&os, meshtastic_Data_fields, &d));

  MeshPacket packet;
  ASSERT_TRUE(
      MeshPayloadCodec::decodeDataMessage(data, os.bytes_written, packet));
  ASSERT_EQ(packet.replyId, 0x0A0B0C0Du);
  ASSERT_EQ(packet.emoji, 1u);
  ASSERT_TRUE(packet.hasBitfield);
  ASSERT_EQ(packet.bitfield, 0x03);
  ASSERT_TRUE(packet.wantResponse);
  ASSERT_EQ(packet.payloadLen, 1u);
  ASSERT_EQ(packet.payload[0], 'x');
}

TEST(data_decodes_in_place) {
  // receive() decodes a packet's payload into the same packet.
  const uint8_t body[] = {7, 8, 9};
  MeshPacket packet;
  size_t dataLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_PRIVATE_APP, body, sizeof(body), packet.payload,
      dataLen));
  ASSERT_TRUE(
      MeshPayloadCodec::decodeDataMessage(packet.payload, dataLen, packet));
  ASSERT_EQ(packet.payloadLen, sizeof(body));
  ASSERT_EQ(memcmp(packet.payload, body, sizeof(body)), 0);
}

// Values read back from a Seeed Wio Tracker L1 running firmware 2.8.0, which
// logs the frequency and slot it picked for each region and preset.
TEST(frequencies_match_the_firmware) {
  struct Case {
    RegionCode region;
    ModemPreset preset;
    float freq;    // "Radio freq=" from the firmware log
    uint32_t slot; // "channel_num:" from the firmware log, one based
  };
  const Case cases[] = {
      {REGION_EU_868, PRESET_LONG_FAST, 869.525f, 1},
      {REGION_EU_866, PRESET_LITE_FAST, 866.300f, 2},
      {REGION_EU_N_868, PRESET_NARROW_SLOW, 869.442f, 1},
      {REGION_JP, PRESET_LONG_FAST, 923.375f, 12},
      {REGION_US, PRESET_LONG_FAST, 906.875f, 20},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const Case &c = cases[i];
    float freq = MeshRegion::getFrequency(c.region, c.preset, "");
    // The firmware logs three decimals, so compare at that resolution.
    ASSERT_TRUE(freq > c.freq - 0.0005f && freq < c.freq + 0.0005f);
    ASSERT_EQ(MeshRegion::getDefaultSlot(c.region, c.preset, "") + 1, c.slot);
  }
}

TEST(random_diverges_between_nodes) {
  // The defect this guards: two nodes drawing the same backoff sequence
  // collide with each other over and over.
  MeshRandom a, b;
  a.seed(0x11223344u);
  b.seed(0x11223345u);

  bool differed = false;
  for (int i = 0; i < 8; i++) {
    if (a.next() != b.next()) {
      differed = true;
    }
  }
  ASSERT_TRUE(differed);
}

TEST(random_seed_zero_does_not_stick) {
  // xorshift stays at zero forever if it is ever seeded with zero.
  MeshRandom r;
  r.seed(0);
  ASSERT_TRUE(r.next() != 0);
  ASSERT_TRUE(r.next() != 0);
}

TEST(random_below_stays_in_range) {
  MeshRandom r;
  r.seed(12345);
  for (int i = 0; i < 200; i++) {
    ASSERT_TRUE(r.below(8) < 8);
  }
  ASSERT_EQ(r.below(0), 0u);
  ASSERT_EQ(r.below(1), 0u);
}

TEST(random_covers_the_backoff_window) {
  // A contention window is useless if every draw lands on the same slot.
  MeshRandom r;
  r.seed(0xDEADBEEFu);
  bool seen[8] = {false};
  for (int i = 0; i < 400; i++) {
    seen[r.below(8)] = true;
  }
  for (int i = 0; i < 8; i++) {
    ASSERT_TRUE(seen[i]);
  }
}

TEST(node_num_from_public_key) {
  // Public key and node number read off a device running firmware 2.8.0.
  const uint8_t key[32] = {0xfa, 0x30, 0x33, 0xd9, 0xed, 0x36, 0x35, 0xeb,
                           0xf3, 0x8f, 0x15, 0x43, 0x2c, 0x2f, 0x92, 0xd1,
                           0x6f, 0xf5, 0x58, 0xe1, 0x4e, 0x54, 0x4b, 0x73,
                           0x24, 0x9f, 0x69, 0x9b, 0xea, 0x57, 0xdb, 0x56};
  ASSERT_EQ(MeshNodeId::nodeNumFromPublicKey(key, sizeof(key)), 543361939u);
}

TEST(node_num_is_crc32) {
  // The check value every CRC-32 implementation agrees on.
  const uint8_t check[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  ASSERT_EQ(MeshNodeId::nodeNumFromPublicKey(check, sizeof(check)),
            0xCBF43926u);
}

TEST(node_num_rejects_nothing_to_hash) {
  ASSERT_EQ(MeshNodeId::nodeNumFromPublicKey(nullptr, 32), 0u);
  const uint8_t key[1] = {0};
  ASSERT_EQ(MeshNodeId::nodeNumFromPublicKey(key, 0), 0u);
}

TEST(user_round_trips) {
  const uint8_t key[32] = {1, 2, 3};
  uint8_t buf[256];
  size_t len = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeUser(0x20630B93u, "Leaf Node", "Leaf",
                                           key, buf, len));
  ASSERT_TRUE(len > 0);

  meshtastic_User user = meshtastic_User_init_zero;
  pb_istream_t stream = pb_istream_from_buffer(buf, len);
  ASSERT_TRUE(pb_decode(&stream, meshtastic_User_fields, &user));

  ASSERT_STREQ(user.id, "!20630b93");
  ASSERT_STREQ(user.long_name, "Leaf Node");
  ASSERT_STREQ(user.short_name, "Leaf");
  ASSERT_EQ(user.public_key.size, 32u);
  ASSERT_EQ(user.public_key.bytes[1], 2);
  // Not a full node, so the hardware model is always the private one.
  ASSERT_EQ(user.hw_model, meshtastic_HardwareModel_PRIVATE_HW);
  ASSERT_EQ(user.role, meshtastic_Config_DeviceConfig_Role_CLIENT);
}

TEST(user_without_a_key_or_name) {
  uint8_t buf[256];
  size_t len = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeUser(0x20630B93u, nullptr, nullptr,
                                           nullptr, buf, len));

  meshtastic_User user = meshtastic_User_init_zero;
  pb_istream_t stream = pb_istream_from_buffer(buf, len);
  ASSERT_TRUE(pb_decode(&stream, meshtastic_User_fields, &user));
  ASSERT_EQ(user.public_key.size, 0u);
  ASSERT_STREQ(user.short_name, "0b93");
  ASSERT_STREQ(user.long_name, "Meshtastic 0b93");
}

TEST(short_name_is_the_low_hex_digits) {
  char name[5];
  MeshNodeId::getShortName(0x20630B93u, name);
  ASSERT_STREQ(name, "0b93");
}

TEST(node_num_of_a_known_key_is_stable) {
  // Two calls on the same key must agree, since the node number is identity.
  const uint8_t key[32] = {0xfa, 0x30, 0x33, 0xd9, 0xed, 0x36, 0x35, 0xeb,
                           0xf3, 0x8f, 0x15, 0x43, 0x2c, 0x2f, 0x92, 0xd1,
                           0x6f, 0xf5, 0x58, 0xe1, 0x4e, 0x54, 0x4b, 0x73,
                           0x24, 0x9f, 0x69, 0x9b, 0xea, 0x57, 0xdb, 0x56};
  NodeNum a = MeshNodeId::nodeNumFromPublicKey(key, sizeof(key));
  NodeNum b = MeshNodeId::nodeNumFromPublicKey(key, sizeof(key));
  ASSERT_EQ(a, b);

  // A single flipped bit must land somewhere else.
  uint8_t altered[32];
  memcpy(altered, key, sizeof(altered));
  altered[31] ^= 0x01;
  ASSERT_NE(MeshNodeId::nodeNumFromPublicKey(altered, sizeof(altered)), a);
}

TEST(reserved_node_nums_are_rejected) {
  // 0 to 9 since firmware 2.8.3, which redraws a key that hashes into them.
  ASSERT_FALSE(MeshNodeId::isUsableNodeNum(0));
  ASSERT_FALSE(MeshNodeId::isUsableNodeNum(1));
  ASSERT_FALSE(MeshNodeId::isUsableNodeNum(4));
  ASSERT_FALSE(MeshNodeId::isUsableNodeNum(9));
  ASSERT_TRUE(MeshNodeId::isUsableNodeNum(10));
  ASSERT_FALSE(MeshNodeId::isUsableNodeNum(BROADCAST_ADDR));
  ASSERT_TRUE(MeshNodeId::isUsableNodeNum(0x20630B93u));
}

TEST(low_entropy_table_is_intact) {
  // A truncated or zeroed table would silently stop rejecting bad keys.
  ASSERT_EQ(NUM_LOW_ENTROPY_KEY_HASHES, 24u);

  for (uint16_t i = 0; i < NUM_LOW_ENTROPY_KEY_HASHES; i++) {
    bool allZero = true;
    for (int b = 0; b < 32; b++) {
      if (LOW_ENTROPY_KEY_HASHES[i][b] != 0) {
        allZero = false;
        break;
      }
    }
    ASSERT_FALSE(allZero);
  }

  // No duplicates, which would mean a transcription slip.
  for (uint16_t i = 0; i < NUM_LOW_ENTROPY_KEY_HASHES; i++) {
    for (uint16_t j = i + 1; j < NUM_LOW_ENTROPY_KEY_HASHES; j++) {
      ASSERT_TRUE(memcmp(LOW_ENTROPY_KEY_HASHES[i], LOW_ENTROPY_KEY_HASHES[j],
                         32) != 0);
    }
  }
}

TEST(signing_policy_matches_the_firmware) {
  // Balanced and Strict sign every broadcast...
  ASSERT_TRUE(MeshPayloadCodec::isSignable(meshtastic_PortNum_TEXT_MESSAGE_APP,
                                           BROADCAST_ADDR));
  ASSERT_TRUE(MeshPayloadCodec::isSignable(meshtastic_PortNum_TELEMETRY_APP,
                                           BROADCAST_ADDR));
  // ...and NodeInfo and position when unicast, since PKI never covers them.
  ASSERT_TRUE(
      MeshPayloadCodec::isSignable(meshtastic_PortNum_NODEINFO_APP, 0x1234u));
  ASSERT_TRUE(
      MeshPayloadCodec::isSignable(meshtastic_PortNum_POSITION_APP, 0x1234u));
  // Other unicasts and acks are not; an ack carries its proof instead.
  ASSERT_FALSE(MeshPayloadCodec::isSignable(meshtastic_PortNum_TEXT_MESSAGE_APP,
                                            0x1234u));
  ASSERT_FALSE(
      MeshPayloadCodec::isSignable(meshtastic_PortNum_ROUTING_APP, 0x1234u));
  // Every hop rewrites a traceroute, so a signature could never verify.
  ASSERT_FALSE(MeshPayloadCodec::isSignable(meshtastic_PortNum_TRACEROUTE_APP,
                                            BROADCAST_ADDR));
}

TEST(signing_buffer_layout) {
  // version | from | id | to | portnum | request_id | reply_id | emoji |
  // bitfield | flags | payload, integers little endian, as firmware 2.8.1
  // and later build it. Any other byte order verifies nowhere.
  SignedFields f = {};
  f.from = 0x11223344u;
  f.id = 0x55667788u;
  f.to = BROADCAST_ADDR;
  f.portnum = meshtastic_PortNum_NODEINFO_APP;
  f.requestId = 0x01020304u;
  f.replyId = 0x0A0B0C0Du;
  f.emoji = 1;
  f.bitfield = 0x03;
  f.hasBitfield = true;
  f.wantResponse = true;
  const uint8_t payload[] = {0xAA, 0xBB};

  const uint8_t expected[] = {0x01,                   // version
                              0x44, 0x33, 0x22, 0x11, // from
                              0x88, 0x77, 0x66, 0x55, // id
                              0xFF, 0xFF, 0xFF, 0xFF, // to
                              0x04, 0x00, 0x00, 0x00, // portnum
                              0x04, 0x03, 0x02, 0x01, // request_id
                              0x0D, 0x0C, 0x0B, 0x0A, // reply_id
                              0x01, 0x00, 0x00, 0x00, // emoji
                              0x03, 0x00, 0x00, 0x00, // bitfield
                              0x03,        // want_response | has_bitfield
                              0xAA, 0xBB}; // payload
  ASSERT_EQ(XEDDSA_SIGNED_HEADER_LEN, 34u);

  uint8_t buf[64];
  ASSERT_EQ(buildSigningBuffer(f, payload, sizeof(payload), buf, sizeof(buf)),
            sizeof(expected));
  ASSERT_EQ(memcmp(buf, expected, sizeof(expected)), 0);
}

TEST(signing_buffer_absent_bitfield_signs_as_zero) {
  // Stripping the bitfield must not read the same as sending it empty, and a
  // stale value behind has_bitfield = false must not leak in.
  SignedFields f = {};
  f.bitfield = 0xFF;
  f.hasBitfield = false;
  uint8_t buf[64];
  ASSERT_EQ(buildSigningBuffer(f, nullptr, 0, buf, sizeof(buf)), 34u);
  for (int i = 29; i < 33; i++) {
    ASSERT_EQ(buf[i], 0x00);
  }
  ASSERT_EQ(buf[33], 0x00);

  f.hasBitfield = true;
  f.bitfield = 0;
  ASSERT_EQ(buildSigningBuffer(f, nullptr, 0, buf, sizeof(buf)), 34u);
  ASSERT_EQ(buf[33], XEDDSA_FLAG_HAS_BITFIELD);
}

TEST(signing_buffer_refuses_overflow) {
  SignedFields f = {};
  const uint8_t payload[8] = {0};
  uint8_t buf[40];
  ASSERT_EQ(buildSigningBuffer(f, payload, sizeof(payload), buf, sizeof(buf)),
            0u);
}

TEST(signed_fields_come_from_the_packet) {
  MeshPacket p;
  p.header.from = 1;
  p.header.id = 2;
  p.header.to = 3;
  p.portNum = meshtastic_PortNum_POSITION_APP;
  p.requestId = 4;
  p.replyId = 5;
  p.emoji = 6;
  p.bitfield = 7;
  p.hasBitfield = true;
  p.wantResponse = true;
  const SignedFields f = signedFieldsOf(p);
  ASSERT_EQ(f.from, 1u);
  ASSERT_EQ(f.id, 2u);
  ASSERT_EQ(f.to, 3u);
  ASSERT_EQ(f.portnum, (uint32_t)meshtastic_PortNum_POSITION_APP);
  ASSERT_EQ(f.requestId, 4u);
  ASSERT_EQ(f.replyId, 5u);
  ASSERT_EQ(f.emoji, 6u);
  ASSERT_EQ(f.bitfield, 7);
  ASSERT_TRUE(f.hasBitfield);
  ASSERT_TRUE(f.wantResponse);
}

TEST(signature_field_cost_is_fixed) {
  // sendPacket() decides whether a signature fits from this constant, so it
  // has to be what nanopb really spends on field 10.
  const uint8_t body[] = {1};
  uint8_t sig[64] = {0};
  uint8_t data[256];
  size_t plainLen = 0;
  size_t signedLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_NODEINFO_APP, body, sizeof(body), data, plainLen));
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_NODEINFO_APP, body, sizeof(body), data, signedLen, 0,
      sig));
  ASSERT_EQ(signedLen - plainLen, XEDDSA_SIGNATURE_FIELD_LEN);
}

TEST(data_carries_a_signature) {
  uint8_t sig[64];
  for (int i = 0; i < 64; i++) {
    sig[i] = (uint8_t)(i + 1);
  }
  const uint8_t body[] = {1, 2, 3};
  uint8_t data[256];
  size_t dataLen = 0;
  ASSERT_TRUE(
      MeshPayloadCodec::encodeDataMessage(meshtastic_PortNum_NODEINFO_APP, body,
                                          sizeof(body), data, dataLen, 0, sig));

  meshtastic_Data decoded = meshtastic_Data_init_zero;
  pb_istream_t stream = pb_istream_from_buffer(data, dataLen);
  ASSERT_TRUE(pb_decode(&stream, meshtastic_Data_fields, &decoded));
  ASSERT_EQ(decoded.xeddsa_signature.size, 64u);
  ASSERT_EQ(decoded.xeddsa_signature.bytes[0], 1);
  ASSERT_EQ(decoded.xeddsa_signature.bytes[63], 64);

  // Omitting it must leave the field absent, not zero filled.
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_TEXT_MESSAGE_APP, body, sizeof(body), data, dataLen));
  meshtastic_Data plain = meshtastic_Data_init_zero;
  pb_istream_t s2 = pb_istream_from_buffer(data, dataLen);
  ASSERT_TRUE(pb_decode(&s2, meshtastic_Data_fields, &plain));
  ASSERT_EQ(plain.xeddsa_signature.size, 0u);
}

TEST(pki_nonce_layout) {
  // The extra nonce sits over the packet id's unused high half. Anywhere else
  // encrypts fine and never decrypts, which is the bug this pins.
  uint8_t n[16];
  buildMeshNonce(0xAABBCCDDu, 0x11223344u, 0x55667788u, n);
  ASSERT_EQ(n[0], 0x44);
  ASSERT_EQ(n[3], 0x11);
  ASSERT_EQ(n[4], 0x88);
  ASSERT_EQ(n[7], 0x55);
  ASSERT_EQ(n[8], 0xDD);
  ASSERT_EQ(n[11], 0xAA);
  ASSERT_EQ(n[12], 0x00);
  ASSERT_EQ(n[15], 0x00);
}

TEST(channel_nonce_layout) {
  // No extra nonce, so bytes 4..7 stay clear and 12..15 are the CTR counter.
  uint8_t n[16];
  buildMeshNonce(0xAABBCCDDu, 0x11223344u, 0, n);
  ASSERT_EQ(n[0], 0x44);
  ASSERT_EQ(n[4], 0x00);
  ASSERT_EQ(n[7], 0x00);
  ASSERT_EQ(n[8], 0xDD);
  ASSERT_EQ(n[11], 0xAA);
  for (int i = 12; i < 16; i++) {
    ASSERT_EQ(n[i], 0x00);
  }
}

TEST(data_signature_round_trips) {
  // verifyPacket() is worthless if the decoder drops the signature, so the
  // decode side has to hand it back exactly as encoded.
  uint8_t sig[64];
  for (int i = 0; i < 64; i++) {
    sig[i] = (uint8_t)(i * 3 + 1);
  }
  const uint8_t body[] = {0x01, 0x02, 0x03};

  uint8_t data[MAX_ENCRYPTED_PAYLOAD];
  size_t dataLen = 0;
  ASSERT_TRUE(
      MeshPayloadCodec::encodeDataMessage(meshtastic_PortNum_NODEINFO_APP, body,
                                          sizeof(body), data, dataLen, 0, sig));

  MeshPacket packet;
  ASSERT_TRUE(MeshPayloadCodec::decodeDataMessage(data, dataLen, packet));
  ASSERT_TRUE(packet.hasSignature);
  ASSERT_EQ(memcmp(packet.signature, sig, 64), 0);

  // An unsigned message must not leave a stale signature behind.
  dataLen = 0;
  ASSERT_TRUE(MeshPayloadCodec::encodeDataMessage(
      meshtastic_PortNum_TEXT_MESSAGE_APP, body, sizeof(body), data, dataLen));
  ASSERT_TRUE(MeshPayloadCodec::decodeDataMessage(data, dataLen, packet));
  ASSERT_FALSE(packet.hasSignature);
  ASSERT_EQ(packet.signature[0], 0);
}

int main() {
  printf("libmeshtastic_leaf Unit Tests\n");
  printf("=========================\n\n");

  printf("MeshTypes Tests:\n");
  printf("MeshAirtime Tests:\n");
  printf("MeshPacketHistory Tests:\n");
  printf("MeshRandom Tests:\n");
  RUN_TEST(random_diverges_between_nodes);
  RUN_TEST(random_seed_zero_does_not_stick);
  RUN_TEST(random_below_stays_in_range);
  RUN_TEST(random_covers_the_backoff_window);

  printf("Identity Tests:\n");
  RUN_TEST(pki_nonce_layout);
  RUN_TEST(data_signature_round_trips);
  RUN_TEST(channel_nonce_layout);
  RUN_TEST(node_num_from_public_key);
  RUN_TEST(node_num_is_crc32);
  RUN_TEST(node_num_rejects_nothing_to_hash);
  RUN_TEST(short_name_is_the_low_hex_digits);
  RUN_TEST(reserved_node_nums_are_rejected);
  RUN_TEST(low_entropy_table_is_intact);
  RUN_TEST(node_num_of_a_known_key_is_stable);
  RUN_TEST(user_round_trips);
  RUN_TEST(user_without_a_key_or_name);

  printf("Ack Tests:\n");
  RUN_TEST(signing_policy_matches_the_firmware);
  RUN_TEST(signing_buffer_layout);
  RUN_TEST(signing_buffer_absent_bitfield_signs_as_zero);
  RUN_TEST(signing_buffer_refuses_overflow);
  RUN_TEST(signed_fields_come_from_the_packet);
  RUN_TEST(signature_field_cost_is_fixed);
  RUN_TEST(data_carries_a_signature);
  RUN_TEST(ack_payload_round_trips);
  RUN_TEST(empty_routing_reads_as_an_ack);
  RUN_TEST(routing_error_is_a_nak);
  RUN_TEST(ack_is_not_confused_with_a_text_payload);
  RUN_TEST(ack_proof_appends_and_extracts);
  RUN_TEST(ack_proof_found_ahead_of_other_fields);
  RUN_TEST(ack_proof_rejects_malformed);
  RUN_TEST(data_carries_the_request_id);
  RUN_TEST(data_portnum_is_not_hardcoded);
  RUN_TEST(request_id_defaults_to_zero);
  RUN_TEST(data_envelope_is_decoded);
  RUN_TEST(data_decodes_in_place);

  printf("\nMeshPacketHistory Tests:\n");
  RUN_TEST(history_first_sighting_is_not_a_duplicate);
  RUN_TEST(history_distinguishes_sender_and_id);
  RUN_TEST(history_peek_does_not_record);
  RUN_TEST(history_evicts_the_oldest);
  RUN_TEST(history_survives_millis_rollover);
  RUN_TEST(history_evicts_by_age_across_the_rollover);
  RUN_TEST(history_clear_forgets_everything);

  printf("\nMeshAirtime Tests:\n");
  RUN_TEST(airtime_starts_empty);
  RUN_TEST(airtime_tx_counts_towards_duty_cycle);
  RUN_TEST(airtime_rx_excluded_from_duty_cycle);
  RUN_TEST(airtime_tx_expires_after_an_hour);
  RUN_TEST(airtime_channel_window_is_one_minute);
  RUN_TEST(airtime_survives_a_long_idle_gap);
  RUN_TEST(slot_time_long_fast);
  RUN_TEST(slot_time_shorter_for_faster_preset);
  RUN_TEST(slot_time_wide_lora);

  printf("\nMeshTypes Tests:\n");
  RUN_TEST(constants);
  RUN_TEST(default_psk);
  RUN_TEST(crypto_key_default);
  RUN_TEST(crypto_key_aes128);
  RUN_TEST(crypto_key_aes256);
  RUN_TEST(packet_header_size);
  RUN_TEST(packet_header_hop_limit);
  RUN_TEST(packet_header_hop_start);
  RUN_TEST(packet_header_want_ack);
  RUN_TEST(packet_header_combined_flags);
  RUN_TEST(packet_header_is_pki);
  RUN_TEST(mesh_packet_default);
  RUN_TEST(flag_masks);

  printf("\nMeshRegion Tests:\n");
  RUN_TEST(preset_names_match_firmware);
  RUN_TEST(djb2_hash);
  RUN_TEST(slot_width_plain_region);
  RUN_TEST(slot_width_includes_padding_and_spacing);
  RUN_TEST(eu866_lands_on_the_regulatory_channels);
  RUN_TEST(eu_n_868_uses_its_override_slot);
  RUN_TEST(ham_padding_widens_the_channel);
  RUN_TEST(us_longfast_default_slot);
  RUN_TEST(frequencies_match_the_firmware);
  RUN_TEST(explicit_slot_is_one_based);
  RUN_TEST(jp_slots_fit_the_band);
  RUN_TEST(every_region_first_slot_inside_band);
  RUN_TEST(slot_count_rounds_like_the_firmware);
  RUN_TEST(ham_regions_are_exact_after_padding);
  RUN_TEST(eu_n_868_narrow_slots);
  RUN_TEST(unset_region_has_no_slots);
  RUN_TEST(explicit_slot_out_of_range_falls_back);
  RUN_TEST(pinned_slot_beyond_a_wide_preset_falls_back);
  RUN_TEST(region_us);
  RUN_TEST(region_eu_868);
  RUN_TEST(region_lora24);
  RUN_TEST(region_name_lookup);
  RUN_TEST(region_default_frequency);
  RUN_TEST(region_power_limit);
  RUN_TEST(region_is_wide_lora);
  RUN_TEST(region_all_regions);
  RUN_TEST(modem_preset_long_fast);
  RUN_TEST(modem_preset_short_fast);
  RUN_TEST(modem_preset_long_slow);
  RUN_TEST(modem_preset_narrow_and_tiny);
  RUN_TEST(modem_preset_wide_lora);
  RUN_TEST(preset_name);

  printf("\n=========================\n");
  printf("Tests run: %d\n", tests_run);
  printf("Tests passed: %d\n", tests_passed);
  printf("Result: %s\n", tests_passed == tests_run ? "ALL PASSED" : "FAILED");

  return tests_passed == tests_run ? 0 : 1;
}
