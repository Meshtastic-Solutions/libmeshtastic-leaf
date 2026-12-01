# Architecture

This library is the Meshtastic stack above the radio. RadioLib is the radio.
The rule that keeps the two apart: **this library holds one `PhysicalLayer*`
and calls the generic API on it. It never wraps a chip, and never re-abstracts
something RadioLib already abstracts.**

## RadioLib owns this

Do not wrap it, do not re-declare it, do not add a driver for it.

- SPI, GPIO and timing, through `RadioLibHal`
- chip registers and IRQ pin wiring
- `setFrequency`
- spreading factor, bandwidth and coding rate, set atomically through
  `setDataRate(DataRate_t, ModemType_t)`
- `setSyncWord`, `setPreambleLength`, `setOutputPower`, `checkOutputPower`
- `startTransmit`, `readData`, `startReceive`, `standby`, `sleep`
- `scanChannel(ChannelScanConfig_t)` for carrier sense
- `getRSSI`, `getSNR`, `getPacketLength`
- `getTimeOnAir`, `calculateTimeOnAir`
- `randomByte`, `random`
- `setPacketReceivedAction`, `setPacketSentAction`
- chip errata: the SX1262 RX sensitivity register patch, RX boosted gain, the
  RFM95 frequency limits

A per-chip class in this library is always wrong. `PhysicalLayer` covers
SX126x, SX127x, SX128x, LR11x0 and LR2021 through one pointer.

## The sketch owns this

`PhysicalLayer` does not expose chip specific setup, and this library will not
guess at it. The sketch constructs the radio, calls `begin()`, and configures:

- pin assignment
- TCXO voltage
- current limit
- RF switch or DIO2 control
- **LoRa CRC**, which Meshtastic requires for interoperability

Only then does it hand the radio to `begin(config, &radio)`.

## This library owns this

| Layer          | Contents                                                                                           |
| -------------- | -------------------------------------------------------------------------------------------------- |
| RF policy      | region table, region profiles, slot to frequency calculation, power clamping, preset display names |
| Modem presets  | preset to spreading factor, bandwidth and coding rate                                              |
| Framing        | the 16 byte header, packed and unpacked explicitly as little endian                                |
| Channel crypto | PSK expansion, channel hash, AES-CTR or AES-CCM with the Meshtastic nonce layout                   |
| PKI            | X25519 to SHA256 to AES-256-CCM, the 12 byte wire overhead, XEdDSA signing                         |
| Payload        | `Data` encoding and decoding, portnum dispatch                                                     |
| MAC            | carrier sense, contention window, airtime accounting, duty cycle gate                              |
| Reliability    | duplicate suppression, retransmission, implicit and explicit acknowledgement, ack proofs           |

### Not a leaf, never port these

Flooding and next-hop routing, rebroadcast, hop limit decrement, the node
database, the mesh service, the phone API, MQTT, modules, the screen, the power
state machine, configuration persistence, admin messages.

## Duplicates and acknowledgement

Two structures, not one. A receive side table keyed on sender and id records
every packet decoded, so a flooded packet is delivered once. A single pending
send holds the frame of a `wantAck` transmission awaiting an answer. They hold
different sets: the first covers every node, the second only this one.

The table is consulted on the raw header but written only after a packet
decodes. Recording every frame heard let anyone without a key flush the 64
entries with junk and then replay a captured PKI or AES-CCM packet, or claim a
real packet's sender and id before its relayed copy arrived. Frames from node
0 or the broadcast address never get that far: the firmware drops both, and
acknowledging the broadcast address would broadcast an acknowledgement for
every relay to flood.

Meshtastic has no replay counter, so a packet older than the table's window
can still be replayed by anyone who captured it, and a channel PSK holder can
still flush the table with packets that decode. That is the protocol's limit,
not this library's.

They meet at the implicit acknowledgement. A packet of this node's heard being
relayed is a sighting of sender and id where the sender is this node, so the
receive path detects it and stops the pending retransmission. The check uses the header
alone, which means it also covers a direct message this node originated and
cannot decrypt.

Retry spacing follows the firmware: twice the airtime, a spread of contention
slots, and a turnaround allowance. Anything sent or received in the meantime
pushes the retry out by that packet's airtime, because an acknowledgement
cannot arrive while the radio is busy with something else. A retry that falls
due while the previous copy is still waiting for the channel is rescheduled a
full interval out, as firmware 2.8.3 does, rather than fired the moment that
copy lands.

An explicit acknowledgement is a `ROUTING_APP` packet carrying `Routing` with
an error reason, and `Data.request_id` set to the original packet id. It is
what confirms the recipient itself received a direct message, where the
implicit one only proves the packet reached the mesh. An error reason other
than none is a nak, and it ends the retries just the same. An empty `Routing`
counts as success, because the firmware reads it that way.

A channel acknowledgement is forgeable by anyone holding the PSK, so since
2.8.1 one can carry `Routing.ack_proof`:

    ack_proof = HMAC-SHA256(SHA256(X25519(own private, peer public)),
                            "ack" | from | to | request_id | routing)[0..8)

`from` and `to` are the acknowledgement's own, integers are little endian, and
`routing` is the encoded `Routing` without the proof, which is appended after
it so the bytes it covers stay untouched. The secret is the PKI one, so a proof
needs both ends to hold keys, not the original to have been PKI encrypted. Only
the node the original went to can prove receipt, since any keyed peer can mint
a proof that checks against its own key, so verification uses that node's key
and gives up on an acknowledgement from anyone else. The verdict lands in
`MeshPacket::ackProof` and changes nothing else: the firmware treats proofs as
advisory, because a peer that lost this node's key would otherwise silence its
acknowledgements for good.

`pending_` keeps the id and destination of the last `wantAck` send after its
retries end, so a proof that arrives after the implicit acknowledgement can
still be checked. The firmware stops checking then, because each check is an
X25519 a forger chooses the timing of. Here the shared key cache makes every
check after the first against that one peer a cache hit, which bounds it.

Answering one means a received packet triggers a transmission, so
acknowledgements have a slot of their own and are serviced ahead of both an
application frame and a retransmission. They are a few bytes and the sender is
counting retries, so making them wait behind a queued message defeats them.

`Routing` shares a oneof with `RouteDiscovery`, so the descriptor trimmer takes
a list of messages and follows references within the file, pulling
`RouteDiscovery` and the nested `Routing.Error` along with it. The generated
types stay in `MeshPayload.cpp`, which is the only translation unit that
includes the generated header.

## Frequency slots

A region carries a profile giving channel `spacing`, the gap between operating
channels and at the start of the band, and `padding`, the gap at each side of a
channel. Padding is how a narrow bandwidth is coerced up to a wider regulatory
channel: 15.6 kHz becomes a 20 kHz ham channel, 62.5 kHz becomes 100 kHz.

    slotWidth = spacing + 2 * padding + bandwidth
    numSlots  = round((freqEnd - freqStart + spacing) / slotWidth)
    frequency = freqStart + bandwidth / 2 + padding + slot * slotWidth

The slot is chosen by precedence: an explicit frequency, then a one-based slot
number, then the region's `overrideSlot` if it pins one, then the djb2 hash of
the channel name modulo `numSlots`. An unnamed channel is called after its
modem preset, so the preset name is what gets hashed, and the same name feeds
the channel hash byte in the header. Both have to match the firmware's strings
exactly or nothing interoperates.

A slot number or pinned slot counts only if it is at most `numSlots` for the
preset's bandwidth. Past that, the next rule decides, so a preset wider than
the one a ham region pins its slot for hashes the name instead of tuning out
of band. UNSET has no slots and sits on the first. This is firmware 2.8.3's
`resolveFrequencySlot()`.

`numSlots` rounds to nearest, which can leave the last slot's upper edge past
the band edge in a few regions. That is what the firmware computes, so it is
reproduced rather than corrected.

A test pins the frequencies and slots for EU_868, EU_866, EU_N_868, JP and US
to what firmware 2.8.0 computes, which 2.8.3 still does, and others pin the
fallbacks above.

## Transmission

`send*()` stages one frame and returns; `update()` drives it. The states are
backoff, then carrier sense, then transmit, and a frame is refused outright if
it would take the hour's transmit airtime past the duty cycle limit.

Two airtime windows. This node's transmissions over a rolling hour give the
duty cycle. Everything heard plus
everything sent over the last minute gives channel utilisation, which sizes the
contention window between `cwMin` and `cwMax`.

Slot time is `max(2.25, NUM_SYM_CAD + 0.5) * 2^SF / BW` plus 7.6 ms for
propagation, turnaround and processing. Since 2.8.2 the firmware sizes it on
the scan each radio really runs, four symbols on SX126x, LR11x0 and LR20x0, so
`NUM_SYM_CAD` is 4 here. At 2.4 GHz it is `8 + (2 * SF + 3) / 32` symbols,
the fraction kept now that the firmware no longer truncates it. On LongFast
the slot is 44 ms, so an idle channel backs off up to about 350 ms and a
saturated one up to about 11 seconds, so staging and returning is the only
workable shape for `send*()`.

Policy that stays with the application: region choice, licensed or exempt
status, and what to do when a send is refused.

## Modem parameters

Firmware 2.8 is on the air with a parameter set of its own, and a node that
differs on any of it is deaf to the mesh:

| Parameter        | Value                                              |
| ---------------- | -------------------------------------------------- |
| Sync word        | `0x2B`, neither the public nor the private default |
| Preamble         | 16 symbols, 12 above 2 GHz, against a default of 8 |
| CRC              | on, set by the sketch                              |
| Header           | explicit                                           |
| Spreading factor | from the preset                                    |
| Bandwidth        | from the preset                                    |
| Coding rate      | from the preset                                    |

## Wire formats

### Header

16 bytes, little endian, always in clear:

| Offset | Size | Field                                    |
| ------ | ---- | ---------------------------------------- |
| 0      | 4    | destination node                         |
| 4      | 4    | sender node                              |
| 8      | 4    | packet id                                |
| 12     | 1    | flags                                    |
| 13     | 1    | channel hash                             |
| 14     | 1    | next hop, last byte of the node number   |
| 15     | 1    | relay node, last byte of the node number |

Flags: bits 0 to 2 hop limit, bit 3 want ack, bit 4 via MQTT, bits 5 to 7 hop
start. The payload follows immediately, at most 239 bytes.

The header is packed and unpacked byte by byte, so the layout does not depend
on host endianness or struct padding.

### Channel encryption

AES-CTR, with a 16 byte IV and a 4 byte counter:

| Bytes    | Contents                          |
| -------- | --------------------------------- |
| 0 to 3   | packet id, little endian          |
| 4 to 7   | zero, or the extra nonce for PKI  |
| 8 to 11  | sender node number, little endian |
| 12 to 15 | block counter, starts at zero     |

CTR is symmetric, so encrypt and decrypt are the same operation.

There is no authentication. Anyone holding the PSK can forge any packet on the
channel, including an acknowledgement, and nothing detects a modified
ciphertext. Only PKI traffic and AES-CCM channels are authenticated, by their
tags. This is the firmware's design and interoperating requires matching it.

### AES-CCM channels

A channel with `use_aead` set, since firmware 2.8.1, encrypts with AES-CCM
under the expanded PSK instead. The nonce is the channel nonce above, cut to
13 bytes. The sender and destination node numbers, little endian, are the
associated data, so a packet cannot be re-addressed; the hop fields are left
out because relays rewrite them. A 12 byte tag follows the ciphertext.

Its channel hash is XORed with `0xAE`, so it never matches the AES-CTR channel
with the same name and key. There is no fallback between the two: a packet
that fails the tag is dropped. Packets on such a channel are never signed, and
the firmware never drops one for lacking a signature.

### PSK lengths

| Length | Meaning                                                                                                           |
| ------ | ----------------------------------------------------------------------------------------------------------------- |
| 0      | no encryption                                                                                                     |
| 1      | index into the default key; 0 disables, 1 is the default key unchanged, and higher values increment its last byte |
| 16     | AES128                                                                                                            |
| 32     | AES256                                                                                                            |

Anything else is zero padded up to 16 or 32.

The channel hash on the wire is the XOR of the channel name bytes with the
XOR of the expanded key bytes.

### PKI

X25519 shared secret, hashed with SHA256, used as an AES-256-CCM key with an 8
byte tag and a 13 byte nonce. The packet carries ciphertext, then the 8 byte
tag, then a 4 byte extra nonce, for 12 bytes of overhead.

The extra nonce sits at bytes 4 to 7, over the packet id's unused high half,
not at the end. Both ciphers build their nonce through one function, and a
test pins the layout.

An X25519 takes real time on a small MCU, and a forger can ask for one with
every frame, so two limits apply, both the firmware's. A PKI packet is only
decrypted when it is addressed to this node, since no other one could
succeed. The last four shared keys are cached, matched on the whole peer key,
so steady traffic from a peer costs one. What remains is a forger cycling
through more than four senders the application holds keys for, each frame
addressed to this node.

Sending a direct message needs the recipient's public key alongside this
node's private key. The recipient needs this node's public key in return,
which it takes from the signed NodeInfo, so a node that has never announced
itself cannot be replied to.

## Randomness

Packet ids, the PKI extra nonce and key generation all come from `CryptRNG`,
the CSPRNG in the Crypto library, which draws on the platform TRNG where there
is one. On ESP32 that TRNG is `esp_random()`. Nothing calls `randomSeed()`: on
the ESP32 core that switches the Arduino `random()` over to a weaker PRNG.

The Crypto library reads a hardware generator only on ESP32, ESP8266 and the
Due. Anywhere else, nRF52, RP2040 and STM32 included, its pool starts from a
constant tag and the build's `__TIME__ __DATE__`, which every board flashed
with that binary shares. STM32WL counts as anywhere else: the library has a
path for its generator but never points the handle at the peripheral or
clocks it.

So entropy is tracked. `hasEntropy()` holds on a platform with a generator, or
once `stirEntropy()` has been handed bytes that are not all alike. `begin()`
stirs in thirty two bytes of radio noise; a radio without a noise source, as
SX128x and RadioLib's default are, reads back zeros, which do not count.
`generateKeyPair()` refuses without entropy, since its key would follow from
the build, and `begin()` fails, since packet ids and so cipher nonces would
repeat every boot. Where the radio cannot help, the sketch stirs in the chip's
own generator, such as the nRF52 RNG peripheral, before `begin()`.

The packet id is a ten bit counter seeded from the CSPRNG at boot, with twenty
two random bits above it. A repeated id repeats a cipher nonce.

## Identity

Since firmware 2.8 a node number is the CRC-32 of the node's 32 byte public
key, not anything taken from the hardware. Key generation and storage belong to
the application; handing the public key in is what sets the node number, and
the copy lives in RAM only.

Generating a key belongs here even though storing one does not, because the
mesh has rules a key must satisfy and they are easy to miss: no weak Curve25519
point, nothing on the published low entropy list that the firmware regenerates
on, and a CRC-32 that is neither reserved nor the broadcast address. Since
2.8.3 the reserved numbers are 0 to 9, and the firmware redraws a key that
lands on one. The generator retries until it has one and reports failure
rather than handing back a key the mesh will not accept.

A private key is clamped before use, as the firmware does since 2.8.2. X25519
takes the scalar as given while XEdDSA always clamps, so an unclamped key
would otherwise agree secrets under one key and sign under another.

There is therefore no node number until a key arrives. The library reports that
rather than inventing one: `getNodeNum()` gives 0 and a send is refused with
`NO_IDENTITY`, since a packet whose sender is zero is dropped by every
receiver. The MAC derived numbering that predated 2.8 is gone, along with the
per platform code that read the hardware identifier.

A node announces itself with a NodeInfo carrying that key, the names, and
`PRIVATE_HW` as the hardware model, because this is a library and not a device.

The firmware announces every three hours and refuses to go under an hour, so
this does the same. It is the lowest priority transmission, behind
acknowledgements and retransmissions. An announcement made on request restarts
the interval, so the routine one does not follow right behind it.

## Signatures

Since firmware 2.8.1 an XEdDSA signature covers the addressing and the whole
`Data` envelope, not just the payload, in one fixed layout:

| Offset | Size | Field                                              |
| ------ | ---- | -------------------------------------------------- |
| 0      | 1    | version, `0x01`                                    |
| 1      | 4    | sender node                                        |
| 5      | 4    | packet id                                          |
| 9      | 4    | destination node                                   |
| 13     | 4    | portnum                                            |
| 17     | 4    | `request_id`                                       |
| 21     | 4    | `reply_id`                                         |
| 25     | 4    | `emoji`                                            |
| 29     | 4    | `bitfield`, zero when absent                       |
| 33     | 1    | flags: bit 0 `want_response`, bit 1 bitfield given |
| 34     | n    | payload                                            |

Integers are little endian. The fixed header keeps payload bytes from being
reread as envelope fields, and covering `to` stops a signed broadcast being
replayed as a direct message. The hop fields and the channel are left out,
since relays rewrite the first and the wire carries only a hash of the second.
It rides in `Data.xeddsa_signature`. `buildSigningBuffer()` in `MeshSigning.h`
lays it out, and a test pins the bytes.

What gets signed follows the firmware's Balanced and Strict policies, from
2.8.2: every broadcast, and NodeInfo and position when unicast, since PKI never
carries those two. Never a traceroute, which every hop rewrites, never a PKI
packet or one on an AES-CCM channel, which are authenticated already, and
never when the 66 bytes the signature costs would not fit. `setSigning(false)`
matches Compatible, which signs nothing.

Every receiver checks a signature it can: a known key that fails it, or a
first contact NodeInfo whose own key fails it, drops the packet whatever the
policy. Under Compatible, the firmware default, unsigned packets are accepted
and an unsigned NodeInfo is learned. Balanced keeps a known signer's name and
role from being changed unsigned. Strict drops anything unsigned except PKI
packets, routing packets such as acknowledgements, traceroutes and key
verification, and anything signed by a key it has not learned yet, so a Strict
mesh hears this node only once its signed NodeInfo is through. Firmware 2.8.0
checks an older layout, so it drops a signed packet from this node whenever it
can check one, starting with the NodeInfo, as it does with firmware 2.8.1 and
later.

## Persistence

The library owns RAM, the application owns flash. Node number, channel keys and
the PKI keypair are held in memory and handed in by the caller. Nothing here
writes to NVS, EEPROM or a filesystem. The Crypto library does: on ESP32 its
RNG saves a seed to NVS when it starts.

## Interrupts

Reception and transmission share one interrupt. On SX126x both
`setPacketReceivedAction()` and `setPacketSentAction()` install the same DIO1
action, so there is a single flag, and the transmit state decides what it
means. `update()` services transmission first and only looks for a received
packet when no transmission is in flight.

RadioLib callbacks take a plain `void(*)(void)` with no context pointer, so the
flag cannot live in the instance. One active instance per process.

There is no RTOS dependency and no thread. A single flag can drop a second
event that arrives before the first is consumed, so a transmission also carries
a deadline of twice its time on air plus 500 ms as a backstop against a missed
interrupt.

## Protobufs

The only protobuf on the air is the `Data` submessage. The 16 byte header is
raw bytes, not protobuf. `MeshPacket` as a protobuf appears only on the serial,
BLE and MQTT sides, none of which exist here.

`Data` is trimmed out of upstream `mesh.proto` at the descriptor level by
`bin/regen-protos.py` rather than copied, so the `protobufs` submodule stays
the single source of truth. Only one translation unit, `MeshPayload.cpp`,
includes the generated header.
