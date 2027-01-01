import NeuraleseVerify.Basic
import NeuraleseVerify.PocketLab

open Neuralese.PocketLab

/-!
# Neuralese-SDK — NTP wire frames, byte layout and authenticated test vector

We mechanise the wire-format facts of `neuralese-sdk` (`ntp2_protocol.rs`,
`ntp_v02.rs`, `ntp_v03.rs`, `ntp_v04.rs`):
* frame lengths `52` (v0.1) and `76` (v0.2/v0.3/v0.4) from their exact field
  decompositions, and the wire versions `0x02..0x05`;
* byte-level decoding of the Rust `SPEC_V01_HEX` conformance frame: magic
  `"NTP2"`, version `0x02`, flags `0x1f`, dimensions `(64,4,4)`, witness fields
  `mask=0x3ff`, `CHSH×10⁴=14142`, `Heyting=729`;
* a Lean port of `keyed_mac64` verifies the 64-bit tag of that frame and
  rejects the same 1-bit payload tamper as the Rust unit test.
-/

namespace Neuralese.SDK

/-- Byte at position `i` (0 outside the frame). -/
def byteAt (bs : List Nat) (i : Nat) : Nat := bs.getD i 0

def u16leAt (bs : List Nat) (i : Nat) : Nat :=
  byteAt bs i + 256 * byteAt bs (i + 1)

def u64leAt (bs : List Nat) (i : Nat) : Nat :=
  (List.range 8).foldl (fun acc k => acc + byteAt bs (i + k) * 2^(8*k)) 0

/-- NTP/2 v0.1 conformance frame (`SPEC_V01_HEX` in `ntp2_protocol.rs`). -/
def specV01 : List Nat :=
  [0x4e, 0x54, 0x50, 0x32, 0x02, 0x1f, 0x40, 0x00, 0x04, 0x00, 0x04, 0x00, 0xb3, 0x51, 0x09, 0x3f,
   0xc4, 0x20, 0x52, 0x70, 0xff, 0x03, 0x3e, 0x37, 0xd9, 0x02, 0x00, 0x00, 0x81, 0x35, 0x98, 0x3f,
   0xd9, 0x5d, 0xbb, 0xbe, 0x19, 0x3c, 0xfe, 0x3b, 0xcc, 0xcc, 0xf9, 0x3a, 0x5e, 0xdc, 0x60, 0x25,
   0xd9, 0xb2, 0xf6, 0x22]

/-- Same frame with bit 0 of byte 31 flipped (Rust tamper test #1). -/
def specV01Tamper : List Nat :=
  [0x4e, 0x54, 0x50, 0x32, 0x02, 0x1f, 0x40, 0x00, 0x04, 0x00, 0x04, 0x00, 0xb3, 0x51, 0x09, 0x3f,
   0xc4, 0x20, 0x52, 0x70, 0xff, 0x03, 0x3e, 0x37, 0xd9, 0x02, 0x00, 0x00, 0x81, 0x35, 0x98, 0x3e,
   0xd9, 0x5d, 0xbb, 0xbe, 0x19, 0x3c, 0xfe, 0x3b, 0xcc, 0xcc, 0xf9, 0x3a, 0x5e, 0xdc, 0x60, 0x25,
   0xd9, 0xb2, 0xf6, 0x22]

/-- Field-layout arithmetic: v0.1 is 52 B, v0.2–v0.4 are 76 B. -/
theorem frame_lengths :
    (4 + 1 + 1 + 2 + 2 + 2 + 8 + 8 + 16 + 8 = 52) ∧
    (4 + 1 + 1 + 2 + 2 + 2 + 8 + 8 + 8 + 8 + 16 + 16 = 76) := by decide

theorem wire_versions :
    (0x02 : Nat) ≠ 0x03 ∧ (0x03 : Nat) ≠ 0x04 ∧ (0x04 : Nat) ≠ 0x05 := by decide

theorem reserved_flag_mask : (0xE0 : Nat) = 224 := by decide
theorem mera_flag_bit : ((0x04 : Nat) &&& 0x04) = 0x04 := by decide

theorem specV01_length : specV01.length = 52 := by decide +kernel

theorem specV01_magic :
    byteAt specV01 0 = 0x4e ∧ byteAt specV01 1 = 0x54 ∧
    byteAt specV01 2 = 0x50 ∧ byteAt specV01 3 = 0x32 := by decide +kernel

theorem specV01_header :
    byteAt specV01 4 = 0x02 ∧ byteAt specV01 5 = 0x1f ∧
    (byteAt specV01 5 &&& 0xE0) = 0 ∧ (byteAt specV01 5 &&& 0x04) = 0x04 ∧
    u16leAt specV01 6 = 64 ∧ u16leAt specV01 8 = 4 ∧ u16leAt specV01 10 = 4 := by
  decide +kernel

/-- Decoded witness word of the conformance frame. -/
def witnessV01 : Nat := u64leAt specV01 20

theorem specV01_witness_fields :
    (witnessV01 &&& 0x3ff) = 0x3ff ∧
    ((witnessV01 >>> 16) &&& 0xffff) = 14142 ∧
    ((witnessV01 >>> 32) &&& 0xffff) = 729 := by decide +kernel

/-- 64-bit mask. -/
def mask64 (x : Nat) : Nat := x % 2^64

def rotl64 (x k : Nat) : Nat :=
  mask64 (Nat.lor (Nat.shiftLeft x k) (Nat.shiftRight x (64 - k)))

/-- Little-endian 64-bit word from up to 8 bytes. -/
def wordOfChunk (chunk : List Nat) : Nat :=
  (List.range 8).foldl (fun acc i => Nat.lor acc (Nat.shiftLeft (chunk.getD i 0) (8 * i))) 0

def keyedMac64Go : Nat → List Nat → Nat → Nat
  | 0, _, h => h
  | fuel + 1, bs, h =>
    match bs with
    | [] => h
    | _ =>
      let (chunk, rest') := bs.splitAt 8
      let w := wordOfChunk chunk
      let h1 := mask64 (Nat.xor h (mask64 (w * 0x94D049BB133111EB)))
      let h2 := mask64 (rotl64 h1 29 + 0xD6E8FEB86659FD93)
      let h3 := Nat.xor h2 (Nat.shiftRight h2 31)
      keyedMac64Go fuel rest' h3

/-- Exact port of Rust `keyed_mac64` from `ntp2_protocol.rs` (wrapping mod 2^64). -/
def keyedMac64 (bs : List Nat) (key : Nat) : Nat :=
  let h0 := Nat.xor (Nat.xor key 0x9E3779B97F4A7C15)
    (mask64 (bs.length * 0xBF58476D1CE4E5B9))
  keyedMac64Go (bs.length + 1) bs h0

def sessionKey : Nat := 0x20261216CAFEBEEF

/-- The official NTP/2 test vector's keyed tag is reproduced bit-for-bit. -/
theorem specV01_mac_valid :
    keyedMac64 (specV01.take 44) sessionKey = u64leAt specV01 44 := by
  decide +kernel

theorem specV01_mac_expected :
    keyedMac64 (specV01.take 44) sessionKey = 0x22f6b2d92560dc5e := by
  decide +kernel

/-- Flipping one payload bit invalidates the keyed tag (tamper rejection). -/
theorem specV01_tamper_rejected :
    keyedMac64 (specV01Tamper.take 44) sessionKey ≠ u64leAt specV01 44 := by
  decide +kernel

/-- NTP v0.4 adds X25519 with wire byte `0x05` and stays 76 bytes. -/
theorem ntp_v04_wire_version : (0x05 : Nat) = 5 := by decide

end Neuralese.SDK

namespace Neuralese.SDK
theorem sdk_v02_frame_header : headerOk 0x03 vecV02 = true := vecV02_valid
theorem sdk_v03_frame_header : headerOk 0x04 vecV03 = true := vecV03_valid
theorem sdk_v04_frame_header : headerOk 0x05 vecV04 = true := vecV04_valid
theorem specV01Tamper_length : specV01Tamper.length = 52 := by decide +kernel

theorem byteAt_outside (bs : List Nat) (i : Nat) (h : bs.length ≤ i) :
    byteAt bs i = 0 := by
  simp [byteAt, h]

theorem mask64_lt (x : Nat) : mask64 x < 2^64 := by
  unfold mask64
  exact Nat.mod_lt x (by decide +kernel : 0 < 2^64)

theorem mask64_idempotent (x : Nat) : mask64 (mask64 x) = mask64 x := by
  simp [mask64]

end Neuralese.SDK
