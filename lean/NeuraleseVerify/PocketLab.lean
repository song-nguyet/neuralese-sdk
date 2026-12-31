import NeuraleseVerify.Basic

/-!
# Neuralese Pocket Lab — offline NTP inspector vectors (v0.2–v0.4 + X25519)

We port the RFC 7748 X25519 ladder from `docs/ntp_inspector.js` to Lean and
machine-check:
* RFC 7748 §5.2 X25519 test vector #1;
* RFC 7748 §6.1 Alice/Bob Diffie–Hellman shared secret;
* the low-order all-zero peer key produces the all-zero shared secret (which
  `x25519Dh` rejects);
* the three embedded NTP frame vectors `VEC_V02`, `VEC_V03`, `VEC_V04` have
  the correct 76-byte length, `"NTP2"` magic, wire versions `0x03/0x04/0x05`
  and flags `0x1f` (no reserved bits, `FLAG_MERA_16X` set, dimensions 64/4).
-/

namespace Neuralese.PocketLab

def vecV02 : List Nat :=
  [0x4e, 0x54, 0x50, 0x32, 0x03, 0x1f, 0x01, 0x00, 0x40, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb6, 0x0c, 0x95, 0xc8, 0x69, 0x5b, 0x27, 0x46, 0xd2, 0x00, 0x09, 0xfb, 0xae, 0xbf, 0xe7, 0x0e, 0xff, 0x03, 0x3e, 0x37, 0xd9, 0x02, 0x00, 0x00, 0x81, 0x35, 0x98, 0x3f, 0xd9, 0x5d, 0xbb, 0xbe, 0x19, 0x3c, 0xfe, 0x3b, 0xcc, 0xcc, 0xf9, 0x3a, 0x28, 0xf7, 0xab, 0x91, 0xce, 0x3e, 0xf6, 0xb9, 0x10, 0xc0, 0x89, 0xc7, 0x55, 0x8d, 0xe2, 0xac]
def vecV03 : List Nat :=
  [0x4e, 0x54, 0x50, 0x32, 0x04, 0x1f, 0x01, 0x00, 0x40, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb6, 0x0c, 0x95, 0xc8, 0x69, 0x5b, 0x27, 0x46, 0xe0, 0x8b, 0xdb, 0xdb, 0x8a, 0xa1, 0x54, 0x34, 0xff, 0x03, 0x3e, 0x37, 0xd9, 0x02, 0x00, 0x00, 0x51, 0xd3, 0x4a, 0xae, 0x74, 0x10, 0x1d, 0xe7, 0x74, 0x0e, 0x2a, 0xb8, 0xf6, 0x2e, 0x52, 0x35, 0x6f, 0xc3, 0xbf, 0x54, 0xcf, 0x10, 0x26, 0xf6, 0x94, 0xcf, 0x41, 0x0e, 0x8e, 0xe3, 0x13, 0xa0]
def vecV04 : List Nat :=
  [0x4e, 0x54, 0x50, 0x32, 0x05, 0x1f, 0xa2, 0xc6, 0x40, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb6, 0x0c, 0x95, 0xc8, 0x69, 0x5b, 0x27, 0x46, 0x0f, 0xc7, 0x79, 0xdd, 0x4b, 0x4c, 0x73, 0xc0, 0xff, 0x03, 0x3e, 0x37, 0xd9, 0x02, 0x00, 0x00, 0xab, 0x36, 0x20, 0x3f, 0x9f, 0x1c, 0xec, 0x6c, 0x3f, 0x32, 0x87, 0xd5, 0x6a, 0x5f, 0xc3, 0x98, 0x97, 0x10, 0xb8, 0xb6, 0x33, 0x92, 0x63, 0x27, 0x8f, 0xfa, 0xbe, 0xef, 0x6a, 0x58, 0xa3, 0x2c]

def headerOk (v : Nat) (bs : List Nat) : Bool :=
  bs.length == 76 &&
  bs.getD 0 0 == 0x4e && bs.getD 1 0 == 0x54 &&
  bs.getD 2 0 == 0x50 && bs.getD 3 0 == 0x32 &&
  bs.getD 4 0 == v && bs.getD 5 0 == 0x1f &&
  (Nat.land (bs.getD 5 0) 0xe0) == 0 &&
  (Nat.land (bs.getD 5 0) 0x04) == 0x04 &&
  bs.getD 8 0 == 64 && bs.getD 10 0 == 4

theorem vecV02_valid : headerOk 0x03 vecV02 = true := by decide +kernel
theorem vecV03_valid : headerOk 0x04 vecV03 = true := by decide +kernel
theorem vecV04_valid : headerOk 0x05 vecV04 = true := by decide +kernel

/-- Field arithmetic modulo `p = 2^255 − 19`. -/
def P25519 : Nat := 2^255 - 19
def A24 : Nat := 121665

def modP (x : Nat) : Nat := x % P25519
def addP (a b : Nat) : Nat := (a + b) % P25519
def subP (a b : Nat) : Nat := (a + P25519 - b % P25519) % P25519
def mulP (a b : Nat) : Nat := (a * b) % P25519

def leBig (bs : List Nat) : Nat :=
  (List.range bs.length).foldl (fun acc i => acc + bs.getD i 0 * 2^(8*i)) 0

def clampScalar (s : List Nat) : List Nat :=
  (List.range 32).map fun i =>
    let b := s.getD i 0
    if i == 0 then Nat.land b 248
    else if i == 31 then Nat.lor (Nat.land b 127) 64
    else b

def maskUB (u : List Nat) : List Nat :=
  (List.range 32).map fun i =>
    let b := u.getD i 0
    if i == 31 then Nat.land b 127 else b

/-- Square-and-multiply `base^e mod p` on 255 bits (MSB to LSB). -/
def powP (base e : Nat) : Nat :=
  (List.range 255).foldl (fun r i =>
    let t := 254 - i
    let r1 := mulP r r
    let bit := Nat.land (Nat.shiftRight e t) 1
    if bit == 1 then mulP r1 (modP base) else r1) 1

def cswap (sw : Bool) (a b : Nat) : Nat × Nat := if sw then (b, a) else (a, b)

/-- One Montgomery ladder step for bit `t`. -/
def ladderStep (x1 k t : Nat) (st : Nat × Nat × Nat × Nat × Nat) :
    Nat × Nat × Nat × Nat × Nat :=
  let (x2, z2, x3, z3, swap) := st
  let kt := Nat.land (Nat.shiftRight k t) 1
  let sw := Nat.xor swap kt
  let swb := sw == 1
  let (x2, x3) := cswap swb x2 x3
  let (z2, z3) := cswap swb z2 z3
  let a := addP x2 z2
  let aa := mulP a a
  let b := subP x2 z2
  let bb := mulP b b
  let e := subP aa bb
  let c := addP x3 z3
  let d := subP x3 z3
  let da := mulP d a
  let cb := mulP c b
  let da_cb := addP da cb
  let da_cb_d := subP da cb
  let x3' := mulP da_cb da_cb
  let z3' := mulP x1 (mulP da_cb_d da_cb_d)
  let x2' := mulP aa bb
  let z2' := mulP e (addP aa (mulP A24 e))
  (x2', z2', x3', z3', kt)

/-- RFC 7748 X25519 scalar multiplication, returning the 255-bit field element. -/
def x25519Nat (scalar uCoord : List Nat) : Nat :=
  let k := leBig (clampScalar scalar)
  let x1 := modP (leBig (maskUB uCoord))
  let st0 : Nat × Nat × Nat × Nat × Nat := (1, 0, x1, 1, 0)
  let st := (List.range 255).foldl
    (fun st i => ladderStep x1 k (254 - i) st) st0
  let (x2, z2, x3, z3, swap) := st
  let swb := swap == 1
  let (x2f, _) := cswap swb x2 x3
  let (z2f, _) := cswap swb z2 z3
  mulP x2f (powP z2f (P25519 - 2))

def basePoint : List Nat := 9 :: List.replicate 31 0

def natToBytes32 (n : Nat) : List Nat :=
  (List.range 32).map (fun i => (Nat.shiftRight n (8 * i)) % 256)

def rfcScalar1 : List Nat :=
  [165, 70, 227, 107, 240, 82, 124, 157, 59, 22, 21, 75, 130, 70, 94, 221,
   98, 20, 76, 10, 193, 252, 90, 24, 80, 106, 34, 68, 186, 68, 154, 196]
def rfcU1 : List Nat :=
  [230, 219, 104, 103, 88, 48, 48, 219, 53, 148, 193, 164, 36, 177, 95, 124,
   114, 102, 36, 236, 38, 179, 53, 59, 16, 169, 3, 166, 208, 171, 28, 76]
def alicePriv : List Nat :=
  [119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69,
   223, 76, 47, 135, 235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42]
def bobPriv : List Nat :=
  [93, 171, 8, 126, 98, 74, 138, 75, 121, 225, 127, 139, 131, 128, 14, 230,
   111, 59, 177, 41, 38, 24, 182, 253, 28, 47, 139, 39, 255, 136, 224, 235]

/-- RFC 7748 §5.2 X25519 vector #1. -/
theorem x25519_rfc7748_vector1 :
    x25519Nat rfcScalar1 rfcU1 =
      0x5285a2775507b454f7711c4903cfec324f088df24dea948e90c6e99d3755dac3 := by
  decide +kernel

/-- RFC 7748 §6.1 Alice/Bob Diffie–Hellman shared secret. -/
theorem x25519_rfc7748_dh :
    x25519Nat bobPriv (natToBytes32 (x25519Nat alicePriv basePoint)) =
      0x4217161e3c9bf076339ed147c9217ee0250f3580f43b8e72e12dcea45b9d5d4a := by
  decide +kernel

/-- Low-order all-zero peer public key maps to the all-zero secret, so the JS
`x25519Dh` guard rejects it. -/
theorem x25519_low_order_zero :
    x25519Nat (List.replicate 32 7) (List.replicate 32 0) = 0 := by
  decide +kernel

/-- RFC 7748 §6.1 Alice public key. -/
theorem x25519_alice_public :
    x25519Nat alicePriv basePoint =
      0x6a4e9baa8ea9a4ebf41a38260d3abf0d5af73eb4dc7d8b7454a7308909f02085 := by
  decide +kernel

/-- RFC 7748 §6.1 Bob public key. -/
theorem x25519_bob_public :
    x25519Nat bobPriv basePoint =
      0x4f2b886f147efcad4d67785bc843833f3735e4ecc2615bd3b4c17d7b7ddb9ede := by
  decide +kernel

end Neuralese.PocketLab
