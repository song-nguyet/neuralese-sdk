// NTP v0.5 (wire `0x06`) proof backend, canonical coordinate encoding, and sponge circuit
// (Tasks 1-3).
//
// Backend decision: Plonky3 `0.8.0` (MIT OR Apache-2.0) via `p3-uni-stark` (univariate STARK),
// `p3-fri::HidingFriPcs` (hiding FRI PCS, `ZK == true`) and `p3-merkle-tree::MerkleTreeHidingMmcs`
// (salted Merkle commitments). `0.9.0-rc.2` is a release candidate and is not used.
//
// Rejected backends:
// - Winterfell: README states proofs are succinct but *not* perfect zero-knowledge.
// - OpenZKP / `zkp-stark`: README states no perfect zero-knowledge.
// - RISC Zero zkVM: audited production path but a zkVM toolchain, not a circuit library, and its
//   docs stop short of a mathematical zero-knowledge argument.
//
// Measured on `aarch64-linux-android` (Termux, Rust 1.100.0): the minimal gate circuit
// (2 columns x 256 rows, 32 queries, 10-bit query grinding, 4 random codewords) proves in about
// 2.7 s, verifies in about 0.26 s, and serializes to about 131.7 kB as JSON (`serde_json`).

use p3_baby_bear::BabyBear;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

/// Wire version for NTP v0.5 frames (`0x06`). NTP v0.4 stays at `0x05`.
pub const NTP05_WIRE_VERSION: u8 = 0x06;

/// Minimum number of random codewords to mask an extension-field batching challenge in
/// Plonky3 0.8.0 hiding FRI (`HidingFriPcs::check_hiding_budget`, challenge dimension 4).
pub const GATE_NUM_RANDOM_CODEWORDS: usize = 4;

/// Upper bound on a length-prefixed v0.5 proof blob on the wire, enforced before decoding or
/// allocating.
pub const MAX_NTP05_PROOF_BYTES: usize = 256 * 1024;

/// Upper bound on the decoded JSON proof after bounded DEFLATE expansion.
pub const MAX_NTP05_DECODED_PROOF_BYTES: usize = 1024 * 1024;

/// Magic prefix for the compressed JSON proof wire envelope (`N5Z1` + raw DEFLATE of JSON proof).
pub const NTP05_PROOF_WIRE_MAGIC: &[u8; 4] = b"N5Z1";

/// Magic prefix for the binary proof wire envelope (`N5B1` + raw DEFLATE of bincode proof).
pub const NTP05_PROOF_BINARY_MAGIC: &[u8; 4] = b"N5B1";

/// Scale of the canonical fixed-point coordinate grid.
///
/// Each coordinate is `round(x * 2^28)` for `|x| <= 4`, giving an `i32` well inside the range, so
/// every value on the grid has one encoding and every other finite value is rejected (never
/// rounded).
pub const NTP05_COORD_SCALE_BITS: u32 = 28;
/// Canonical quantization unit, `2^-28`.
pub const NTP05_COORD_UNIT: f64 = 1.0 / ((1u64 << NTP05_COORD_SCALE_BITS) as f64);
/// Largest accepted `|coordinate|`.
pub const NTP05_COORD_MAX: f64 = 4.0;

/// Domain separation label absorbed before the frame context.
pub const NTP05_COMMIT_DOMAIN: &[u8] = b"NTPv0.5-Poseidon2-Commit-v1";

/// Number of fixed field elements absorbed before the coordinate limbs:
/// `len(domain) || domain || context limbs`, where u16 fields use 4 15-bit limbs and u64
/// fields use 5 15-bit limbs (enough for all 64 bits): 4 + 5 + 4 + 5 = 18 context limbs.
pub const NTP05_HEADER_LEN: usize = 1 + NTP05_COMMIT_DOMAIN.len() + 18;

/// Number of sponge permutations in a v0.5 commitment.
///
/// The absorption schedule is circuit-aligned: two full 15-lane header blocks, one block with
/// the remaining 14 header lanes, one block carrying coordinate 0, and 21 blocks each carrying
/// three coordinates (12 limbs) in lanes 0..12 with lanes 12..15 zero. The same schedule is used
/// by the AIR.
pub const NTP05_SPONGE_BLOCKS: usize = 25;

/// Width of the Poseidon2 state.
pub const NTP05_POSEIDON2_WIDTH: usize = 16;

/// Number of coordinates committed by one v0.5 packet.
pub const NTP05_COORDS: usize = 64;

/// Public frame context bound into the commitment and proof statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ntp05Context {
    pub session_id: u16,
    pub basis_id: u64,
    pub epoch: u16,
    pub seq: u64,
}

/// A Poseidon2 digest over `BabyBear` (8 field elements, 256-bit cap).
pub type Commitment = [u32; 8];

/// Explicitly pinned Poseidon2 permutation; nothing else would produce the same commitment.
fn commitment_perm() -> p3_baby_bear::Poseidon2BabyBear<NTP05_POSEIDON2_WIDTH> {
    p3_baby_bear::default_babybear_poseidon2_16()
}

/// Canonical fixed-point encoding, or `None` for non-finite, out-of-range, or off-grid values.
pub fn canonical_coordinate(x: f64) -> Option<u32> {
    if !x.is_finite() || x.abs() > NTP05_COORD_MAX {
        return None;
    }
    let scaled = x * ((1u64 << NTP05_COORD_SCALE_BITS) as f64);
    let rounded = scaled.round();
    if (scaled - rounded).abs() > 1e-9 {
        return None;
    }
    Some(rounded as i32 as u32)
}

/// Canonical encoding back to `f64`.
pub fn coordinate_to_f64(word: u32) -> f64 {
    (word as i32) as f64 * NTP05_COORD_UNIT
}

/// Four signed little-endian limbs of a canonical coordinate.
pub fn coordinate_limbs(word: u32) -> [i8; 4] {
    let bytes = word.to_le_bytes();
    [bytes[0] as i8, bytes[1] as i8, bytes[2] as i8, bytes[3] as i8]
}

/// `BabyBear` element for a signed limb (negative limbs are entered as `p - |limb|`).
pub fn limb_field(limb: i8) -> BabyBear {
    if limb >= 0 {
        BabyBear::new(limb as u32)
    } else {
        -BabyBear::new(limb.unsigned_abs() as u32)
    }
}

/// First 46 field elements of a v0.5 commitment: `len(domain) || domain || context limbs`.
pub fn ntp05_header(context: &Ntp05Context) -> [BabyBear; NTP05_HEADER_LEN] {
    let mut header = [BabyBear::default(); NTP05_HEADER_LEN];
    header[0] = BabyBear::new(NTP05_COMMIT_DOMAIN.len() as u32);
    for (slot, &byte) in header[1..1 + NTP05_COMMIT_DOMAIN.len()]
        .iter_mut()
        .zip(NTP05_COMMIT_DOMAIN)
    {
        *slot = BabyBear::new(byte as u32);
    }
    let mut offset = 1 + NTP05_COMMIT_DOMAIN.len();
    for (integer, limb_count) in [
        (context.session_id as u64, 4usize),
        (context.basis_id, 5usize),
        (context.epoch as u64, 4usize),
        (context.seq, 5usize),
    ] {
        for limb in 0..limb_count {
            header[offset] = BabyBear::new(((integer >> (15 * limb)) & 0x7FFF) as u32);
            offset += 1;
        }
    }
    assert_eq!(offset, NTP05_HEADER_LEN);
    header
}

/// Flat list of all field elements absorbed by a v0.5 commitment, in order:
/// `header(46) || 64 * 4 signed byte limbs`.
pub fn ntp05_prefixes(
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
) -> Vec<BabyBear> {
    let mut prefixes: Vec<BabyBear> = ntp05_header(context).to_vec();
    for word in words {
        for limb in coordinate_limbs(*word) {
            prefixes.push(limb_field(limb));
        }
    }
    prefixes
}

/// Fixed 25 x 15 absorption schedule used by both the commitment and the proof circuit.
pub fn ntp05_absorb_blocks(
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
) -> [[BabyBear; NTP05_POSEIDON2_WIDTH - 1]; NTP05_SPONGE_BLOCKS] {
    let header = ntp05_header(context);
    let mut blocks = [[BabyBear::default(); NTP05_POSEIDON2_WIDTH - 1]; NTP05_SPONGE_BLOCKS];
    for lane in 0..15 {
        blocks[0][lane] = header[lane];
        blocks[1][lane] = header[15 + lane];
        blocks[2][lane] = header[30 + lane];
    }
    blocks[3][14] = header[45];
    for (limb, value) in coordinate_limbs(words[0]).into_iter().enumerate() {
        blocks[3][limb] = limb_field(value);
    }
    for index in 0..21 {
        let block = 4 + index;
        for coordinate in 0..3 {
            let word = words[1 + index * 3 + coordinate];
            for (limb, value) in coordinate_limbs(word).into_iter().enumerate() {
                blocks[block][coordinate * 4 + limb] = limb_field(value);
            }
        }
    }
    blocks
}

/// Canonical words for a vector, or a description of the first off-grid coordinate.
pub fn canonical_words(vector: &[f64; NTP05_COORDS]) -> Result<[u32; NTP05_COORDS], String> {
    let mut words = [0u32; NTP05_COORDS];
    for (index, &value) in vector.iter().enumerate() {
        match canonical_coordinate(value) {
            Some(word) => words[index] = word,
            None => {
                return Err(format!(
                    "coordinate {index} is off the canonical 2^-{NTP05_COORD_SCALE_BITS} grid in [{}, {}]: {value:?}",
                    -NTP05_COORD_MAX,
                    NTP05_COORD_MAX
                ));
            }
        }
    }
    Ok(words)
}

/// Domain-separated Poseidon2 sponge squeeze over the fixed absorption schedule.
fn squeeze(blocks: &[[BabyBear; NTP05_POSEIDON2_WIDTH - 1]; NTP05_SPONGE_BLOCKS]) -> Commitment {
    let perm = commitment_perm();
    let mut state = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
    for block in blocks {
        for (slot, value) in state[..NTP05_POSEIDON2_WIDTH - 1].iter_mut().zip(block) {
            *slot += *value;
        }
        state = perm.permute(state);
    }
    let mut out = [0u32; 8];
    for (slot, value) in out.iter_mut().zip(state.iter()) {
        *slot = value.as_canonical_u32();
    }
    out
}

/// Domain-separated Poseidon2 commitment over `domain || context || 64 * 4 limbs`.
pub fn ntp05_commitment(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
) -> Result<Commitment, String> {
    let words = canonical_words(vector)?;
    Ok(squeeze(&ntp05_absorb_blocks(&words, context)))
}

// ---------------------------------------------------------------------------------------------
// Poseidon2 sponge transcript (Task 3)
// ---------------------------------------------------------------------------------------------

/// One evaluation of Poseidon2: the state entering the permutation, and the state leaving it.
#[derive(Debug, Clone)]
pub struct Poseidon2Step {
    pub before: [BabyBear; NTP05_POSEIDON2_WIDTH],
    pub after: [BabyBear; NTP05_POSEIDON2_WIDTH],
}

/// Full sponge transcript: folded input states and the permutation outputs that define the
/// commitment.
#[derive(Debug, Clone)]
pub struct SpongeTranscript {
    pub inputs: Vec<[BabyBear; NTP05_POSEIDON2_WIDTH]>,
    pub outputs: Vec<[BabyBear; NTP05_POSEIDON2_WIDTH]>,
    pub commitment: Commitment,
}

/// Recompute the sponge transcript for a vector and context.
///
/// Every step is checked against Plonky3's own permutation, so the caller cannot end up with a
/// transcript the library would not produce.
pub fn sponge_transcript(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
) -> Result<SpongeTranscript, String> {
    let words = canonical_words(vector)?;
    let blocks = ntp05_absorb_blocks(&words, context);
    let perm = commitment_perm();
    let mut state = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    for block in blocks {
        for (slot, value) in state[..NTP05_POSEIDON2_WIDTH - 1].iter_mut().zip(block) {
            *slot += value;
        }
        let after = perm.permute(state);
        inputs.push(state);
        outputs.push(after);
        state = after;
    }
    let mut commitment = [0u32; 8];
    for (slot, value) in commitment.iter_mut().zip(state.iter()) {
        *slot = value.as_canonical_u32();
    }
    Ok(SpongeTranscript {
        inputs,
        outputs,
        commitment,
    })
}

// ---------------------------------------------------------------------------------------------
// Poseidon2 round trace (Task 3)
// ---------------------------------------------------------------------------------------------

/// Width of a Poseidon2 state and the external round count per half.
pub const NTP05_ROUNDS_EXTERNAL: usize = 4;
/// Internal (partial-round) count for BabyBear width 16.
pub const NTP05_ROUNDS_INTERNAL: usize = 13;
/// Total rounds per permutation.
pub const NTP05_ROUNDS_PERM: usize = 2 * NTP05_ROUNDS_EXTERNAL + NTP05_ROUNDS_INTERNAL;
/// S-box degree (`x^7`).
pub const NTP05_SBOX_DEGREE: u64 = 7;

/// One round of a Poseidon2 permutation as the AIR will constrain it.
///
/// `input` is the state entering the round (after the previous linear layer / absorption),
/// `after_sbox` is `sbox(input[i] + rc)` for each element the round touches, and `output` is the
/// state after the round's linear layer. External rounds touch all 16 elements; internal rounds
/// touch element 0 only, and `after_sbox` holds 16 zeros elsewhere.
#[derive(Debug, Clone)]
pub struct Poseidon2Round {
    pub input: [BabyBear; NTP05_POSEIDON2_WIDTH],
    pub after_sbox: [BabyBear; NTP05_POSEIDON2_WIDTH],
    pub output: [BabyBear; NTP05_POSEIDON2_WIDTH],
}

/// All rounds of one permutation, in execution order (4 external, 13 internal, 4 external),
/// with the state fed into the permutation and the state it produces.
#[derive(Debug, Clone)]
pub struct Poseidon2Rounds {
    pub input: [BabyBear; NTP05_POSEIDON2_WIDTH],
    pub rounds: Vec<Poseidon2Round>,
    pub output: [BabyBear; NTP05_POSEIDON2_WIDTH],
}

fn sbox_value(x: BabyBear) -> BabyBear {
    use p3_field::PrimeCharacteristicRing;
    let x2 = x.square();
    let x3 = x2 * x;
    let x6 = x3.square();
    x6 * x
}

fn external_linear(state: &mut [BabyBear; NTP05_POSEIDON2_WIDTH]) {
    use p3_baby_bear::GenericPoseidon2LinearLayersBabyBear as Layers;
    use p3_poseidon2::GenericPoseidon2LinearLayers;
    Layers::external_linear_layer(state);
}

fn internal_linear(state: &mut [BabyBear; NTP05_POSEIDON2_WIDTH]) {
    use p3_baby_bear::GenericPoseidon2LinearLayersBabyBear as Layers;
    use p3_poseidon2::GenericPoseidon2LinearLayers;
    Layers::internal_linear_layer(state);
}

fn run_external_rounds(
    state: &mut [BabyBear; NTP05_POSEIDON2_WIDTH],
    constants: &[[BabyBear; NTP05_POSEIDON2_WIDTH]; NTP05_ROUNDS_EXTERNAL],
    pre_linear_first: bool,
    rounds: &mut Vec<Poseidon2Round>,
) {
    for (round_index, rc) in constants.iter().enumerate() {
        let input = *state;
        let mut after_sbox = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
        if pre_linear_first && round_index == 0 {
            // Poseidon2's first initial-external layer applies the external linear map before
            // the first round constant and S-box. Keep the round's recorded input equal to the
            // permutation input so the sponge absorption links directly to it.
            let mut pre = *state;
            external_linear(&mut pre);
            for index in 0..NTP05_POSEIDON2_WIDTH {
                after_sbox[index] = sbox_value(pre[index] + rc[index]);
            }
        } else {
            for index in 0..NTP05_POSEIDON2_WIDTH {
                after_sbox[index] = sbox_value(state[index] + rc[index]);
            }
        }
        *state = after_sbox;
        external_linear(state);
        rounds.push(Poseidon2Round {
            input,
            after_sbox,
            output: *state,
        });
    }
}

fn run_internal_rounds(
    state: &mut [BabyBear; NTP05_POSEIDON2_WIDTH],
    rounds: &mut Vec<Poseidon2Round>,
) {
    for rc in p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_INTERNAL.iter() {
        let input = *state;
        let mut after_sbox = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
        after_sbox[0] = sbox_value(state[0] + *rc);
        state[0] = after_sbox[0];
        internal_linear(state);
        rounds.push(Poseidon2Round {
            input,
            after_sbox,
            output: *state,
        });
    }
}

/// Compute one Poseidon2 permutation together with every round's input, S-box outputs and output.
///
/// The final state must equal `default_babybear_poseidon2_16().permute(input)`; that is asserted
/// by `rounds_match_native_permutation` and is the contract the AIR will enforce.
pub fn poseidon2_rounds(input: [BabyBear; NTP05_POSEIDON2_WIDTH]) -> Poseidon2Rounds {
    let mut state = input;
    let mut rounds = Vec::with_capacity(NTP05_ROUNDS_PERM);
    run_external_rounds(
        &mut state,
        &p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        true,
        &mut rounds,
    );
    run_internal_rounds(&mut state, &mut rounds);
    run_external_rounds(
        &mut state,
        &p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
        false,
        &mut rounds,
    );
    Poseidon2Rounds {
        input,
        rounds,
        output: state,
    }
}

/// Every permutation of a v0.5 commitment, with all rounds, in sponge order.
pub fn commitment_rounds(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
) -> Result<Vec<Poseidon2Rounds>, String> {
    let transcript = sponge_transcript(vector, context)?;
    Ok(transcript.inputs.iter().map(|state| poseidon2_rounds(*state)).collect())
}

// ---------------------------------------------------------------------------------------------
// Opening AIR and proving adapter (Task 3)

type Val = BabyBear;
// ---------------------------------------------------------------------------------------------

use std::borrow::Cow;
use std::io::{Read, Write};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{verify, StarkConfig};
use rand::rngs::StdRng;
#[cfg(test)]
use rand::SeedableRng;

const OPENING_BLOCK_ROWS: usize = 32;
const OPENING_TRACE_BLOCKS: usize = 32;
const OPENING_ACTIVE_BLOCKS: usize = 25;
const OPENING_TRACE_HEIGHT: usize = OPENING_TRACE_BLOCKS * OPENING_BLOCK_ROWS;
const OPENING_ROUNDS: usize = NTP05_ROUNDS_PERM;

const COL_STATE_IN: usize = 0;
const COL_SBOX1: usize = COL_STATE_IN + NTP05_POSEIDON2_WIDTH;
const COL_SBOX2: usize = COL_SBOX1 + NTP05_POSEIDON2_WIDTH;
const COL_SBOX3: usize = COL_SBOX2 + NTP05_POSEIDON2_WIDTH;
const COL_SBOX4: usize = COL_SBOX3 + NTP05_POSEIDON2_WIDTH;
const COL_ABSORB: usize = COL_SBOX4 + NTP05_POSEIDON2_WIDTH;
const COL_BITS: usize = COL_ABSORB + (NTP05_POSEIDON2_WIDTH - 1);
const COL_NEED: usize = COL_BITS + 3 * 32;
const COL_ACC: usize = COL_NEED + 3;
const OPENING_TRACE_WIDTH: usize = COL_NEED + 3;

/// Public 4x64 linear projection matrix used by the opt-in v0.7 payload-binding statement.
/// All entries are canonical BabyBear elements; payload[j] = sum_i A[j][i] * signed_word[i] mod p.
pub fn ntp_linear_projection_matrix() -> [[u32; 64]; 4] {
    let p = BABYBEAR_PRIME as u64;
    core::array::from_fn(|j| {
        core::array::from_fn(|i| {
            let idx = (j * 64 + i + 1) as u64;
            let x = 0x9e37_79b9u64
                .wrapping_mul(idx)
                .wrapping_add(0x7f4a_7c15)
                .rotate_left(13);
            (x % p) as u32
        })
    })
}

const SEL_ROUND_BASE: usize = 0;
const SEL_INIT_LINEAR: usize = SEL_ROUND_BASE + OPENING_ROUNDS;
const SEL_IDLE: usize = SEL_INIT_LINEAR + 1;
const SEL_BLOCK_END: usize = SEL_IDLE + 1;
const SEL_BLOCK0_START: usize = SEL_BLOCK_END + 1;
const SEL_BLOCK1_START: usize = SEL_BLOCK0_START + 1;
const SEL_BLOCK2_START: usize = SEL_BLOCK1_START + 1;
const SEL_BLOCK3_START: usize = SEL_BLOCK2_START + 1;
const SEL_COORD_START: usize = SEL_BLOCK3_START + 1;
const SEL_PAD_START: usize = SEL_COORD_START + 1;
const OPENING_PERIODIC_COLUMNS: usize = SEL_PAD_START + 1;

const EXTERNAL_POSEIDON_ROUNDS: [usize; 8] = [0, 1, 2, 3, 17, 18, 19, 20];

fn round_rc(round: usize, lane: usize) -> BabyBear {
    match round {
        0..=3 => p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[round][lane],
        4..=16 => {
            if lane == 0 {
                p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_INTERNAL[round - 4]
            } else {
                BabyBear::new(0)
            }
        }
        17..=20 => p3_baby_bear::BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[round - 17][lane],
        _ => unreachable!("Poseidon2 round out of range"),
    }
}

fn internal_v() -> [BabyBear; NTP05_POSEIDON2_WIDTH] {
    use p3_field::Field;
    let one = BabyBear::new(1);
    let inv_two = one * BabyBear::new(2).inverse();
    let inv_four = one * BabyBear::new(4).inverse();
    let inv_eight = one * BabyBear::new(8).inverse();
    let inv_sixteen = one * BabyBear::new(16).inverse();
    let inv_two8 = one.div_2exp_u64(8);
    let inv_two27 = one.div_2exp_u64(27);
    [
        -BabyBear::new(2),
        BabyBear::new(1),
        BabyBear::new(2),
        inv_two,
        BabyBear::new(3),
        BabyBear::new(4),
        -inv_two,
        -BabyBear::new(3),
        -BabyBear::new(4),
        inv_two8,
        inv_four,
        inv_eight,
        inv_two27,
        -inv_two8,
        -inv_sixteen,
        -inv_two27,
    ]
}

fn external_linear_expr<AB: AirBuilder<F = Val>>(
    state: &[AB::Expr; NTP05_POSEIDON2_WIDTH],
) -> [AB::Expr; NTP05_POSEIDON2_WIDTH] {
    let mut y: [AB::Expr; NTP05_POSEIDON2_WIDTH] = state.clone();
    let two = Val::new(2);
    for chunk in 0..4 {
        let i = chunk * 4;
        let (x0, x1, x2, x3) = (
            state[i].clone(),
            state[i + 1].clone(),
            state[i + 2].clone(),
            state[i + 3].clone(),
        );
        let t01 = x0.clone() + x1.clone();
        let t23 = x2.clone() + x3.clone();
        let t0123 = t01.clone() + t23.clone();
        let t01123 = t0123.clone() + x1.clone();
        let t01233 = t0123 + x3.clone();
        y[i + 3] = t01233.clone() + x0 * two;
        y[i + 1] = t01123.clone() + x2 * two;
        y[i] = t01123 + t01;
        y[i + 2] = t01233 + t23;
    }
    let sums: [AB::Expr; 4] = core::array::from_fn(|k| {
        let mut sum = y[k].clone();
        for j in (4..NTP05_POSEIDON2_WIDTH).step_by(4) {
            sum = sum + y[j + k].clone();
        }
        sum
    });
    for i in 0..NTP05_POSEIDON2_WIDTH {
        y[i] = y[i].clone() + sums[i % 4].clone();
    }
    y
}

fn internal_linear_expr<AB: AirBuilder<F = Val>>(
    state_in: &[AB::Expr; NTP05_POSEIDON2_WIDTH],
    sbox_zero: AB::Expr,
) -> [AB::Expr; NTP05_POSEIDON2_WIDTH] {
    let mut part_sum = AB::Expr::from(Val::ZERO);
    for value in state_in.iter().skip(1) {
        part_sum = part_sum + value.clone();
    }
    let full_sum = part_sum.clone() + sbox_zero.clone();
    let mut out: [AB::Expr; NTP05_POSEIDON2_WIDTH] =
        core::array::from_fn(|_| AB::Expr::from(Val::ZERO));
    out[0] = part_sum - sbox_zero;
    let diag = internal_v();
    for i in 1..NTP05_POSEIDON2_WIDTH {
        out[i] = full_sum.clone() + state_in[i].clone() * diag[i];
    }
    out
}

fn limb_expr_from_bits<AB: AirBuilder<F = Val>>(
    bits: &[AB::Expr],
    slot: usize,
    limb: usize,
) -> AB::Expr {
    let base = slot * 32 + limb * 8;
    let mut value = AB::Expr::from(Val::ZERO);
    for bit in 0..7 {
        value = value + bits[base + bit].clone() * Val::new(1u32 << bit);
    }
    value + bits[base + 7].clone() * (-Val::new(128))
}

fn assert_all_coordinate_bits<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    bits: &[AB::Expr],
    need: &[AB::Expr; 3],
) {
    for slot in 0..3 {
        let base = slot * 32;
        for bit in 0..32 {
            builder.assert_bool(bits[base + bit].clone());
        }
        let b30 = bits[base + 30].clone();
        let b31 = bits[base + 31].clone();
        builder.assert_zero(b31.clone() * (AB::Expr::ONE - b30.clone()));
        let need_expr = (AB::Expr::ONE - b31) * b30;
        builder.assert_eq(need[slot].clone(), need_expr);
        let mut lower_sum = AB::Expr::from(Val::ZERO);
        for bit in 0..30 {
            lower_sum = lower_sum + bits[base + bit].clone();
        }
        builder.assert_zero(need[slot].clone() * lower_sum);
    }
}

#[derive(Clone)]
struct OpeningAir {
    commitment: [Val; 8],
    header: [Val; NTP05_HEADER_LEN],
    sspj_mask: Option<[u32; 32]>,
    linear_payload: Option<[u32; 4]>,
    linear_matrix: Option<[[u32; 64]; 4]>,
}

impl OpeningAir {
    fn new(commitment: Commitment, context: &Ntp05Context) -> Self {
        Self {
            commitment: core::array::from_fn(|i| Val::new(commitment[i])),
            header: ntp05_header(context),
            sspj_mask: None,
            linear_payload: None,
            linear_matrix: None,
        }
    }

    fn new_with_sspj_mask(
        commitment: Commitment,
        context: &Ntp05Context,
        sspj_mask: [u32; 32],
    ) -> Self {
        Self {
            commitment: core::array::from_fn(|i| Val::new(commitment[i])),
            header: ntp05_header(context),
            sspj_mask: Some(sspj_mask),
            linear_payload: None,
            linear_matrix: None,
        }
    }

    fn new_with_mask_and_linear(
        commitment: Commitment,
        context: &Ntp05Context,
        sspj_mask: Option<[u32; 32]>,
        linear_payload: [u32; 4],
        linear_matrix: [[u32; 64]; 4],
    ) -> Self {
        Self {
            commitment: core::array::from_fn(|i| Val::new(commitment[i])),
            header: ntp05_header(context),
            sspj_mask,
            linear_payload: Some(linear_payload),
            linear_matrix: Some(linear_matrix),
        }
    }
}

impl BaseAir<Val> for OpeningAir {
    fn width(&self) -> usize {
        OPENING_TRACE_WIDTH + if self.linear_payload.is_some() { 4 } else { 0 }
    }

    fn num_periodic_columns(&self) -> usize {
        OPENING_PERIODIC_COLUMNS
            + if self.sspj_mask.is_some() { 32 } else { 0 }
            + if self.linear_payload.is_some() { 12 } else { 0 }
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        let mut columns = vec![vec![Val::ZERO; OPENING_TRACE_HEIGHT]; self.num_periodic_columns()];
        for row in 0..OPENING_TRACE_HEIGHT {
            let block = row / OPENING_BLOCK_ROWS;
            let round = row % OPENING_BLOCK_ROWS;
            if block < OPENING_ACTIVE_BLOCKS {
                if round == 0 {
                    columns[SEL_INIT_LINEAR][row] = Val::ONE;
                } else if round <= OPENING_ROUNDS {
                    columns[SEL_ROUND_BASE + round - 1][row] = Val::ONE;
                } else if round != OPENING_BLOCK_ROWS - 1 {
                    columns[SEL_IDLE][row] = Val::ONE;
                }
            } else if round != OPENING_BLOCK_ROWS - 1 {
                columns[SEL_IDLE][row] = Val::ONE;
            }
            if round == OPENING_BLOCK_ROWS - 1 {
                columns[SEL_BLOCK_END][row] = Val::ONE;
            }
            if round == 0 {
                match block {
                    0 => columns[SEL_BLOCK0_START][row] = Val::ONE,
                    1 => columns[SEL_BLOCK1_START][row] = Val::ONE,
                    2 => columns[SEL_BLOCK2_START][row] = Val::ONE,
                    3 => columns[SEL_BLOCK3_START][row] = Val::ONE,
                    4..=24 => columns[SEL_COORD_START][row] = Val::ONE,
                    _ => columns[SEL_PAD_START][row] = Val::ONE,
                }
            }
        }
        if self.sspj_mask.is_some() {
            // One selector per fixed coordinate 32..63 at its absorption block's start row.
            for k in 0..32usize {
                let coordinate = 32 + k;
                let block = 4 + (coordinate - 1) / 3;
                let row = block * OPENING_BLOCK_ROWS;
                columns[OPENING_PERIODIC_COLUMNS + k][row] = Val::ONE;
            }
        }
        if self.linear_payload.is_some() {
            let coeffs = self
                .linear_matrix
                .expect("linear matrix must accompany linear payload");
            let coef_base = OPENING_PERIODIC_COLUMNS + if self.sspj_mask.is_some() { 32 } else { 0 };
            for j in 0..4usize {
                for slot in 0..3usize {
                    let col = coef_base + j * 3 + slot;
                    if slot == 0 {
                        columns[col][3 * OPENING_BLOCK_ROWS] = Val::new(coeffs[j][0]);
                    }
                    for block in 4..=24usize {
                        let coord = 1 + (block - 4) * 3 + slot;
                        columns[col][block * OPENING_BLOCK_ROWS] = Val::new(coeffs[j][coord]);
                    }
                }
            }
        }
        Cow::Owned(columns)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for OpeningAir {
    fn eval(&self, builder: &mut AB) {
        let periodic = builder.periodic_values();
        let all_periodic: Vec<AB::Expr> = periodic.iter().map(|v| (*v).into()).collect();
        let p: [AB::Expr; OPENING_PERIODIC_COLUMNS] =
            core::array::from_fn(|i| all_periodic[i].clone());

        let (x, s1, s2, s3, s4, absorb, bits, need, next_x, next_absorb, acc_cur, acc_next) = {
            let main = builder.main();
            let current = main.current_slice();
            let next = main.next_slice();
            let (acc_cur, acc_next) = if self.linear_payload.is_some() {
                (
                    core::array::from_fn::<AB::Expr, 4, _>(|j| current[COL_ACC + j].into()),
                    core::array::from_fn::<AB::Expr, 4, _>(|j| next[COL_ACC + j].into()),
                )
            } else {
                (
                    core::array::from_fn::<AB::Expr, 4, _>(|_| AB::Expr::from(Val::ZERO)),
                    core::array::from_fn::<AB::Expr, 4, _>(|_| AB::Expr::from(Val::ZERO)),
                )
            };
            (
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    current[COL_STATE_IN + i].into()
                }),
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    current[COL_SBOX1 + i].into()
                }),
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    current[COL_SBOX2 + i].into()
                }),
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    current[COL_SBOX3 + i].into()
                }),
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    current[COL_SBOX4 + i].into()
                }),
                core::array::from_fn::<AB::Expr, 15, _>(|i| current[COL_ABSORB + i].into()),
                core::array::from_fn::<AB::Expr, 96, _>(|i| current[COL_BITS + i].into()),
                core::array::from_fn::<AB::Expr, 3, _>(|i| current[COL_NEED + i].into()),
                core::array::from_fn::<AB::Expr, NTP05_POSEIDON2_WIDTH, _>(|i| {
                    next[COL_STATE_IN + i].into()
                }),
                core::array::from_fn::<AB::Expr, 15, _>(|i| next[COL_ABSORB + i].into()),
                acc_cur,
                acc_next,
            )
        };
        let zero = AB::Expr::from(Val::ZERO);

        // Degree-2 S-box chain: x2 = u^2, x3 = x2*u, x6 = x3^2, x7 = x6*u.
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            let mut rc = zero.clone();
            for round in 0..OPENING_ROUNDS {
                rc = rc + p[SEL_ROUND_BASE + round].clone() * round_rc(round, lane);
            }
            let input = x[lane].clone() + rc;
            builder.assert_eq(s1[lane].clone(), input.clone() * input.clone());
            builder.assert_eq(s2[lane].clone(), s1[lane].clone() * input.clone());
            builder.assert_eq(s3[lane].clone(), s2[lane].clone() * s2[lane].clone());
            builder.assert_eq(s4[lane].clone(), s3[lane].clone() * input);
        }

        // Round output layers gated by the fixed round selector.
        let mut ext_sel = p[SEL_ROUND_BASE + EXTERNAL_POSEIDON_ROUNDS[0]].clone();
        for &round in EXTERNAL_POSEIDON_ROUNDS.iter().skip(1) {
            ext_sel = ext_sel + p[SEL_ROUND_BASE + round].clone();
        }
        let mut int_sel = p[SEL_ROUND_BASE + 4].clone();
        for round in 5..17 {
            int_sel = int_sel + p[SEL_ROUND_BASE + round].clone();
        }
        let out_ext = external_linear_expr::<AB>(&s4);
        let out_int = internal_linear_expr::<AB>(&x, s4[0].clone());
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            builder
                .when(ext_sel.clone())
                .assert_eq(out_ext[lane].clone(), next_x[lane].clone());
            builder
                .when(int_sel.clone())
                .assert_eq(out_int[lane].clone(), next_x[lane].clone());
        }

        // The initial external linear layer occupies its own row before round 0.
        let pre = external_linear_expr::<AB>(&x);
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            builder
                .when(p[SEL_INIT_LINEAR].clone())
                .assert_eq(pre[lane].clone(), next_x[lane].clone());
        }

        // First absorption block starts from the all-zero state.
        {
            let mut first = builder.when_first_row();
            for lane in 0..15 {
                first.assert_eq(x[lane].clone(), absorb[lane].clone());
            }
            first.assert_eq(x[15].clone(), zero.clone());
        }
        // Inter-row state chaining and sponge absorption.
        {
            let mut transition = builder.when_transition();
            let block_end = p[SEL_BLOCK_END].clone();
            let idle = p[SEL_IDLE].clone();
            for lane in 0..15 {
                let absorb_diff =
                    next_x[lane].clone() - x[lane].clone() - next_absorb[lane].clone();
                transition.assert_zero(block_end.clone() * absorb_diff);
            }
            let capacity_diff = next_x[15].clone() - x[15].clone();
            transition.assert_zero(block_end * capacity_diff);
            for lane in 0..NTP05_POSEIDON2_WIDTH {
                let idle_diff = next_x[lane].clone() - x[lane].clone();
                transition.assert_zero(idle.clone() * idle_diff);
            }
        }

        // Absorption contents for fixed header and coordinate limbs.
        {
            let mut start = builder.when(p[SEL_BLOCK0_START].clone());
            for lane in 0..15 {
                start.assert_eq(absorb[lane].clone(), AB::Expr::from(self.header[lane]));
            }
        }
        {
            let mut start = builder.when(p[SEL_BLOCK1_START].clone());
            for lane in 0..15 {
                start.assert_eq(
                    absorb[lane].clone(),
                    AB::Expr::from(self.header[15 + lane]),
                );
            }
        }
        {
            let mut start = builder.when(p[SEL_BLOCK2_START].clone());
            for lane in 0..15 {
                start.assert_eq(
                    absorb[lane].clone(),
                    AB::Expr::from(self.header[30 + lane]),
                );
            }
        }
        {
            let mut start = builder.when(p[SEL_BLOCK3_START].clone());
            for limb in 0..4 {
                start.assert_eq(
                    absorb[limb].clone(),
                    limb_expr_from_bits::<AB>(&bits, 0, limb),
                );
            }
            for lane in 4..14 {
                start.assert_eq(absorb[lane].clone(), zero.clone());
            }
            start.assert_eq(absorb[14].clone(), AB::Expr::from(self.header[45]));
        }
        {
            let mut start = builder.when(p[SEL_COORD_START].clone());
            for slot in 0..3 {
                for limb in 0..4 {
                    start.assert_eq(
                        absorb[4 * slot + limb].clone(),
                        limb_expr_from_bits::<AB>(&bits, slot, limb),
                    );
                }
            }
            for lane in 12..15 {
                start.assert_eq(absorb[lane].clone(), zero.clone());
            }
        }
        {
            let mut start = builder.when(p[SEL_PAD_START].clone());
            for lane in 0..15 {
                start.assert_eq(absorb[lane].clone(), zero.clone());
            }
        }

        // Bit canonicality constraints apply on every row; unused bit rows are all zero.
        assert_all_coordinate_bits::<AB>(builder, &bits, &need);

        // Optional SSPJ mask: fixed public words for coordinates 32..63 (v0.6 statement).
        if let Some(mask) = self.sspj_mask {
            for k in 0..32usize {
                let coordinate = 32 + k;
                let slot = (coordinate - 1) % 3;
                let selector = all_periodic[OPENING_PERIODIC_COLUMNS + k].clone();
                let limbs = coordinate_limbs(mask[k]);
                for limb in 0..4usize {
                    let expr = limb_expr_from_bits::<AB>(&bits, slot, limb);
                    builder
                        .when(selector.clone())
                        .assert_eq(expr, AB::Expr::from(limb_field(limbs[limb])));
                }
            }
        }

        // Optional linear-payload binding: accumulate public projections of all 64 signed
        // coordinate words across coordinate absorption blocks and match the public payload.
        if let Some(payload) = self.linear_payload {
            let coef_base = OPENING_PERIODIC_COLUMNS + if self.sspj_mask.is_some() { 32 } else { 0 };
            let p_mod = BABYBEAR_PRIME as u64;
            let pow2 = |bit: usize| -> Val {
                let v = (1u64 << bit) % p_mod;
                Val::new(v as u32)
            };
            let slot_word = |slot: usize| -> AB::Expr {
                let mut value = AB::Expr::from(Val::ZERO);
                for bit in 0..32usize {
                    value = value + bits[slot * 32 + bit].clone() * pow2(bit);
                }
                // Two's-complement signed i32 value: subtract 2^32 when the sign bit is set.
                value - bits[slot * 32 + 31].clone() * pow2(32)
            };
            for j in 0..4usize {
                let mut first = builder.when_first_row();
                first.assert_zero(acc_cur[j].clone());
                let mut delta = AB::Expr::from(Val::ZERO);
                for slot in 0..3usize {
                    let coef = all_periodic[coef_base + j * 3 + slot].clone();
                    delta = delta + coef * slot_word(slot);
                }
                {
                    let mut transition = builder.when_transition();
                    transition.assert_zero(
                        acc_next[j].clone() - acc_cur[j].clone() - delta,
                    );
                }
                let mut last = builder.when_last_row();
                last.assert_eq(acc_cur[j].clone(), AB::Expr::from(Val::new(payload[j])));
            }
        }

        {
            let mut last = builder.when_last_row();
            for lane in 0..8 {
                last.assert_eq(x[lane].clone(), AB::Expr::from(self.commitment[lane]));
            }
        }
    }
}

fn signed_word_contribution(coeff: u32, word: u32) -> u64 {
    let signed = word as i32 as i64;
    let p = BABYBEAR_PRIME as i64;
    let prod = ((coeff as i64 % p) * (signed % p)) % p;
    ((prod + p) as u64) % BABYBEAR_PRIME as u64
}

fn fill_word_bits_stride(trace: &mut [Val], row: usize, stride: usize, slot: usize, word: u32) {
    let base = row * stride + COL_BITS + slot * 32;
    for bit in 0..32 {
        if ((word >> bit) & 1) == 1 {
            trace[base + bit] = Val::ONE;
        }
    }
    let b30 = (word >> 30) & 1;
    let b31 = (word >> 31) & 1;
    if b30 == 1 && b31 == 0 {
        trace[row * stride + COL_NEED + slot] = Val::ONE;
    }
}


/// Build the 1024-row trace for an opening proof from canonical coordinate words.
pub fn opening_trace(
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
) -> RowMajorMatrix<Val> {
    opening_trace_ext(words, context, None, None)
}

/// Build a trace, optionally appending 4 accumulator columns for the v0.7 linear statement.
fn opening_trace_ext(
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
    linear_payload: Option<[u32; 4]>,
    linear_matrix: Option<[[u32; 64]; 4]>,
) -> RowMajorMatrix<Val> {
    let stride = if linear_payload.is_some() {
        OPENING_TRACE_WIDTH + 4
    } else {
        OPENING_TRACE_WIDTH
    };
    let blocks = ntp05_absorb_blocks(words, context);
    let mut trace = vec![Val::ZERO; OPENING_TRACE_HEIGHT * stride];

    for block in 0..OPENING_ACTIVE_BLOCKS {
        let row = block * OPENING_BLOCK_ROWS;
        for lane in 0..15 {
            trace[row * stride + COL_ABSORB + lane] = blocks[block][lane];
        }
        if block == 3 {
            fill_word_bits_stride(&mut trace, row, stride, 0, words[0]);
        } else if block >= 4 {
            for slot in 0..3 {
                let coordinate = 1 + (block - 4) * 3 + slot;
                fill_word_bits_stride(&mut trace, row, stride, slot, words[coordinate]);
            }
        }
    }

    let mut state = [Val::ZERO; NTP05_POSEIDON2_WIDTH];
    for block in 0..OPENING_ACTIVE_BLOCKS {
        for lane in 0..15 {
            state[lane] += blocks[block][lane];
        }
        let rounds = poseidon2_rounds(state);
        let mut pre = state;
        external_linear(&mut pre);

        let base = block * OPENING_BLOCK_ROWS;
        // Row 0: permutation input (before the initial external linear layer).
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            trace[base * stride + COL_STATE_IN + lane] = state[lane];
        }
        // Row 1: state after the initial external linear layer, entering round 0.
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            trace[(base + 1) * stride + COL_STATE_IN + lane] = pre[lane];
        }
        // Rows 2..=21: inputs of Poseidon rounds 1..=20.
        for round in 1..OPENING_ROUNDS {
            let row = base + 1 + round;
            for lane in 0..NTP05_POSEIDON2_WIDTH {
                trace[row * stride + COL_STATE_IN + lane] =
                    rounds.rounds[round].input[lane];
            }
        }
        state = rounds.output;
        for row_offset in OPENING_ROUNDS + 1..OPENING_BLOCK_ROWS {
            let row = base + row_offset;
            for lane in 0..NTP05_POSEIDON2_WIDTH {
                trace[row * stride + COL_STATE_IN + lane] = state[lane];
            }
        }
    }
    for block in OPENING_ACTIVE_BLOCKS..OPENING_TRACE_BLOCKS {
        let base = block * OPENING_BLOCK_ROWS;
        for row_offset in 0..OPENING_BLOCK_ROWS {
            let row = base + row_offset;
            for lane in 0..NTP05_POSEIDON2_WIDTH {
                trace[row * stride + COL_STATE_IN + lane] = state[lane];
            }
        }
    }

    // Fill the degree-2 S-box chain on every row from the same input expression as the AIR.
    for row in 0..OPENING_TRACE_HEIGHT {
        let block = row / OPENING_BLOCK_ROWS;
        let round = row % OPENING_BLOCK_ROWS;
        let poseidon_round = if block < OPENING_ACTIVE_BLOCKS && (1..=OPENING_ROUNDS).contains(&round)
        {
            Some(round - 1)
        } else {
            None
        };
        for lane in 0..NTP05_POSEIDON2_WIDTH {
            let rc = poseidon_round
                .map(|r| round_rc(r, lane))
                .unwrap_or(Val::ZERO);
            let input = trace[row * stride + COL_STATE_IN + lane] + rc;
            let x2 = input * input;
            let x3 = x2 * input;
            let x6 = x3 * x3;
            let x7 = x6 * input;
            let base = row * stride;
            trace[base + COL_SBOX1 + lane] = x2;
            trace[base + COL_SBOX2 + lane] = x3;
            trace[base + COL_SBOX3 + lane] = x6;
            trace[base + COL_SBOX4 + lane] = x7;
        }
    }
    if let Some(payload) = linear_payload {
        let coeffs = linear_matrix.expect("linear matrix must accompany linear payload");
        // Progressive accumulation: row r holds the sum over coordinate start rows before r.
        let mut start_value: Vec<Option<[u64; 4]>> = vec![None; OPENING_TRACE_HEIGHT];
        start_value[3 * OPENING_BLOCK_ROWS] = {
            let mut v = [0u64; 4];
            for j in 0..4 {
                v[j] = signed_word_contribution(coeffs[j][0], words[0]);
            }
            Some(v)
        };
        for block in 4..=24usize {
            let mut v = [0u64; 4];
            for slot in 0..3 {
                let coord = 1 + (block - 4) * 3 + slot;
                for j in 0..4 {
                    v[j] += signed_word_contribution(coeffs[j][coord], words[coord]);
                }
            }
            start_value[block * OPENING_BLOCK_ROWS] = Some(v);
        }
        let mut acc = [0u64; 4];
        for row in 0..OPENING_TRACE_HEIGHT {
            for j in 0..4 {
                trace[row * stride + COL_ACC + j] = Val::new((acc[j] % BABYBEAR_PRIME as u64) as u32);
            }
            if row == OPENING_TRACE_HEIGHT - 1 {
                break;
            }
            if let Some(add) = start_value[row] {
                for j in 0..4 {
                    acc[j] += add[j];
                }
            }
        }
        let check = core::array::from_fn::<u32, 4, _>(|j| (acc[j] % BABYBEAR_PRIME as u64) as u32);
        debug_assert_eq!(check, payload);
    }
    RowMajorMatrix::new(trace, stride)
}

type OpeningChallenge = BinomialExtensionField<Val, 4>;
type OpeningByteHash = Keccak256Hash;
type OpeningU64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type OpeningFieldHash = SerializingHasher<OpeningU64Hash>;
type OpeningCompress = CompressionFunctionFromHasher<OpeningU64Hash, 2, 4>;
type OpeningValMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    OpeningFieldHash,
    OpeningCompress,
    StdRng,
    2,
    GATE_NUM_RANDOM_CODEWORDS,
    4,
>;
type OpeningChallengeMmcs = ExtensionMmcs<Val, OpeningChallenge, OpeningValMmcs>;
type OpeningDft = p3_dft::Radix2Dit<Val>;
type OpeningPcs =
    HidingFriPcs<Val, OpeningDft, OpeningValMmcs, OpeningChallengeMmcs, StdRng>;
type OpeningChallenger =
    SerializingChallenger32<Val, HashChallenger<u8, OpeningByteHash, 32>>;
type OpeningConfig = StarkConfig<OpeningPcs, OpeningChallenge, OpeningChallenger>;
type OpeningProof = p3_uni_stark::Proof<OpeningConfig>;

fn opening_config_with_rngs(val_rng: StdRng, pcs_rng: StdRng) -> OpeningConfig {
    let u64_hash = OpeningU64Hash::new(KeccakF {});
    let field_hash = OpeningFieldHash::new(u64_hash);
    let compress = OpeningCompress::new(u64_hash);
    let val_mmcs = OpeningValMmcs::new(field_hash, compress, 0, val_rng);
    let challenge_mmcs = OpeningChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 40,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = OpeningPcs::new(
        OpeningDft::default(),
        val_mmcs,
        fri_params,
        GATE_NUM_RANDOM_CODEWORDS,
        pcs_rng,
    );
    OpeningConfig::new(pcs, OpeningChallenger::from_hasher(vec![], OpeningByteHash {}))
}

#[cfg(test)]
fn opening_config_seeded(seed: u64) -> OpeningConfig {
    opening_config_with_rngs(
        StdRng::seed_from_u64(seed),
        StdRng::seed_from_u64(seed.wrapping_add(1)),
    )
}

fn opening_config() -> Result<OpeningConfig, String> {
    let val_rng = rand::make_rng::<StdRng>();
    let pcs_rng = rand::make_rng::<StdRng>();
    Ok(opening_config_with_rngs(val_rng, pcs_rng))
}

fn prove_with_config(
    config: &OpeningConfig,
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
    commitment: Commitment,
) -> Result<Vec<u8>, String> {
    prove_with_config_mask(config, words, context, commitment, None)
}

fn prove_with_config_mask(
    config: &OpeningConfig,
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
    commitment: Commitment,
    sspj_mask: Option<[u32; 32]>,
) -> Result<Vec<u8>, String> {
    prove_with_config_extras(
        config,
        words,
        context,
        commitment,
        sspj_mask,
        None,
        None,
    )
}

fn prove_with_config_extras(
    config: &OpeningConfig,
    words: &[u32; NTP05_COORDS],
    context: &Ntp05Context,
    commitment: Commitment,
    sspj_mask: Option<[u32; 32]>,
    linear_payload: Option<[u32; 4]>,
    linear_matrix: Option<[[u32; 64]; 4]>,
) -> Result<Vec<u8>, String> {
    let air = match (sspj_mask, linear_payload, linear_matrix) {
        (mask, Some(payload), Some(matrix)) => {
            OpeningAir::new_with_mask_and_linear(commitment, context, mask, payload, matrix)
        }
        (_, Some(_), None) => {
            return Err("linear payload requires a linear projection matrix".to_string())
        }
        (Some(mask), None, _) => OpeningAir::new_with_sspj_mask(commitment, context, mask),
        (None, None, _) => OpeningAir::new(commitment, context),
    };
    let trace = opening_trace_ext(words, context, linear_payload, linear_matrix);
    let proof = p3_uni_stark::prove(config, &air, trace, &[])
        .map_err(|error| format!("v0.5 proof generation failed: {error}"))?;
    let binary = bincode::serialize(&proof)
        .map_err(|error| format!("v0.5 proof serialization failed: {error}"))?;
    if binary.len() > MAX_NTP05_DECODED_PROOF_BYTES {
        return Err(format!(
            "decoded v0.5 proof is {} bytes, exceeding the {MAX_NTP05_DECODED_PROOF_BYTES}-byte cap",
            binary.len()
        ));
    }
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(&binary)
        .map_err(|error| format!("v0.5 proof compression failed: {error}"))?;
    let compressed = encoder
        .finish()
        .map_err(|error| format!("v0.5 proof compression failed: {error}"))?;
    let mut bytes = Vec::with_capacity(NTP05_PROOF_BINARY_MAGIC.len() + compressed.len());
    bytes.extend_from_slice(NTP05_PROOF_BINARY_MAGIC);
    bytes.extend_from_slice(&compressed);
    if bytes.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn inflate_bounded(compressed: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = flate2::read::DeflateDecoder::new(compressed);
    let mut decoded = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|error| format!("malformed v0.5 proof encoding: {error}"))?;
        if n == 0 {
            break;
        }
        if decoded.len() + n > MAX_NTP05_DECODED_PROOF_BYTES {
            return Err(format!(
                "decoded v0.5 proof exceeds the {MAX_NTP05_DECODED_PROOF_BYTES}-byte cap"
            ));
        }
        decoded.extend_from_slice(&buf[..n]);
    }
    if decoder.total_in() as usize != compressed.len() {
        return Err("malformed v0.5 proof encoding: trailing compressed bytes".to_string());
    }
    Ok(decoded)
}

fn decode_proof_bytes(proof_bytes: &[u8]) -> Result<OpeningProof, String> {
    if proof_bytes.is_empty() {
        return Err("v0.5 proof is empty".to_string());
    }
    if proof_bytes.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof_bytes.len()
        ));
    }
    if proof_bytes.starts_with(NTP05_PROOF_BINARY_MAGIC) {
        use bincode::Options as _;
        let decoded = inflate_bounded(&proof_bytes[NTP05_PROOF_BINARY_MAGIC.len()..])?;
        return bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(&decoded)
            .map_err(|error| format!("malformed v0.5 proof encoding: {error}"));
    }
    let json = if proof_bytes.starts_with(NTP05_PROOF_WIRE_MAGIC) {
        inflate_bounded(&proof_bytes[NTP05_PROOF_WIRE_MAGIC.len()..])?
    } else {
        // Legacy uncompressed JSON proof blobs from the pre-compression v0.5 draft remain
        // accepted when they fit the wire cap; the encoder now always emits `N5B1`.
        proof_bytes.to_vec()
    };
    serde_json::from_slice(&json)
        .map_err(|error| format!("malformed v0.5 proof encoding: {error}"))
}

fn verify_with_config(
    config: &OpeningConfig,
    commitment: Commitment,
    context: &Ntp05Context,
    proof_bytes: &[u8],
) -> Result<(), String> {
    verify_with_config_mask(config, commitment, context, proof_bytes, None)
}

fn verify_with_config_mask(
    config: &OpeningConfig,
    commitment: Commitment,
    context: &Ntp05Context,
    proof_bytes: &[u8],
    sspj_mask: Option<[u32; 32]>,
) -> Result<(), String> {
    verify_with_config_extras(
        config,
        commitment,
        context,
        proof_bytes,
        sspj_mask,
        None,
        None,
    )
}

fn verify_with_config_extras(
    config: &OpeningConfig,
    commitment: Commitment,
    context: &Ntp05Context,
    proof_bytes: &[u8],
    sspj_mask: Option<[u32; 32]>,
    linear_payload: Option<[u32; 4]>,
    linear_matrix: Option<[[u32; 64]; 4]>,
) -> Result<(), String> {
    let proof = decode_proof_bytes(proof_bytes)?;
    let air = match (sspj_mask, linear_payload, linear_matrix) {
        (mask, Some(payload), Some(matrix)) => {
            OpeningAir::new_with_mask_and_linear(commitment, context, mask, payload, matrix)
        }
        (_, Some(_), None) => {
            return Err("linear payload requires a linear projection matrix".to_string())
        }
        (Some(mask), None, _) => OpeningAir::new_with_sspj_mask(commitment, context, mask),
        (None, None, _) => OpeningAir::new(commitment, context),
    };
    verify(config, &air, &proof, &[])
        .map_err(|error| format!("v0.5 proof verification failed: {error}"))
}

/// Serialized proof that a hidden canonical 64-coordinate vector opens a commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ntp05Proof(Vec<u8>);

impl Ntp05Proof {
    /// Proof bytes, capped by [`MAX_NTP05_PROOF_BYTES`].
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Reconstruct from bounded bytes (used by the frame decoder after length checks).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("v0.5 proof is empty".to_string());
        }
        if bytes.len() > MAX_NTP05_PROOF_BYTES {
            return Err(format!(
                "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
                bytes.len()
            ));
        }
        Ok(Self(bytes))
    }
}

/// Prove knowledge of the canonical vector opening `commitment` in `context`.
pub fn prove_opening(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
) -> Result<(Commitment, Ntp05Proof), String> {
    let words = canonical_words(vector)?;
    let commitment = ntp05_commitment(vector, context)?;
    let config = opening_config()?;
    let bytes = prove_with_config(&config, &words, context, commitment)?;
    Ok((commitment, Ntp05Proof(bytes)))
}

/// Verify an opening proof against the public commitment and frame context.
pub fn verify_opening(
    commitment: &Commitment,
    context: &Ntp05Context,
    proof: &Ntp05Proof,
) -> Result<(), String> {
    if proof.0.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof.0.len()
        ));
    }
    let config = opening_config()?;
    verify_with_config(&config, *commitment, context, &proof.0)
}

/// Prove knowledge of a canonical opening whose coordinates 32..63 equal `sspj_mask`.
pub(crate) fn prove_opening_with_sspj_mask(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
    sspj_mask: [u32; 32],
) -> Result<(Commitment, Ntp05Proof), String> {
    let words = canonical_words(vector)?;
    for k in 0..32usize {
        if words[32 + k] != sspj_mask[k] {
            return Err(format!(
                "v0.6 coordinate {} does not match the public SSPJ mask",
                32 + k
            ));
        }
    }
    let commitment = ntp05_commitment(vector, context)?;
    let config = opening_config()?;
    let bytes = prove_with_config_mask(&config, &words, context, commitment, Some(sspj_mask))?;
    Ok((commitment, Ntp05Proof(bytes)))
}

/// Verify an opening proof with the additional SSPJ-mask constraints for coordinates 32..63.
pub(crate) fn verify_opening_with_sspj_mask(
    commitment: &Commitment,
    context: &Ntp05Context,
    proof: &Ntp05Proof,
    sspj_mask: [u32; 32],
) -> Result<(), String> {
    if proof.0.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof.0.len()
        ));
    }
    let config = opening_config()?;
    verify_with_config_mask(&config, *commitment, context, &proof.0, Some(sspj_mask))
}

/// Prove opening + fixed SSPJ mask + a public linear payload relation (v0.7 statement).
pub(crate) fn prove_opening_with_mask_and_linear(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
    sspj_mask: [u32; 32],
    linear_payload: [u32; 4],
) -> Result<(Commitment, Ntp05Proof), String> {
    let words = canonical_words(vector)?;
    for k in 0..32usize {
        if words[32 + k] != sspj_mask[k] {
            return Err(format!("v0.7 coordinate {} does not match the SSPJ mask", 32 + k));
        }
    }
    if linear_payload.iter().any(|w| *w >= BABYBEAR_PRIME) {
        return Err("v0.7 linear payload contains a non-canonical BabyBear word".to_string());
    }
    let commitment = ntp05_commitment(vector, context)?;
    let config = opening_config()?;
    let bytes = prove_with_config_extras(
        &config,
        &words,
        context,
        commitment,
        Some(sspj_mask),
        Some(linear_payload),
        Some(ntp_linear_projection_matrix()),
    )?;
    Ok((commitment, Ntp05Proof(bytes)))
}

/// Verify an opening + SSPJ mask + public linear payload relation (v0.7 statement).
pub(crate) fn verify_opening_with_mask_and_linear(
    commitment: &Commitment,
    context: &Ntp05Context,
    proof: &Ntp05Proof,
    sspj_mask: [u32; 32],
    linear_payload: [u32; 4],
) -> Result<(), String> {
    if linear_payload.iter().any(|w| *w >= BABYBEAR_PRIME) {
        return Err("v0.7 linear payload contains a non-canonical BabyBear word".to_string());
    }
    if proof.0.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof.0.len()
        ));
    }
    let config = opening_config()?;
    verify_with_config_extras(
        &config,
        *commitment,
        context,
        &proof.0,
        Some(sspj_mask),
        Some(linear_payload),
        Some(ntp_linear_projection_matrix()),
    )
}

/// Prove opening + SSPJ mask + a caller-supplied public linear payload/matrix relation.
pub(crate) fn prove_opening_with_mask_and_linear_matrix(
    vector: &[f64; NTP05_COORDS],
    context: &Ntp05Context,
    sspj_mask: [u32; 32],
    linear_payload: [u32; 4],
    linear_matrix: [[u32; 64]; 4],
) -> Result<(Commitment, Ntp05Proof), String> {
    let words = canonical_words(vector)?;
    for k in 0..32usize {
        if words[32 + k] != sspj_mask[k] {
            return Err(format!("coordinate {} does not match the SSPJ mask", 32 + k));
        }
    }
    if linear_payload.iter().any(|w| *w >= BABYBEAR_PRIME) {
        return Err("linear payload contains a non-canonical BabyBear word".to_string());
    }
    let commitment = ntp05_commitment(vector, context)?;
    let config = opening_config()?;
    let bytes = prove_with_config_extras(
        &config,
        &words,
        context,
        commitment,
        Some(sspj_mask),
        Some(linear_payload),
        Some(linear_matrix),
    )?;
    Ok((commitment, Ntp05Proof(bytes)))
}

/// Verify opening + SSPJ mask + caller-supplied public linear payload/matrix relation.
pub(crate) fn verify_opening_with_mask_and_linear_matrix(
    commitment: &Commitment,
    context: &Ntp05Context,
    proof: &Ntp05Proof,
    sspj_mask: [u32; 32],
    linear_payload: [u32; 4],
    linear_matrix: [[u32; 64]; 4],
) -> Result<(), String> {
    if linear_payload.iter().any(|w| *w >= BABYBEAR_PRIME) {
        return Err("linear payload contains a non-canonical BabyBear word".to_string());
    }
    if proof.0.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof.0.len()
        ));
    }
    let config = opening_config()?;
    verify_with_config_extras(
        &config,
        *commitment,
        context,
        &proof.0,
        Some(sspj_mask),
        Some(linear_payload),
        Some(linear_matrix),
    )
}

// ---------------------------------------------------------------------------------------------
// NTP v0.5 wire frame (`0x06`) and session integration (Task 4)
// ---------------------------------------------------------------------------------------------

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_TOPOS_SHEAF,
    NTP2_MAGIC,
};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::ntp_v04::{
    make_nonce, pack_epoch_seq, unpack_epoch_seq, Ntp04Session, SEQ48_MASK,
};

/// Flags carried by a v0.5 frame. `FLAG_SSPJ` is deliberately absent: the v0.5 proof does not
/// claim that SSPJ sanitization was proven.
pub const NTP05_FLAGS: u8 =
    FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;

/// Fixed header bytes before the length-delimited proof:
/// magic(4)+version(1)+flags(1)+session(2)+dims(4)+epoch_seq(8)+basis(8)+commitment(32)+len(4).
pub const NTP05_FRAME_HEADER_LEN: usize = 64;

/// Bytes after the proof: 16-byte encrypted MERA payload + 16-byte Poly1305 tag.
pub const NTP05_TRAILER_LEN: usize = 32;

/// Canonical BabyBear prime, used to reject non-canonical commitment word encodings.
const BABYBEAR_PRIME: u32 = 0x7800_0001;

/// Verified public result of a v0.5 frame; deliberately contains no witness coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct Ntp05UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub context: Ntp05Context,
    pub commitment: Commitment,
    pub bulk_ir_state: [f32; 4],
}

pub(crate) fn parse_commitment(bytes: &[u8]) -> Result<Commitment, String> {
    if bytes.len() != 32 {
        return Err("v0.5 commitment must be 32 bytes".to_string());
    }
    let mut commitment = [0u32; 8];
    for (index, word) in commitment.iter_mut().enumerate() {
        let off = index * 4;
        let value = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        if value >= BABYBEAR_PRIME {
            return Err(format!(
                "v0.5 commitment word {index} is not canonical BabyBear ({value:#x})"
            ));
        }
        *word = value;
    }
    Ok(commitment)
}

/// Public fields returned by an offline v0.5 frame proof verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ntp05PublicFrame {
    pub version: u8,
    pub flags: u8,
    pub context: Ntp05Context,
    pub commitment: Commitment,
    pub proof_len: usize,
}

/// Parses a v0.5 frame's public header and verifies its proof without touching AEAD or replay
/// state. The domain check is bounded before any proof allocation.
pub fn verify_v05_frame_public(frame: &[u8]) -> Result<Ntp05PublicFrame, String> {
    if frame.len() < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN {
        return Err("NTP v0.5 frame too short".to_string());
    }
    if frame[0..4] != NTP2_MAGIC || frame[4] != NTP05_WIRE_VERSION {
        return Err("NTP v0.5 frame header/version mismatch".to_string());
    }
    if frame[5] != NTP05_FLAGS {
        return Err(format!(
            "NTP v0.5 frame flags mismatch: got 0x{:02x}, expected 0x{NTP05_FLAGS:02x}",
            frame[5]
        ));
    }
    let session_id = u16::from_le_bytes([frame[6], frame[7]]);
    let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
    let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
    if (boundary_dim, bulk_ir_dim) != (64, 4) {
        return Err(format!(
            "NTP v0.5 dimension mismatch ({boundary_dim}, {bulk_ir_dim})"
        ));
    }
    let (epoch, seq) = unpack_epoch_seq(u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]));
    if seq == 0 {
        return Err("NTP v0.5 seq=0 is invalid".to_string());
    }
    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let commitment = parse_commitment(&frame[28..60])?;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    if proof_len == 0 {
        return Err("v0.5 proof is empty".to_string());
    }
    if proof_len > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof length {proof_len} exceeds the {MAX_NTP05_PROOF_BYTES}-byte cap"
        ));
    }
    let expected_len = NTP05_FRAME_HEADER_LEN
        .checked_add(proof_len)
        .and_then(|v| v.checked_add(NTP05_TRAILER_LEN))
        .ok_or_else(|| "NTP v0.5 frame length overflow".to_string())?;
    if frame.len() != expected_len {
        return Err("NTP v0.5 frame length mismatch".to_string());
    }
    let proof = Ntp05Proof::from_bytes(
        frame[NTP05_FRAME_HEADER_LEN..NTP05_FRAME_HEADER_LEN + proof_len].to_vec(),
    )?;
    let context = Ntp05Context {
        session_id,
        basis_id,
        epoch,
        seq,
    };
    verify_opening(&commitment, &context, &proof)?;
    Ok(Ntp05PublicFrame {
        version: NTP05_WIRE_VERSION,
        flags: NTP05_FLAGS,
        context,
        commitment,
        proof_len,
    })
}

/// Verify only the public opening proof and framing of a v0.5 frame (no AEAD/replay state).
pub fn verify_v05_frame_proof(frame: &[u8]) -> Result<(), String> {
    verify_v05_frame_public(frame).map(|_| ())
}

fn seal_v05_frame_with_proof(
    session: &mut Ntp04Session,
    vector: &[f64; NTP05_COORDS],
    commitment: Commitment,
    proof_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if session.send_seq >= SEQ48_MASK {
        return Err("NTP v0.5 send_seq exhausted for current epoch; call rotate()".to_string());
    }
    if proof_bytes.is_empty() {
        return Err("v0.5 proof is empty".to_string());
    }
    if proof_bytes.len() > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "v0.5 proof is {} bytes, exceeding the {MAX_NTP05_PROOF_BYTES}-byte cap",
            proof_bytes.len()
        ));
    }
    let next_seq = session.send_seq + 1;
    let epoch_seq = pack_epoch_seq(session.epoch, next_seq)?;
    let (bulk_ir, _) = mera_isometric_compress_16x(vector);
    let mut pt = [0u8; 16];
    for idx in 0..4 {
        let value = bulk_ir.get(idx).copied().unwrap_or(0.0) as f32;
        if !value.is_finite() {
            return Err(format!(
                "v0.5 MERA compression produced non-finite value at {idx}"
            ));
        }
        pt[idx * 4..(idx + 1) * 4].copy_from_slice(&value.to_le_bytes());
    }
    let mut aad = Vec::with_capacity(NTP05_FRAME_HEADER_LEN + proof_bytes.len());
    aad.extend_from_slice(&NTP2_MAGIC);
    aad.push(NTP05_WIRE_VERSION);
    aad.push(NTP05_FLAGS);
    aad.extend_from_slice(&session.session_id.to_le_bytes());
    aad.extend_from_slice(&64_u16.to_le_bytes());
    aad.extend_from_slice(&4_u16.to_le_bytes());
    aad.extend_from_slice(&epoch_seq.to_le_bytes());
    aad.extend_from_slice(&session.basis_id.to_le_bytes());
    for word in commitment {
        aad.extend_from_slice(&word.to_le_bytes());
    }
    aad.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(proof_bytes);
    let nonce = make_nonce(&session.send_keys.nonce_iv, epoch_seq);
    let (ct, tag) = chacha20_poly1305_seal(&session.send_keys.aead_key, &nonce, &aad, &pt);
    session.send_seq = next_seq;
    let mut frame = Vec::with_capacity(aad.len() + NTP05_TRAILER_LEN);
    frame.extend_from_slice(&aad);
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&tag);
    Ok(frame)
}

impl Ntp04Session {
    /// Packs a canonical 64-coordinate vector into a `v0.5` (`0x06`) frame, proving knowledge of
    /// its opening and encrypting the 4-value MERA payload with the session AEAD.
    pub fn pack_v05(&mut self, vector: &[f64; NTP05_COORDS]) -> Result<Vec<u8>, String> {
        if self.send_seq >= SEQ48_MASK {
            return Err("NTP v0.5 send_seq exhausted for current epoch; call rotate()".to_string());
        }
        let next_seq = self.send_seq + 1;
        let _ = pack_epoch_seq(self.epoch, next_seq)?;
        let context = Ntp05Context {
            session_id: self.session_id,
            basis_id: self.basis_id,
            epoch: self.epoch,
            seq: next_seq,
        };
        let (commitment, proof) = prove_opening(vector, &context)?;
        seal_v05_frame_with_proof(self, vector, commitment, proof.as_bytes())
    }

    /// Verifies a `v0.5` (`0x06`) frame: bounded proof parsing, AEAD open, zero-knowledge opening
    /// verification, and only then replay-window mutation.
    pub fn verify_v05(&mut self, frame: &[u8]) -> Result<Ntp05UnpackedFrame, String> {
        if frame.len() < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN {
            return Err(format!(
                "NTP v0.5 frame too short: {} bytes (minimum {})",
                frame.len(),
                NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN
            ));
        }
        if frame[0..4] != NTP2_MAGIC {
            return Err("Invalid NTP magic bytes".to_string());
        }
        let version = frame[4];
        if version != NTP05_WIRE_VERSION {
            return Err(format!("Unsupported NTP v0.5 wire version 0x{version:02x}"));
        }
        let flags = frame[5];
        if (flags & FLAG_RESERVED_MASK) != 0 {
            return Err(format!("NTP v0.5 reserved flag bits non-zero: 0x{flags:02x}"));
        }
        if (flags & FLAG_MERA_16X) == 0 {
            return Err("NTP v0.5 missing required FLAG_MERA_16X (0x04)".to_string());
        }
        if flags != NTP05_FLAGS {
            return Err(format!(
                "NTP v0.5 flags mismatch: got 0x{flags:02x}, expected 0x{NTP05_FLAGS:02x}"
            ));
        }
        let session_id = u16::from_le_bytes([frame[6], frame[7]]);
        if session_id != self.session_id {
            return Err(format!(
                "NTP v0.5 session_id mismatch: got {session_id}, expected {}",
                self.session_id
            ));
        }
        let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
        let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
        if (boundary_dim, bulk_ir_dim) != (64, 4) {
            return Err(format!(
                "NTP v0.5 dimension mismatch ({boundary_dim}, {bulk_ir_dim})"
            ));
        }
        let epoch_seq = u64::from_le_bytes([
            frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
        ]);
        let (epoch, seq) = unpack_epoch_seq(epoch_seq);
        if epoch != self.epoch {
            return Err(format!(
                "NTP v0.5 epoch mismatch: got {epoch}, active {}",
                self.epoch
            ));
        }
        if seq == 0 {
            return Err("NTP v0.5 seq=0 is invalid".to_string());
        }
        let basis_id = u64::from_le_bytes([
            frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
        ]);
        if basis_id != self.basis_id {
            return Err("NTP v0.5 basis_id mismatch".to_string());
        }
        let commitment = parse_commitment(&frame[28..60])?;
        let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
        if proof_len > MAX_NTP05_PROOF_BYTES {
            return Err(format!(
                "v0.5 proof length {proof_len} exceeds the {MAX_NTP05_PROOF_BYTES}-byte cap"
            ));
        }
        let expected_len = NTP05_FRAME_HEADER_LEN
            .checked_add(proof_len)
            .and_then(|v| v.checked_add(NTP05_TRAILER_LEN))
            .ok_or_else(|| "NTP v0.5 frame length overflow".to_string())?;
        if frame.len() != expected_len {
            return Err(format!(
                "NTP v0.5 frame length {} != {expected_len} for proof_len {proof_len}",
                frame.len()
            ));
        }

        let aad_end = NTP05_FRAME_HEADER_LEN + proof_len;
        let aad = &frame[..aad_end];
        let ct = &frame[aad_end..aad_end + 16];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&frame[aad_end + 16..aad_end + 32]);
        let nonce = make_nonce(&self.recv_keys.nonce_iv, epoch_seq);
        let pt = chacha20_poly1305_open(&self.recv_keys.aead_key, &nonce, aad, ct, &tag)?;

        let mut bulk_ir_state = [0.0f32; 4];
        for idx in 0..4 {
            let off = idx * 4;
            let value = f32::from_le_bytes([pt[off], pt[off + 1], pt[off + 2], pt[off + 3]]);
            if !value.is_finite() {
                return Err(format!(
                    "NTP v0.5 decrypted non-finite payload float at index {idx}"
                ));
            }
            bulk_ir_state[idx] = value;
        }

        let proof = Ntp05Proof::from_bytes(frame[NTP05_FRAME_HEADER_LEN..aad_end].to_vec())?;
        let context = Ntp05Context {
            session_id,
            basis_id,
            epoch,
            seq,
        };
        verify_opening(&commitment, &context, &proof)?;

        self.recv_window.check_fresh(seq)?;
        self.recv_window.accept(seq);
        Ok(Ntp05UnpackedFrame {
            version,
            flags,
            context,
            commitment,
            bulk_ir_state,
        })
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_accepts_grid() {
        assert_eq!(canonical_coordinate(0.0), Some(0));
        assert_eq!(canonical_coordinate(NTP05_COORD_UNIT), Some(1));
        assert_eq!(canonical_coordinate(-NTP05_COORD_UNIT), Some((-1i32) as u32));
    }

    #[test]
    fn canonical_encoding_round_trips() {
        for value in [0.0f64, NTP05_COORD_UNIT, -NTP05_COORD_UNIT, 2.0, -2.0, 3.5, -3.5] {
            let word = canonical_coordinate(value).unwrap();
            assert_eq!(coordinate_to_f64(word), value);
        }
    }

    #[test]
    fn canonical_encoding_rejects_off_grid_and_out_of_range() {
        for bad in [
            5.0,
            -5.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            NTP05_COORD_UNIT * 0.5,
            NTP05_COORD_UNIT * 1.5,
        ] {
            assert_eq!(canonical_coordinate(bad), None, "must reject {bad:?}");
        }
    }

    #[test]
    fn limb_decomposition_reconstructs_bytes() {
        for word in [0u32, 1, 0x1234_5678, (1u32 << 31), 0x8000_0000, u32::MAX] {
            let limbs = coordinate_limbs(word);
            let bytes = [limbs[0] as u8, limbs[1] as u8, limbs[2] as u8, limbs[3] as u8];
            assert_eq!(u32::from_le_bytes(bytes), word);
        }
    }

    fn context(session_id: u16, basis_id: u64, epoch: u16, seq: u64) -> Ntp05Context {
        Ntp05Context {
            session_id,
            basis_id,
            epoch,
            seq,
        }
    }

    fn grid(seed: u64) -> [f64; NTP05_COORDS] {
        let mut state = seed;
        let mut vector = [0.0f64; NTP05_COORDS];
        for slot in &mut vector {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let steps = ((state >> 33) % 2001) as i64 - 1000;
            *slot = (steps as f64) * 1024.0 * NTP05_COORD_UNIT;
        }
        vector
    }

    #[test]
    fn commitment_is_deterministic() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 0, 1);
        let vector = grid(7);
        assert_eq!(ntp05_commitment(&vector, &c), ntp05_commitment(&vector, &c));
    }

    #[test]
    fn commitment_binds_every_context_field() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 3, 9);
        let vector = grid(11);
        let base = ntp05_commitment(&vector, &c).unwrap();
        let variants = [
            context(c.session_id ^ 1, c.basis_id, c.epoch, c.seq),
            context(c.session_id, c.basis_id ^ 1, c.epoch, c.seq),
            context(c.session_id, c.basis_id ^ (1u64 << 63), c.epoch, c.seq),
            context(c.session_id, c.basis_id, c.epoch ^ 1, c.seq),
            context(c.session_id, c.basis_id, c.epoch, c.seq ^ 1),
            context(c.session_id, c.basis_id, c.epoch, c.seq ^ (1u64 << 63)),
        ];
        for altered in variants {
            assert_ne!(base, ntp05_commitment(&vector, &altered).unwrap());
        }
    }

    #[test]
    fn commitment_binds_every_coordinate() {
        let c = context(1, 2, 0, 1);
        let vector = grid(17);
        let base = ntp05_commitment(&vector, &c).unwrap();
        for index in 0..NTP05_COORDS {
            let mut altered = vector;
            altered[index] += 1024.0 * NTP05_COORD_UNIT;
            assert_ne!(
                base,
                ntp05_commitment(&altered, &c).unwrap(),
                "coordinate {index}"
            );
        }
    }

    #[test]
    fn commitment_rejects_non_canonical_input() {
        let c = context(1, 2, 0, 1);
        for bad in [f64::NAN, f64::INFINITY, 5.0, NTP05_COORD_UNIT * 0.5] {
            let mut vector = grid(3);
            vector[17] = bad;
            assert!(ntp05_commitment(&vector, &c).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn transcript_matches_commitment_and_has_expected_shape() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 0, 1);
        let vector = grid(7);
        let transcript = sponge_transcript(&vector, &c).unwrap();
        assert_eq!(transcript.commitment, ntp05_commitment(&vector, &c).unwrap());
        assert_eq!(transcript.inputs.len(), NTP05_SPONGE_BLOCKS);
        assert_eq!(transcript.outputs.len(), NTP05_SPONGE_BLOCKS);
    }

    #[test]
    fn rounds_match_native_permutation() {
        let perm = p3_baby_bear::default_babybear_poseidon2_16();
        for seed in 0..4u32 {
            let mut input = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
            for (index, slot) in input.iter_mut().enumerate() {
                *slot = BabyBear::new((seed * 97 + index as u32 * 13) % 1000);
            }
            let native: Vec<u32> = perm
                .permute(input)
                .iter()
                .map(|v| v.as_canonical_u32())
                .collect();
            let mine: Vec<u32> = poseidon2_rounds(input)
                .output
                .iter()
                .map(|v| v.as_canonical_u32())
                .collect();
            assert_eq!(mine, native, "permutation {seed}");
        }
    }

    #[test]
    fn each_round_links_to_the_next() {
        let rounds = poseidon2_rounds([BabyBear::new(11); NTP05_POSEIDON2_WIDTH]);
        assert_eq!(rounds.rounds.len(), NTP05_ROUNDS_PERM);
        let mut state = rounds.input;
        for round in &rounds.rounds {
            let input: Vec<u32> = round.input.iter().map(|v| v.as_canonical_u32()).collect();
            let want: Vec<u32> = state.iter().map(|v| v.as_canonical_u32()).collect();
            assert_eq!(input, want);
            state = round.output;
        }
        let end: Vec<u32> = state.iter().map(|v| v.as_canonical_u32()).collect();
        let out: Vec<u32> = rounds.output.iter().map(|v| v.as_canonical_u32()).collect();
        assert_eq!(end, out);
    }

    #[test]
    fn each_transcript_step_reproduces_the_next_input() {
        let c = context(3, 5, 7, 11);
        let vector = grid(19);
        let transcript = sponge_transcript(&vector, &c).unwrap();
        let blocks = ntp05_absorb_blocks(&canonical_words(&vector).unwrap(), &c);
        let mut state = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
        for (block, chunk) in blocks.iter().enumerate() {
            for (slot, value) in state[..NTP05_POSEIDON2_WIDTH - 1]
                .iter_mut()
                .zip(chunk)
            {
                *slot += *value;
            }
            let got: Vec<u32> = transcript.inputs[block]
                .iter()
                .map(|v| v.as_canonical_u32())
                .collect();
            let want: Vec<u32> = state.iter().map(|v| v.as_canonical_u32()).collect();
            assert_eq!(got, want, "block {block}");
            state = transcript.outputs[block];
        }
    }

    #[test]
    fn opening_air_proves_and_verifies() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 0, 1);
        let vector = grid(7);
        let (commitment, proof) = prove_opening(&vector, &c).expect("public prove");
        assert!(proof.as_bytes().starts_with(NTP05_PROOF_BINARY_MAGIC));
        assert!(proof.as_bytes().len() < MAX_NTP05_PROOF_BYTES * 3 / 4);
        verify_opening(&commitment, &c, &proof).expect("public verify");
        let cfg = opening_config_seeded(7);
        verify_with_config(&cfg, commitment, &c, proof.as_bytes()).expect("verify seeded");

        let mut decoder =
            flate2::read::DeflateDecoder::new(&proof.as_bytes()[NTP05_PROOF_BINARY_MAGIC.len()..]);
        let mut raw_binary = Vec::new();
        decoder.read_to_end(&mut raw_binary).expect("inflate proof");
        let serialized_proof: OpeningProof =
            bincode::deserialize(&raw_binary).expect("decode bincode proof");
        let legacy_json = serde_json::to_vec(&serialized_proof).expect("legacy JSON proof");
        if legacy_json.len() <= MAX_NTP05_PROOF_BYTES {
            verify_with_config(&cfg, commitment, &c, &legacy_json)
                .expect("legacy raw JSON proof remains accepted when within cap");
        } else {
            assert!(verify_with_config(&cfg, commitment, &c, &legacy_json)
                .unwrap_err()
                .contains("cap"));
        }
        let mut legacy_encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        legacy_encoder.write_all(&legacy_json).unwrap();
        let mut legacy_compressed = NTP05_PROOF_WIRE_MAGIC.to_vec();
        legacy_compressed.extend_from_slice(&legacy_encoder.finish().unwrap());
        verify_with_config(&cfg, commitment, &c, &legacy_compressed)
            .expect("legacy N5Z1 proof remains accepted");

        let mut bomb_encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        bomb_encoder
            .write_all(&vec![b'x'; MAX_NTP05_DECODED_PROOF_BYTES + 1])
            .unwrap();
        let mut bomb = NTP05_PROOF_BINARY_MAGIC.to_vec();
        bomb.extend_from_slice(&bomb_encoder.finish().unwrap());
        assert!(verify_with_config(&cfg, commitment, &c, &bomb)
            .unwrap_err()
            .contains("decoded v0.5 proof exceeds"));

        let mut trailing_compressed = proof.as_bytes().to_vec();
        trailing_compressed.push(0);
        assert!(verify_with_config(&cfg, commitment, &c, &trailing_compressed)
            .unwrap_err()
            .contains("trailing compressed bytes"));

        let mut trailing_binary = raw_binary.clone();
        trailing_binary.push(0);
        let mut binary_encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        binary_encoder.write_all(&trailing_binary).unwrap();
        let mut trailing_wire = NTP05_PROOF_BINARY_MAGIC.to_vec();
        trailing_wire.extend_from_slice(&binary_encoder.finish().unwrap());
        assert!(verify_with_config(&cfg, commitment, &c, &trailing_wire).is_err());

        let mut trailing_legacy = legacy_compressed.clone();
        trailing_legacy.push(0);
        assert!(verify_with_config(&cfg, commitment, &c, &trailing_legacy)
            .unwrap_err()
            .contains("trailing compressed bytes"));

        let mut wrong = commitment;
        wrong[0] ^= 1;
        assert!(verify_with_config(&cfg, wrong, &c, proof.as_bytes()).is_err());
        assert!(verify_opening(&wrong, &c, &proof).is_err());

        for altered in [
            context(c.session_id ^ 1, c.basis_id, c.epoch, c.seq),
            context(c.session_id, c.basis_id ^ 1, c.epoch, c.seq),
            context(c.session_id, c.basis_id, c.epoch ^ 1, c.seq),
            context(c.session_id, c.basis_id, c.epoch, c.seq ^ 1),
        ] {
            assert!(verify_opening(&commitment, &altered, &proof).is_err());
        }

        let mut tampered = proof.as_bytes().to_vec();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(verify_with_config(&cfg, commitment, &c, &tampered).is_err());
        assert!(verify_with_config(&cfg, commitment, &c, &proof.as_bytes()[..mid]).is_err());
        assert!(verify_with_config(&cfg, commitment, &c, &[]).is_err());
        assert!(verify_with_config(
            &cfg,
            commitment,
            &c,
            &vec![0u8; MAX_NTP05_PROOF_BYTES + 1]
        )
        .is_err());
        assert!(Ntp05Proof::from_bytes(Vec::new()).is_err());
        assert!(Ntp05Proof::from_bytes(vec![0u8; MAX_NTP05_PROOF_BYTES + 1]).is_err());
        assert!(Ntp05Proof::from_bytes(proof.as_bytes().to_vec()).is_ok());

        // Malformed/truncated/mutated compressed envelopes must never panic or verify.
        let valid = proof.as_bytes();
        for cut in [1usize, 4, 5, 10, valid.len() / 4, valid.len() / 2, valid.len() - 1] {
            assert!(
                verify_with_config(&cfg, commitment, &c, &valid[..cut]).is_err(),
                "truncation at {cut} unexpectedly verified"
            );
        }
        for step in 1..=24usize {
            let mut mutated = valid.to_vec();
            let pos = (step * 7919) % mutated.len();
            mutated[pos] ^= 0x80;
            assert!(
                verify_with_config(&cfg, commitment, &c, &mutated).is_err(),
                "mutation at {pos} unexpectedly verified"
            );
        }
        for raw_garbage in [
            vec![0xFFu8; 64],
            vec![0u8; 8],
            vec![0x80, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
        ] {
            let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&raw_garbage).unwrap();
            let mut wire = NTP05_PROOF_BINARY_MAGIC.to_vec();
            wire.extend_from_slice(&enc.finish().unwrap());
            assert!(verify_with_config(&cfg, commitment, &c, &wire).is_err());
        }
        let mut n5z1_bad = NTP05_PROOF_WIRE_MAGIC.to_vec();
        n5z1_bad.extend_from_slice(b"not-json");
        assert!(verify_with_config(&cfg, commitment, &c, &n5z1_bad).is_err());
        let mut n5b1_empty = NTP05_PROOF_BINARY_MAGIC.to_vec();
        n5b1_empty.extend_from_slice(&[]);
        assert!(verify_with_config(&cfg, commitment, &c, &n5b1_empty).is_err());
    }

    #[test]
    fn v05_conformance_vector_matches_documented_commitment() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 3, 9);
        let mut vector = [0.0f64; NTP05_COORDS];
        for (index, slot) in vector.iter_mut().enumerate() {
            *slot = (index as f64 - 32.0) * 1024.0 * NTP05_COORD_UNIT;
        }
        let commitment = ntp05_commitment(&vector, &c).unwrap();
        let mut bytes = [0u8; 32];
        for (i, word) in commitment.iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            commitment,
            [1850592844, 1475766099, 117874581, 959453231, 1469550341, 1925414000, 906445514, 1491544567]
        );
        assert_eq!(
            hex,
            "4cce4d6e5367f657959f06072f183039058f9757707cc372ca420736f729e758"
        );
        let (proved_commitment, proof) = prove_opening(&vector, &c).expect("conformance prove");
        assert_eq!(proved_commitment, commitment);
        assert!(proof.as_bytes().starts_with(NTP05_PROOF_BINARY_MAGIC));
        assert!(proof.as_bytes().len() < MAX_NTP05_PROOF_BYTES * 3 / 4);
        verify_opening(&commitment, &c, &proof).expect("conformance proof verifies");
    }

    fn frame_sessions() -> (Ntp04Session, Ntp04Session) {
        use crate::ntp_v02::DEFAULT_BASIS_DESCRIPTOR;
        use crate::ntp_v04::Role;
        use crate::x25519::x25519_public_key;
        let c_priv = [0x11u8; 32];
        let s_priv = [0x22u8; 32];
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let c_nonce = [0x33u8; 32];
        let s_nonce = [0x44u8; 32];
        let psk = b"ntp05-frame-test-psk";
        let (cli, _) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let (srv, _) = Ntp04Session::from_handshake(
            Role::Server,
            &s_priv,
            &c_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        (cli, srv)
    }

    #[test]
    fn v05_frame_roundtrip_tamper_replay_and_context_binding() {
        let (mut cli, mut srv) = frame_sessions();
        let vector = grid(23);
        let frame = cli.pack_v05(&vector).expect("pack v0.5");
        assert_eq!(cli.send_seq, 1);
        assert_eq!(frame[4], NTP05_WIRE_VERSION);
        assert!(frame.len() <= NTP05_FRAME_HEADER_LEN + MAX_NTP05_PROOF_BYTES + NTP05_TRAILER_LEN);
        let proof_len =
            u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
        assert_eq!(frame.len(), NTP05_FRAME_HEADER_LEN + proof_len + NTP05_TRAILER_LEN);

        let snapshot = (
            srv.recv_window.highest_seq,
            srv.recv_window.bitmap,
            srv.recv_window.initialized,
            srv.send_seq,
        );
        let mut bad_commitment = frame.clone();
        bad_commitment[28] ^= 1;
        assert!(srv.verify_v05(&bad_commitment).is_err());
        let mut bad_proof = frame.clone();
        bad_proof[NTP05_FRAME_HEADER_LEN] ^= 1;
        assert!(srv.verify_v05(&bad_proof).is_err());
        let mut bad_ct = frame.clone();
        let ct_off = NTP05_FRAME_HEADER_LEN + proof_len;
        bad_ct[ct_off] ^= 1;
        assert!(srv.verify_v05(&bad_ct).is_err());
        let mut oversized_len = frame.clone();
        oversized_len[60..64].copy_from_slice(&((MAX_NTP05_PROOF_BYTES + 1) as u32).to_le_bytes());
        assert!(srv.verify_v05(&oversized_len).is_err());
        assert!(srv.verify_v05(&frame[..frame.len() - 1]).is_err());
        assert!(srv.verify_v05(&frame[..30]).is_err());
        assert!(cli.verify_v05(&frame).is_err());
        // Header/context validation failures all reject before replay mutation.
        let mut bad_magic = frame.clone();
        bad_magic[0] = 0;
        assert!(srv.verify_v05(&bad_magic).is_err());
        let mut bad_version = frame.clone();
        bad_version[4] = 0x05;
        assert!(srv.verify_v05(&bad_version).is_err());
        let mut reserved_flags = frame.clone();
        reserved_flags[5] |= 0x20;
        assert!(srv.verify_v05(&reserved_flags).is_err());
        let mut missing_mera = frame.clone();
        missing_mera[5] &= !FLAG_MERA_16X;
        assert!(srv.verify_v05(&missing_mera).is_err());
        let mut extra_sspj = frame.clone();
        extra_sspj[5] |= crate::ntp2_protocol::FLAG_SSPJ;
        assert!(srv.verify_v05(&extra_sspj).is_err());
        let mut bad_session = frame.clone();
        bad_session[6] ^= 1;
        assert!(srv.verify_v05(&bad_session).is_err());
        let mut bad_dims = frame.clone();
        bad_dims[8..10].copy_from_slice(&63_u16.to_le_bytes());
        assert!(srv.verify_v05(&bad_dims).is_err());
        let mut bad_epoch = frame.clone();
        let epoch_seq = u64::from_le_bytes(frame[12..20].try_into().unwrap());
        bad_epoch[12..20].copy_from_slice(&(epoch_seq ^ (1u64 << 48)).to_le_bytes());
        assert!(srv.verify_v05(&bad_epoch).is_err());
        let mut bad_basis = frame.clone();
        bad_basis[20] ^= 1;
        assert!(srv.verify_v05(&bad_basis).is_err());
        let mut zero_seq = frame.clone();
        zero_seq[12..20].copy_from_slice(&0u64.to_le_bytes());
        assert!(srv.verify_v05(&zero_seq).is_err());
        assert_eq!(
            snapshot,
            (
                srv.recv_window.highest_seq,
                srv.recv_window.bitmap,
                srv.recv_window.initialized,
                srv.send_seq,
            )
        );

        let public = verify_v05_frame_public(&frame).expect("offline public frame proof");
        assert_eq!(public.context.session_id, cli.session_id);
        assert_eq!(public.flags, NTP05_FLAGS);
        assert_eq!(public.proof_len, proof_len);
        let unpacked = srv.verify_v05(&frame).expect("verify v0.5");
        let expected_context = Ntp05Context {
            session_id: cli.session_id,
            basis_id: cli.basis_id,
            epoch: cli.epoch,
            seq: 1,
        };
        assert_eq!(unpacked.version, NTP05_WIRE_VERSION);
        assert_eq!(unpacked.context, expected_context);
        let expected_commitment = ntp05_commitment(&vector, &expected_context).unwrap();
        assert_eq!(unpacked.commitment, expected_commitment);
        let (mera, _) = mera_isometric_compress_16x(&vector);
        for idx in 0..4 {
            assert_eq!(unpacked.bulk_ir_state[idx], mera[idx] as f32);
        }
        let accepted = (
            srv.recv_window.highest_seq,
            srv.recv_window.bitmap,
            srv.recv_window.initialized,
        );
        assert!(srv.verify_v05(&frame).is_err());
        assert_eq!(
            accepted,
            (
                srv.recv_window.highest_seq,
                srv.recv_window.bitmap,
                srv.recv_window.initialized,
            )
        );

        let proof = Ntp05Proof::from_bytes(
            frame[NTP05_FRAME_HEADER_LEN..NTP05_FRAME_HEADER_LEN + proof_len].to_vec(),
        )
        .unwrap();
        verify_opening(&expected_commitment, &expected_context, &proof).unwrap();
        let mut wrong_context = expected_context;
        wrong_context.seq += 1;
        assert!(verify_opening(&expected_commitment, &wrong_context, &proof).is_err());
    }

    #[test]
    fn ntp05_frozen_interop_corpus_cross_language() {
        use crate::ntp2_protocol::{hex_decode, hex_encode};
        use crate::ntp_v04::Role;
        use crate::x25519::x25519_public_key;
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/ntp05_interop");
        let raw = std::fs::read_to_string(root.join("vectors_v1.json")).expect("read v0.5 corpus");
        let json: serde_json::Value = serde_json::from_str(&raw).expect("parse v0.5 corpus");
        let vectors = json["vectors"].as_array().expect("vectors array");
        let mut saw_frame_aead = false;
        for vector in vectors {
            if vector["operation"].as_str() == Some("frame_aead") {
                saw_frame_aead = true;
                let hs = &vector["handshake"];
                let c_priv_v: [u8; 32] = hex_decode(hs["client_priv_hex"].as_str().unwrap())
                    .unwrap().try_into().unwrap();
                let s_priv_v: [u8; 32] = hex_decode(hs["server_priv_hex"].as_str().unwrap())
                    .unwrap().try_into().unwrap();
                let c_nonce_v: [u8; 32] = hex_decode(hs["client_nonce_hex"].as_str().unwrap())
                    .unwrap().try_into().unwrap();
                let s_nonce_v: [u8; 32] = hex_decode(hs["server_nonce_hex"].as_str().unwrap())
                    .unwrap().try_into().unwrap();
                let psk = hs["psk"].as_str().unwrap().as_bytes();
                let basis = hex_decode(hs["basis_descriptor_hex"].as_str().unwrap()).unwrap();
                let proof = hex_decode(hs["proof_hex"].as_str().unwrap()).unwrap();
                let vec_json = vector["vector"].as_array().unwrap();
                let mut coords = [0.0f64; NTP05_COORDS];
                for (slot, value) in coords.iter_mut().zip(vec_json) {
                    *slot = value.as_f64().unwrap();
                }
                let c_pub = x25519_public_key(&c_priv_v);
                let s_pub = x25519_public_key(&s_priv_v);
                let (mut cli, _) = Ntp04Session::from_handshake(
                    Role::Client, &c_priv_v, &s_pub, &c_nonce_v, &s_nonce_v, &basis, psk,
                )
                .unwrap();
                let context = Ntp05Context {
                    session_id: cli.session_id,
                    basis_id: cli.basis_id,
                    epoch: cli.epoch,
                    seq: 1,
                };
                let commitment = ntp05_commitment(&coords, &context).unwrap();
                let frame = seal_v05_frame_with_proof(&mut cli, &coords, commitment, &proof).unwrap();
                assert_eq!(
                    hex_encode(&frame),
                    vector["expect"]["frame_hex"].as_str().unwrap(),
                    "Python/Rust v0.5 AEAD frame mismatch"
                );
                let _ = c_pub;
                let _ = s_priv_v;
            }
        }
        assert!(saw_frame_aead, "missing frame_aead vector");

        let mut saw_commitment = 0usize;
        for vector in vectors {
            if vector["operation"].as_str() == Some("commitment") {
                saw_commitment += 1;
                let ctx = &vector["context"];
                let context = Ntp05Context {
                    session_id: ctx["session_id"].as_u64().unwrap() as u16,
                    basis_id: ctx["basis_id"].as_u64().unwrap(),
                    epoch: ctx["epoch"].as_u64().unwrap() as u16,
                    seq: ctx["seq"].as_u64().unwrap(),
                };
                let mut coords = [0.0f64; NTP05_COORDS];
                for (slot, value) in coords.iter_mut().zip(vector["vector"].as_array().unwrap()) {
                    *slot = value.as_f64().unwrap();
                }
                let commitment = ntp05_commitment(&coords, &context).unwrap();
                let expected_words: Vec<u32> = vector["expect"]["words"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u32)
                    .collect();
                assert_eq!(commitment.to_vec(), expected_words, "{}", vector["id"]);
                let mut bytes = [0u8; 32];
                for (i, word) in commitment.iter().enumerate() {
                    bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
                assert_eq!(hex_encode(&bytes), vector["expect"]["commitment_hex"].as_str().unwrap());
            }
        }
        assert!(saw_commitment >= 3);

        let proof_vectors = json["proof_vectors"].as_array().expect("proof_vectors array");
        let pv = &proof_vectors[0];
        let ctx = &pv["context"];
        let context = Ntp05Context {
            session_id: ctx["session_id"].as_u64().unwrap() as u16,
            basis_id: ctx["basis_id"].as_u64().unwrap(),
            epoch: ctx["epoch"].as_u64().unwrap() as u16,
            seq: ctx["seq"].as_u64().unwrap(),
        };
        let mut coords = [0.0f64; NTP05_COORDS];
        for (slot, value) in coords.iter_mut().zip(pv["vector"].as_array().unwrap()) {
            *slot = value.as_f64().unwrap();
        }
        let (commitment, proof) = prove_opening(&coords, &context).expect("frozen vector prove");
        let expected_words: Vec<u32> = pv["expect"]["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(commitment.to_vec(), expected_words);
        verify_opening(&commitment, &context, &proof).expect("frozen vector proof verifies");
    }


    #[test]
    fn opening_config_is_hiding_and_zk() {
        use p3_commit::UnivariateStarkPcs;
        use p3_field::BasedVectorSpace;
        use p3_uni_stark::StarkGenericConfig;

        let cfg = opening_config_seeded(11);
        assert!(
            <OpeningPcs as UnivariateStarkPcs<OpeningChallenge, OpeningChallenger>>::ZK,
            "HidingFriPcs must report ZK"
        );
        assert_eq!(cfg.is_zk(), 1, "STARK config must select the ZK path");
        assert!(
            GATE_NUM_RANDOM_CODEWORDS
                >= <OpeningChallenge as BasedVectorSpace<Val>>::DIMENSION,
            "random codewords must mask extension-field batching"
        );
        let air = OpeningAir::new([0u32; 8], &context(1, 2, 3, 4));
        assert_eq!(air.width(), OPENING_TRACE_WIDTH);
        assert_eq!(air.preprocessed_width(), 0);
        assert_eq!(air.periodic_columns().len(), OPENING_PERIODIC_COLUMNS);
    }

    #[test]
    fn decoders_reject_random_bytes_without_panic_or_state_change() {
        let (mut _cli, mut srv) = frame_sessions();
        let mut state = 0x2026_1230_CAFE_BEEF_u64;
        let mut next_byte = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };
        for len in [0usize, 1, 4, 60, 64, 95, 96, 97, 128, 256, 512] {
            for _ in 0..12 {
                let bytes: Vec<u8> = (0..len).map(|_| next_byte()).collect();
                assert!(srv.verify_v05(&bytes).is_err(), "random frame len {len} accepted");
            }
        }
        assert!(!srv.recv_window.initialized);
        assert_eq!(srv.recv_window.highest_seq, 0);
        assert_eq!(srv.recv_window.bitmap, 0);

        let cfg = opening_config_seeded(3);
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 0, 1);
        let commitment = [0u32; 8];
        for len in [0usize, 1, 4, 5, 16, 64, 256, 1024] {
            for _ in 0..8 {
                let bytes: Vec<u8> = (0..len).map(|_| next_byte()).collect();
                assert!(verify_with_config(&cfg, commitment, &c, &bytes).is_err());
            }
        }
        let mut fake_magic = NTP05_PROOF_BINARY_MAGIC.to_vec();
        fake_magic.extend((0..64).map(|_| next_byte()));
        assert!(verify_with_config(&cfg, commitment, &c, &fake_magic).is_err());
    }


    #[test]
    fn header_uses_five_limbs_for_full_u64_context() {
        let c = context(0xFFFF, u64::MAX, 0xFFFF, u64::MAX);
        let header = ntp05_header(&c);
        assert_eq!(header.len(), NTP05_HEADER_LEN);
        assert_eq!(header.len(), 46);
        // domain is [0] + 27 bytes; session limbs at 28..32, basis 32..37,
        // epoch 37..41, seq 41..46.
        assert_eq!(
            header[32..37],
            [BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x000F)]
        );
        assert_eq!(
            header[41..46],
            [BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x7FFF), BabyBear::new(0x000F)]
        );
    }

}
