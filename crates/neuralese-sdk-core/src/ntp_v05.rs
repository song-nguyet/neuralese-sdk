//! NTP v0.5 proof backend gate and measured cost (Task 1 and Task 6 input).
//!
//! Backend decision: Plonky3 `0.8.0` (crates.io), dual-licensed MIT OR Apache-2.0, used only
//! through its univariate STARK (`p3-uni-stark`, `p3-air`), hiding FRI PCS
//! (`p3-fri::HidingFriPcs`), and hiding Merkle commitments (`p3-merkle-tree::MerkleTreeHidingMmcs`).
//! Plonky3 `0.9.0-rc.2` is a release candidate and is not used.
//!
//! Rejected backends:
//! - Winterfell: its README states current proofs are succinct but *not* perfect zero-knowledge.
//! - OpenZKP / `zkp-stark`: README states no perfect zero-knowledge.
//! - RISC Zero zkVM: audited production path, but a zkVM toolchain rather than a library
//!   circuit for our 64-coordinate relation, and its security docs stop short of a
//!   mathematical zero-knowledge argument.
//!
//! Security scope for this gate only: the adapter is configured with a hiding PCS
//! (`HidingFriPcs::ZK == true`) and hiding Merkle commitments, and a public input that does not
//! match the proved claim is rejected by the verifier. The concrete 64-coordinate commitment
//! relation is tested in later tasks.
//!
//! Platform note: measured on `aarch64-linux-android` (Termux, Rust 1.100). The minimal gate
//! circuit (2 columns × 256 rows, 32 queries, 10-bit query grinding, 4 random codewords) takes
//! ~2.7 s to prove, ~0.26 s to verify, and serializes to ~131.7 kB as JSON (`serde_json`, field
//! values as decimals). Plonky3 0.8.0 crates are `edition = "2024"`; our crate stays on 2021.
//! Versions are pinned in `Cargo.toml`, so a future `0.9` promotion is a deliberate change.
//!
//! Integration note: Plonky3's `prove` runs `check_constraints` in debug builds. That check is
//! a *prover-side* self-check (an honest prover with a bad witness panics) and is not the
//! verifier's soundness check. Verifier rejection is exercised here by verifying a proof against
//! a different public claim, in both debug and release builds.

/// Minimum number of random codewords required to mask an extension-field
/// (`BinomialExtensionField<BabyBear, 4>`) batching challenge in Plonky3 0.8.0
/// (`HidingFriPcs::check_hiding_budget`).
pub const GATE_NUM_RANDOM_CODEWORDS: usize = 4;

/// Upper bound on an NTP v0.5 proof carried on the wire (length-prefixed), enforced before any
/// decode/allocation. The measured minimal JSON proof is ~131.7 kB; 256 KiB leaves headroom for
/// the 64-coordinate relation while bounding a hostile peer's memory use.
pub const MAX_NTP05_PROOF_BYTES: usize = 256 * 1024;

#[cfg(test)]
mod tests {
    use p3_air::{AirBuilder, BaseAir, WindowAccess};
    use p3_baby_bear::BabyBear;
    use p3_challenger::{HashChallenger, SerializingChallenger32};
    use p3_commit::{ExtensionMmcs, UnivariateStarkPcs};
    use p3_field::extension::BinomialExtensionField;
    use p3_fri::{FriParameters, HidingFriPcs};
    use p3_keccak::{Keccak256Hash, KeccakF};
    use p3_matrix::dense::RowMajorMatrix;
    use p3_merkle_tree::MerkleTreeHidingMmcs;
    use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
    use p3_uni_stark::{verify, StarkConfig, StarkGenericConfig};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::{GATE_NUM_RANDOM_CODEWORDS as GATE, MAX_NTP05_PROOF_BYTES};

    type Val = BabyBear;
    type Challenge = BinomialExtensionField<Val, 4>;
    type ByteHash = Keccak256Hash;
    type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
    type FieldHash = SerializingHasher<U64Hash>;
    type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
    type ValMmcs = MerkleTreeHidingMmcs<
        [Val; p3_keccak::VECTOR_LEN],
        [u64; p3_keccak::VECTOR_LEN],
        FieldHash,
        MyCompress,
        StdRng,
        2,
        GATE,
        4,
    >;
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    type Dft = p3_dft::Radix2Dit<Val>;
    type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
    type Config = StarkConfig<Pcs, Challenge, Challenger>;

    /// The gate relation: the trace's two columns are hidden limbs, and the public claim is
    /// their field sum. Later tasks replace this with the real 64-coordinate commitment opening;
    /// the relation chosen here is the smallest one that still binds hidden trace data to a
    /// public input.
    struct SumAir {
        expected: Val,
    }

    impl BaseAir<Val> for SumAir {
        fn width(&self) -> usize {
            2
        }
    }

    impl<AB: AirBuilder<F = Val>> p3_air::Air<AB> for SumAir {
        fn eval(&self, builder: &mut AB) {
            let window = builder.main();
            let a = window.current_slice()[0];
            let b = window.current_slice()[1];
            builder.assert_eq(a + b, AB::Expr::from(self.expected));
        }
    }

    fn config(seed: u64) -> Config {
        let u64_hash = U64Hash::new(KeccakF {});
        let field_hash = FieldHash::new(u64_hash.clone());
        let compress = MyCompress::new(u64_hash);
        let val_mmcs = ValMmcs::new(field_hash, compress, 0, StdRng::seed_from_u64(seed));
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let fri_params = FriParameters {
            log_blowup: 2,
            log_final_poly_len: 0,
            max_log_arity: 1,
            num_queries: 32,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 10,
            mmcs: challenge_mmcs,
        };
        let pcs = Pcs::new(
            Dft::default(),
            val_mmcs,
            fri_params,
            GATE,
            StdRng::seed_from_u64(seed + 1),
        );
        Config::new(pcs, Challenger::from_hasher(vec![], ByteHash {}))
    }

    /// Trace height 256 is above the hiding budget
    /// `N >= 2 * (num_queries + DIMENSION * opening_points)` = `2 * (32 + 4 * 1) = 72`.
    fn trace(limb_a: Val, limb_b: Val) -> RowMajorMatrix<Val> {
        let mut rows = Vec::with_capacity(512);
        for _ in 0..256 {
            rows.push(limb_a);
            rows.push(limb_b);
        }
        RowMajorMatrix::new(rows, 2)
    }

    fn prove(limb_a: u32, limb_b: u32, public_sum: u32) -> p3_uni_stark::Proof<Config> {
        let cfg = config(7);
        let air = SumAir { expected: Val::new(public_sum) };
        p3_uni_stark::prove(&cfg, &air, trace(Val::new(limb_a), Val::new(limb_b)), &[])
            .expect("honest witness/published claim must prove")
    }

    #[test]
    fn gate_valid_witness_verifies() {
        let cfg = config(7);
        let air = SumAir { expected: Val::new(26_000) };
        let proof = prove(17_000, 9_000, 26_000);
        verify(&cfg, &air, &proof, &[]).expect("valid witness must verify");
    }

    #[test]
    fn gate_changed_public_input_is_rejected_by_verifier() {
        let proof = prove(17_000, 9_000, 26_000);
        let cfg = config(7);
        let tampered_air = SumAir { expected: Val::new(26_001) };
        assert!(
            verify(&cfg, &tampered_air, &proof, &[]).is_err(),
            "the verifier must reject a public claim that differs from the proved claim"
        );
    }

    #[test]
    fn gate_hiding_pcs_reports_zk_enabled() {
        let cfg = config(11);
        assert!(
            <Pcs as UnivariateStarkPcs<Challenge, Challenger>>::ZK,
            "HidingFriPcs must report ZK"
        );
        assert_eq!(cfg.is_zk(), 1, "STARK config must select the ZK path");
        assert!(GATE >= <Challenge as p3_field::BasedVectorSpace<Val>>::DIMENSION);
    }

    /// Pins the measured budget so a future Plonky3/config change that blows up the wire
    /// format fails here instead of on the first real frame.
    #[test]
    fn gate_minimal_proof_fits_wire_cap() {
        let proof = prove(17_000, 9_000, 26_000);
        let json = serde_json::to_vec(&proof).expect("serialize");
        assert!(
            json.len() < MAX_NTP05_PROOF_BYTES,
            "serialized gate proof {} bytes exceeds {MAX_NTP05_PROOF_BYTES}",
            json.len()
        );
    }
}
