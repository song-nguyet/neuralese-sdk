# Lean 4 verification for `neuralese-sdk`

Kernel-only Lean 4 model contribution (182-theorem suite snapshot) for the algebraic core of this repository.
Mirror/audit: https://github.com/song-nguyet/neuralese-lean-verify

## Run
```sh
cd lean
lake build
```

No `sorry`, no custom axiom, no native evaluation axiom; expected axioms are only `propext`, `Classical.choice`, `Quot.sound`.

## Key theorem names
frame_lengths, wire_versions, reserved_flag_mask, mera_flag_bit, specV01_length, specV01_magic, specV01_header, specV01_witness_fields, specV01_mac_valid, specV01_mac_expected

## Scope
Reduced algebraic model; not a proof of equivalence to the full implementation or empirical claims. See AUDIT.md in neuralese-lean-verify.
