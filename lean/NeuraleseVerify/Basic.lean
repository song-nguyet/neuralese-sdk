import Std

/-!
# Shared rational algebra helpers

All repositories in the ecosystem are numeric; we formalise their algebraic
skeletons over `Rat` so that every computation is exact and kernel-checkable
without Mathlib or floating point.
-/

namespace Neuralese

theorem rat_two_pos : (0 : Rat) < 2 := by decide +kernel

theorem rat_two_ne_zero : (2 : Rat) ≠ 0 := by grind

theorem rat_mul_self_nonneg (x : Rat) : 0 ≤ x * x := by
  by_cases h : 0 ≤ x
  · exact Rat.mul_nonneg h h
  · have h' : 0 ≤ -x := by grind
    have he : (-x) * (-x) = x * x := by grind
    rw [← he]
    exact Rat.mul_nonneg h' h'

theorem rat_sq_nonneg (x : Rat) : 0 ≤ x ^ 2 := by
  have h : x ^ 2 = x * x := by grind
  rw [h]
  exact rat_mul_self_nonneg x

theorem rat_div_nonneg {a b : Rat} (ha : 0 ≤ a) (hb : 0 < b) : 0 ≤ a / b := by
  rw [Rat.div_def]
  exact Rat.mul_nonneg ha (Rat.le_of_lt ((Rat.inv_pos).2 hb))

theorem rat_div_pos {a b : Rat} (ha : 0 < a) (hb : 0 < b) : 0 < a / b := by
  rw [Rat.div_def]
  exact Rat.mul_pos ha ((Rat.inv_pos).2 hb)

theorem rat_add_pos {a b : Rat} (ha : 0 < a) (hb : 0 < b) : 0 < a + b := by grind

theorem rat_sub_nonneg_of_le {a b : Rat} (h : a ≤ b) : 0 ≤ b - a := by grind

theorem rat_le_of_sub_nonneg {a b : Rat} (h : 0 ≤ b - a) : a ≤ b := by grind

theorem rat_nonneg_of_sq_zero {x : Rat} (h : x * x = 0) : x = 0 := by grind

end Neuralese
