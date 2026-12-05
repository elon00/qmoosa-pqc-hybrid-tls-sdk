import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_hybrid_tls_sdk_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_hybrid_tls_sdkMint st amt val = none := by
  simp [qmoosa_pqc_hybrid_tls_sdkMint, hLock]

theorem qmoosa_pqc_hybrid_tls_sdk_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_hybrid_tls_sdkUnitCostWei) : qmoosa_pqc_hybrid_tls_sdkMint st amt val = none := by
  unfold qmoosa_pqc_hybrid_tls_sdkMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_hybrid_tls_sdk_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_hybrid_tls_sdkAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_hybrid_tls_sdkAcceptOwner]
end LeanVerify
