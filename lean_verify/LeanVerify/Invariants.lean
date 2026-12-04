import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_sdkSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_hybrid_tls_sdkMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
