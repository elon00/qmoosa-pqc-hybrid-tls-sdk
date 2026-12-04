-- Grounded in qmoosa-pqc-hybrid-tls-sdk (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_hybrid_tls_sdkUnitCostWei : Nat := 100000
def qmoosa_pqc_hybrid_tls_sdkMaxCap : Nat := 10000
def qmoosa_pqc_hybrid_tls_sdkDecimals : Nat := 18
inductive QmoosaPqcHybridTlsSdkErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
