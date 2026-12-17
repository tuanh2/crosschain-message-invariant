# Technical Specification: CrossChainMessageInvariant
- **Proof Obligation:** Verifies whether a source-chain dispatch spec and destination-chain execution spec preserve economic and security parity (decimals scaling, asset identity, recipient mapping, slippage/deadline, replay nonce).
- **No Silent Truncation:** Complete `source_spec_json` and `dest_spec_json` (<= 12,000 chars each) are validated upfront and passed in full to validators.
- **Consensus & Safety Gate:** `gl.eq_principle.prompt_comparative` binds `verdict` and `invariants_checked_count`; deterministic post-consensus checks reject contradictions to `AMBIGUOUS`. `is_bridge_pair_safe()` requires `PARITY_VERIFIED`, `invariants_checked_count >= 1`, exact commitment match, and non-paused status.
