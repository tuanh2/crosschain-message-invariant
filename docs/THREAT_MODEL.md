# Threat Model: CrossChainMessageInvariant
- **Prompt Injection:** Both specs are isolated inside passive XML delimiters (`<source_spec>`, `<dest_spec>`).
- **Malformed/Contradictory LLM Output:** Deterministic parser & cross-field gate force fail-closed `AMBIGUOUS` on invalid enums, out-of-range `invariants_checked_count`, or `PARITY_VERIFIED` with zero checks or non-empty violations.
- **Replay & Swap:** `pair_ref` and SHA-256 `commitment` deduplication block replay; `is_bridge_pair_safe()` binds route clearance to exact `expected_commitment`.
- **Access Control:** `pause_pair()` checks `gl.message.sender_address` against `owner` or original `registrant`.
