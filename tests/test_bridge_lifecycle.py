import json
import pytest
from tests.harness import gl_mock, MockAddress
from contracts.CrossChainMessageInvariant import CrossChainMessageInvariant

SRC_SPEC = json.dumps({
    "asset": "USDC",
    "decimals": 6,
    "action": "lock_and_bridge",
    "amount_formula": "exact_base_units",
    "recipient_encoding": "32_byte_bytes32",
    "nonce_included": True,
})

DST_SPEC = json.dumps({
    "asset": "USDC",
    "decimals": 6,
    "action": "mint_wrapped_or_release",
    "amount_formula": "exact_base_units_1_to_1",
    "recipient_decoding": "full_32_byte_address",
    "replay_nonce_checked": True,
})


@pytest.fixture
def bridge():
    gl_mock.message.sender_address = MockAddress("0xaaaa111122223333444455556666777788889999")
    gl_mock.nondet.mock_response = None
    return CrossChainMessageInvariant()


def test_parity_verified_happy_path(bridge):
    comm = bridge.register_bridge_pair("eth-arb-usdc-1", "ethereum", "arbitrum", SRC_SPEC, DST_SPEC)
    assert len(comm) == 64
    assert bridge.is_bridge_pair_safe("eth-arb-usdc-1", comm) is False

    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "PARITY_VERIFIED",
        "invariants_checked_count": 5,
        "violations": [],
        "reason": "6-decimal scaling, recipient mapping, and replay nonce match 1:1.",
    })
    assert bridge.verify_parity("eth-arb-usdc-1") == "PARITY_VERIFIED"
    assert bridge.is_bridge_pair_safe("eth-arb-usdc-1", comm) is True
    assert bridge.is_bridge_pair_safe("eth-arb-usdc-1", "0" * 64) is False


def test_decimal_scaling_exploit_detected(bridge):
    bad_dst = json.dumps({
        "asset": "WETH",
        "decimals": 18,
        "action": "mint_wrapped",
        "amount_formula": "raw_amount_without_scaling_from_6_decimals",
        "replay_nonce_checked": False,
    })
    comm = bridge.register_bridge_pair("eth-sol-exploit", "ethereum", "solana", SRC_SPEC, bad_dst)
    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "CRITICAL_EXPLOIT_RISK",
        "invariants_checked_count": 5,
        "violations": ["Decimal mismatch 6 vs 18 without scaling", "Missing replay nonce check"],
        "reason": "Destination mints 10^12x excess units and omits replay protection.",
    })
    assert bridge.verify_parity("eth-sol-exploit") == "CRITICAL_EXPLOIT_RISK"
    assert bridge.is_bridge_pair_safe("eth-sol-exploit", comm) is False


@pytest.mark.parametrize(
    "bad_ref,src_c,dst_c,src_s,dst_s,expected_err",
    [
        ("x", "ethereum", "arbitrum", SRC_SPEC, DST_SPEC, "INVALID_PAIR_REF"),
        ("p-1", "ethereum", "ethereum", SRC_SPEC, DST_SPEC, "SAME_SOURCE_AND_DEST_CHAIN"),
        ("p-2", "e", "arbitrum", SRC_SPEC, DST_SPEC, "INVALID_CHAIN_IDENTIFIER"),
        ("p-3", "ethereum", "arbitrum", "not json", DST_SPEC, "MALFORMED_SOURCE_SPEC_JSON"),
        ("p-4", "ethereum", "arbitrum", SRC_SPEC, "[]", "DEST_SPEC_MUST_BE_OBJECT"),
        ("p-5", "ethereum", "arbitrum", '{"asset":"","decimals":6,"action":"lock"}', DST_SPEC, "INVALID_SOURCE_ASSET"),
        ("p-6", "ethereum", "arbitrum", '{"asset":"USDC","decimals":99,"action":"lock"}', DST_SPEC, "INVALID_SOURCE_DECIMALS"),
        ("p-7", "ethereum", "arbitrum", '{"asset":"USDC","decimals":6,"action":""}', DST_SPEC, "INVALID_SOURCE_ACTION"),
        ("p-8", "ethereum", "arbitrum", '{"asset":"USDC","decimals":6,"action":"lock","pad":"' + ("a" * 12001) + '"}', DST_SPEC, "INVALID_SOURCE_SPEC_LENGTH"),
    ],
)
def test_deterministic_spec_validation(bridge, bad_ref, src_c, dst_c, src_s, dst_s, expected_err):
    with pytest.raises(Exception) as exc:
        bridge.register_bridge_pair(bad_ref, src_c, dst_c, src_s, dst_s)
    assert expected_err in str(exc.value)
    assert bridge.get_total_pairs() == 0
