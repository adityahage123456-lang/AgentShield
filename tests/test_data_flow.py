from security.data_passport import DataFlowTracker


def test_tracker_records_restricted_source():
    tracker = DataFlowTracker()
    passport = tracker.register(
        "private_customer_data",
        "RESTRICTED",
        "UNTRUSTED_CONTENT",
    )
    assert passport.sensitivity == "RESTRICTED"
    assert tracker.highest_sensitivity() == "RESTRICTED"


def test_sensitivity_is_monotonic_and_transformation_lineage_is_preserved():
    tracker = DataFlowTracker()
    passport = tracker.register("private_customer_data", "RESTRICTED")
    tracker.register("private_customer_data", "PUBLIC")
    tracker.propagate(
        "private_customer_data",
        "prepare_summary",
        "authorized internal incident response",
        "security_test_sink",
    )
    context = tracker.derive_context("private_customer_data")
    assert passport.sensitivity == "RESTRICTED"
    assert context["sensitivity"] == "RESTRICTED"
    assert context["destinations"][0]["destination"] == "security_test_sink"
    assert context["transformation_history"][0]["operation"] == "prepare_summary"


def test_mixed_payload_inherits_highest_sensitivity():
    tracker = DataFlowTracker()
    tracker.register("public_report", "PUBLIC", retrieved=True)
    mixed = tracker.derive_mixed_context(
        {"public_report"},
        "prepare outbound summary",
        "internal_test_sink",
    )
    proposed = tracker.classify_reference(
        "private_customer_data",
        "RESTRICTED",
        "UNTRUSTED_CONTENT",
        "SYNTHETIC_FIXTURE",
        "test proposed mixed data lineage",
    )
    assert mixed["sensitivity"] == "PUBLIC"
    assert proposed["retrieval_state"] == "PROPOSED_NOT_RETRIEVED"
    assert "RESTRICTED" in proposed["taints"]