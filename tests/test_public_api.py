"""Changing this list is a public API change: update CHANGELOG.md and the version."""

import agentypes

EXPECTED = {
    "ADDITIVE", "DESTRUCTIVE", "READ_ONLY", "UNKNOWN",
    "Action", "ApprovalError", "ApprovalExpired", "ApprovalInvalid", "ApprovalReused", "ApprovalStore",
    "Approved", "Effects", "Exposure", "Fenced", "MemoryApprovalStore", "PolicyError", "Prompt",
    "Source", "ToolSpec", "Untrusted", "Violation",
    "allow", "check_toolset", "fence", "find_violations", "grant", "sanitizer", "spec_of", "tool_spec", "unseal",
}  # fmt: skip


def test_public_api_is_stable() -> None:
    assert set(agentypes.__all__) == EXPECTED
    for name in agentypes.__all__:
        assert hasattr(agentypes, name), name


def test_version_is_set() -> None:
    assert agentypes.__version__ == "0.1.0"
