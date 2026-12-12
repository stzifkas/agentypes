"""Thin adapters: one declaration (@tool_spec) -> each framework's own approval gate.

Each adapter checks the toolset policy first, so an unsafe combination fails
when the agent is built.
"""
