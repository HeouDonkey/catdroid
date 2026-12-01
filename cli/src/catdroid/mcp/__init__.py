"""CatDroid MCP (Model Context Protocol) server package.

``catdroid.mcp.server`` exposes the probe surface as twelve token-budgeted MCP tools over
stdio; ``catdroid.mcp.budget`` bounds oversized tool results for LLM context windows.
"""

__all__ = ["budget", "server"]