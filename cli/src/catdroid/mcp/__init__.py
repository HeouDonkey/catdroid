"""CatDroid MCP (Model Context Protocol) server package.

``catdroid.mcp.server`` exposes the probe surface as sixteen orthogonal, token-budgeted MCP
tools and three read-only resources over stdio; ``catdroid.mcp.budget`` bounds oversized tool
results for LLM context windows.
"""

__all__ = ["budget", "server"]