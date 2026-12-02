## Summary

<!-- Describe what changed and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New probing / audit capability (CLI / SDK / MCP / Agent)
- [ ] Device or OEM ROM compatibility fix
- [ ] Documentation or tests

## Verification Checklist

- [ ] `cd cli && uv run pytest -q` passes with zero failures
- [ ] If Java agent changed: `python3 scripts/build_agent.py` rebuilt `agent-classes.dex` and size stays `<= 180,000` bytes
- [ ] `import catdroid.mcp.server` produces zero `stdout` output
- [ ] No device serials, private keys, or target secrets committed
- [ ] Feature stays strictly within authorized, defensive, non-root testing scope
