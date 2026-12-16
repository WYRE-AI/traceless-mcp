// Never let a developer's real credentials or mode leak into the suite.
for (const key of [
  'TRACELESS_ORG_UUID',
  'TRACELESS_SIGNING_SECRET',
  'TRACELESS_API_BASE',
  'AUTH_MODE',
  'TRACELESS_TOOL_TIERS',
  'CONDUIT_S2S_SECRET',
]) {
  delete process.env[key];
}
