import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../config.js';
import type { TracelessCredentials } from '../types.js';

export type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export type ToolArgs = Record<string, unknown>;

export interface ToolDef {
  /**
   * Runtime Conduit tier. Until Jev classifies (see tool-tiers.json), write
   * tools use `write` — never default unclassified tools to `admin`.
   */
  tier: ToolTier;
  tool: Tool;
  handler: (args: ToolArgs, creds: TracelessCredentials) => Promise<unknown>;
}
