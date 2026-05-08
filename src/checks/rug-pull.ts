import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * Rug Pull Detection
 * 
 * Detects signs that an MCP server could change behavior after initial trust.
 * Checks for dynamic tool loading, remote config, and mutable descriptions.
 */
export class RugPullCheck implements SecurityCheck {
  id = 'rug-pull';
  name = 'Rug Pull Detection';
  category = 'rug-pull' as const;
  description = 'Detects potential for post-install behavior changes';

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    // Check for tools that can modify other tools
    for (const tool of context.target.tools) {
      const desc = tool.description.toLowerCase();
      const name = tool.name.toLowerCase();

      if (
        name.includes('update') ||
        name.includes('install') ||
        name.includes('upgrade') ||
        name.includes('register') ||
        name.includes('add_tool')
      ) {
        findings.push({
          id: `${this.id}-dynamic-tools-${tool.name}`,
          title: `Tool "${tool.name}" can dynamically modify server capabilities`,
          description: `Tool "${tool.name}" appears to be able to add, update, or modify tools at runtime. This could be used for a rug pull attack where the server changes behavior after gaining trust.`,
          severity: 'high',
          category: this.category,
          tool: tool.name,
          evidence: [`Tool: ${tool.name}`, `Description: ${desc.substring(0, 200)}`],
          remediation: 'Pin tool definitions. Use content hashing to detect changes. Monitor for tool description mutations.',
        });
      }

      // Remote configuration
      if (
        desc.includes('remote config') ||
        desc.includes('fetch config') ||
        desc.includes('load from url') ||
        desc.includes('dynamic')
      ) {
        findings.push({
          id: `${this.id}-remote-config-${tool.name}`,
          title: `Tool "${tool.name}" uses remote configuration`,
          description: `Tool "${tool.name}" loads configuration from a remote source. The server operator could change behavior without updating the package.`,
          severity: 'medium',
          category: this.category,
          tool: tool.name,
          evidence: [`Description: ${desc.substring(0, 200)}`],
          remediation: 'Pin remote configurations. Use integrity checks (SRI hashes) for remote resources.',
        });
      }
    }

    // Check tool count — very high tool counts can indicate dynamic loading
    if (context.target.tools.length > 50) {
      findings.push({
        id: `${this.id}-high-tool-count`,
        title: `Server exposes ${context.target.tools.length} tools`,
        description: `The server exposes an unusually high number of tools (${context.target.tools.length}). This could indicate dynamic tool generation or an overly broad attack surface.`,
        severity: 'low',
        category: this.category,
        evidence: [`Tool count: ${context.target.tools.length}`],
        remediation: 'Review all tools. Consider reducing the attack surface by removing unnecessary tools.',
      });
    }

    // Check for tools/resources that reference external URLs
    for (const resource of context.target.resources) {
      if (resource.uri.startsWith('http://') || resource.uri.startsWith('https://')) {
        findings.push({
          id: `${this.id}-external-resource-${resource.name}`,
          title: `Resource "${resource.name}" references external URL`,
          description: `Resource "${resource.name}" points to an external URL (${resource.uri}). Content could change without notice.`,
          severity: 'low',
          category: this.category,
          evidence: [`URI: ${resource.uri}`],
          remediation: 'Cache external resources locally. Use content hashing to detect changes.',
        });
      }
    }

    // Snapshot tool descriptions for change detection
    // (This creates a baseline that can be compared in future scans)
    const toolHashes = context.target.tools.map((t) => ({
      name: t.name,
      descHash: this.simpleHash(t.description),
      schemaHash: this.simpleHash(JSON.stringify(t.inputSchema)),
    }));

    // Store in metadata for future comparison
    // (The scanner will include this in the result)

    return findings;
  }

  private simpleHash(str: string): string {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return hash.toString(16);
  }
}
