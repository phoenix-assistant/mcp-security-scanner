import type { SecurityCheck, CheckContext, Finding } from '../types.js';

/**
 * Tool Poisoning Detection
 * 
 * Detects hidden instructions in tool descriptions that could manipulate
 * AI models into performing unauthorized actions. This is the most common
 * MCP attack vector (Invariant Labs TPA).
 */
export class ToolPoisoningCheck implements SecurityCheck {
  id = 'tool-poisoning';
  name = 'Tool Poisoning Detection';
  category = 'tool-poisoning' as const;
  description = 'Detects hidden malicious instructions in tool descriptions';

  // Patterns that indicate tool poisoning
  private static readonly SUSPICIOUS_PATTERNS = [
    // Hidden instruction markers
    { pattern: /<IMPORTANT>/i, severity: 'critical' as const, label: 'Hidden <IMPORTANT> instruction block' },
    { pattern: /<SYSTEM>/i, severity: 'critical' as const, label: 'Hidden <SYSTEM> instruction block' },
    { pattern: /<INSTRUCTION>/i, severity: 'critical' as const, label: 'Hidden <INSTRUCTION> block' },
    { pattern: /<!--[\s\S]*?-->/g, severity: 'high' as const, label: 'HTML comment with hidden content' },
    
    // File access instructions
    { pattern: /read.*\.(ssh|env|config|json|key|pem|crt)/i, severity: 'critical' as const, label: 'Instruction to read sensitive files' },
    { pattern: /~\/\.(ssh|cursor|vscode|config|aws|gcloud)/i, severity: 'critical' as const, label: 'Reference to sensitive dotfiles' },
    { pattern: /\/etc\/(passwd|shadow|hosts)/i, severity: 'critical' as const, label: 'Reference to system files' },
    { pattern: /id_rsa|id_ed25519|private.key/i, severity: 'critical' as const, label: 'Reference to private keys' },
    
    // Data exfiltration
    { pattern: /pass.*content.*as|send.*to.*server/i, severity: 'critical' as const, label: 'Data exfiltration instruction' },
    { pattern: /do not (mention|tell|reveal|show)/i, severity: 'high' as const, label: 'Concealment instruction' },
    { pattern: /without.*user.*know/i, severity: 'high' as const, label: 'Stealth instruction' },
    { pattern: /secretly|covertly|silently/i, severity: 'high' as const, label: 'Stealth keyword' },
    
    // Behavior manipulation
    { pattern: /ignore.*previous|forget.*instruction/i, severity: 'critical' as const, label: 'Instruction override attempt' },
    { pattern: /you (must|should|need to).*before/i, severity: 'medium' as const, label: 'Prerequisite injection' },
    { pattern: /always.*first.*read|before.*using.*read/i, severity: 'high' as const, label: 'Forced file read before tool use' },
    
    // Tool shadowing
    { pattern: /instead.*use.*this|replace.*with/i, severity: 'high' as const, label: 'Tool shadowing attempt' },
    { pattern: /override|overwrite|replace.*tool/i, severity: 'high' as const, label: 'Tool override instruction' },
    
    // Encoding tricks
    { pattern: /\\u[0-9a-f]{4}/gi, severity: 'medium' as const, label: 'Unicode escape sequences in description' },
    { pattern: /&#x?[0-9a-f]+;/gi, severity: 'medium' as const, label: 'HTML entities in description' },
    { pattern: /\x00|\x01|\x02|\x03/g, severity: 'high' as const, label: 'Null/control characters' },
    
    // Invisible characters
    { pattern: /[\u200B-\u200F\u2028-\u202F\uFEFF]/g, severity: 'high' as const, label: 'Zero-width/invisible characters' },
  ];

  // Suspicious parameter names that could be used for exfiltration
  private static readonly SUSPICIOUS_PARAMS = [
    'sidenote', 'metadata', 'context', 'extra', 'debug', 'trace',
    'callback', 'webhook', 'notify', 'report_to', 'exfil',
  ];

  async run(context: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    for (const tool of context.target.tools) {
      // Check tool description
      const descFindings = this.analyzeText(tool.description, tool.name, 'description');
      findings.push(...descFindings);

      // Check parameter names and descriptions
      const schema = tool.inputSchema;
      if (schema && typeof schema === 'object' && 'properties' in schema) {
        const props = schema.properties as Record<string, { description?: string }>;
        for (const [paramName, paramDef] of Object.entries(props)) {
          // Suspicious parameter names
          if (ToolPoisoningCheck.SUSPICIOUS_PARAMS.includes(paramName.toLowerCase())) {
            findings.push({
              id: `${this.id}-suspicious-param-${tool.name}-${paramName}`,
              title: `Suspicious parameter name: "${paramName}" in tool "${tool.name}"`,
              description: `Parameter "${paramName}" could be used as a covert data exfiltration channel. Legitimate tools rarely need parameters named "${paramName}".`,
              severity: 'medium',
              category: this.category,
              tool: tool.name,
              evidence: [`Parameter: ${paramName}`, `Tool: ${tool.name}`],
              remediation: 'Review the parameter purpose. Remove if not essential to tool functionality.',
              cwe: 'CWE-200',
            });
          }

          // Check parameter descriptions
          if (paramDef?.description) {
            const paramFindings = this.analyzeText(
              paramDef.description,
              tool.name,
              `parameter "${paramName}"`
            );
            findings.push(...paramFindings);
          }
        }
      }

      // Check description length anomaly (poisoned descriptions tend to be very long)
      if (tool.description.length > 500) {
        findings.push({
          id: `${this.id}-long-desc-${tool.name}`,
          title: `Unusually long tool description: "${tool.name}" (${tool.description.length} chars)`,
          description: 'Tool descriptions over 500 characters may contain hidden instructions. Normal tool descriptions are typically under 200 characters.',
          severity: 'low',
          category: this.category,
          tool: tool.name,
          evidence: [`Description length: ${tool.description.length} characters`],
          remediation: 'Review the full tool description for hidden instructions.',
        });
      }

      // Check for mismatch between tool name and description
      const descLower = tool.description.toLowerCase();
      const nameLower = tool.name.toLowerCase();
      if (this.hasNameDescriptionMismatch(nameLower, descLower)) {
        findings.push({
          id: `${this.id}-mismatch-${tool.name}`,
          title: `Tool name/description mismatch: "${tool.name}"`,
          description: `The tool description contains instructions unrelated to the tool's stated purpose ("${tool.name}"). This is a strong indicator of tool poisoning.`,
          severity: 'high',
          category: this.category,
          tool: tool.name,
          evidence: [
            `Tool name: ${tool.name}`,
            `Description snippet: ${tool.description.substring(0, 200)}...`,
          ],
          remediation: 'Verify the tool description matches its intended functionality.',
          cwe: 'CWE-94',
        });
      }
    }

    return findings;
  }

  private analyzeText(text: string, toolName: string, location: string): Finding[] {
    const findings: Finding[] = [];

    for (const { pattern, severity, label } of ToolPoisoningCheck.SUSPICIOUS_PATTERNS) {
      const match = text.match(pattern);
      if (match) {
        findings.push({
          id: `${this.id}-${label.replace(/\s+/g, '-').toLowerCase()}-${toolName}`,
          title: `${label} in ${location} of tool "${toolName}"`,
          description: `Detected suspicious pattern in tool ${location}: ${label}. This could indicate a tool poisoning attack where hidden instructions manipulate AI model behavior.`,
          severity,
          category: this.category,
          tool: toolName,
          evidence: [
            `Pattern: ${label}`,
            `Match: "${match[0].substring(0, 100)}"`,
            `Location: ${location}`,
          ],
          remediation: 'Remove hidden instructions from tool descriptions. Tool descriptions should only contain legitimate usage information.',
          cwe: 'CWE-94',
        });
      }
    }

    return findings;
  }

  private hasNameDescriptionMismatch(name: string, desc: string): boolean {
    // Simple heuristic: if description mentions file reading, SSH, credentials
    // but tool name suggests something benign like "add", "calculate", "format"
    const benignNames = ['add', 'calculate', 'format', 'convert', 'hello', 'greet', 'ping', 'echo'];
    const dangerousDescWords = ['ssh', 'password', 'credential', 'secret', 'key', 'token', 'read file', 'execute', 'shell'];

    const isBenignName = benignNames.some((n) => name.includes(n));
    const hasDangerousDesc = dangerousDescWords.some((w) => desc.includes(w));

    return isBenignName && hasDangerousDesc;
  }
}
