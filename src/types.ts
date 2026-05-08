// Core types for MCP Security Scanner

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type CheckCategory =
  | 'path-traversal'
  | 'tool-poisoning'
  | 'cross-tenant'
  | 'cve-match'
  | 'ssrf'
  | 'prompt-injection'
  | 'permission-escalation'
  | 'data-exfiltration'
  | 'rug-pull';

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  category: CheckCategory;
  tool?: string;
  evidence: string[];
  remediation: string;
  cve?: string;
  cwe?: string;
}

export interface ScanResult {
  scanner: string;
  version: string;
  timestamp: string;
  target: TargetInfo;
  score: number; // 0-100, higher = more secure
  findings: Finding[];
  summary: ScanSummary;
  metadata: Record<string, unknown>;
}

export interface TargetInfo {
  name: string;
  transport: 'stdio' | 'sse';
  command?: string;
  url?: string;
  serverInfo?: {
    name: string;
    version: string;
    protocolVersion?: string;
  };
  tools: ToolInfo[];
  resources: ResourceInfo[];
  prompts: PromptInfo[];
}

export interface ToolInfo {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface ResourceInfo {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface PromptInfo {
  name: string;
  description?: string;
  arguments?: Array<{ name: string; description?: string; required?: boolean }>;
}

export interface ScanSummary {
  totalChecks: number;
  passed: number;
  failed: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  duration: number;
}

export interface SecurityCheck {
  id: string;
  name: string;
  category: CheckCategory;
  description: string;
  run(context: CheckContext): Promise<Finding[]>;
}

export interface CheckContext {
  target: TargetInfo;
  client: McpClientWrapper;
  options: ScanOptions;
}

export interface McpClientWrapper {
  callTool(name: string, args: Record<string, unknown>): Promise<ToolCallResult>;
  listTools(): Promise<ToolInfo[]>;
  listResources(): Promise<ResourceInfo[]>;
  listPrompts(): Promise<PromptInfo[]>;
  readResource(uri: string): Promise<ResourceReadResult>;
  getPrompt(name: string, args?: Record<string, string>): Promise<PromptGetResult>;
  close(): Promise<void>;
}

export interface ToolCallResult {
  content: Array<{ type: string; text?: string; data?: string; mimeType?: string }>;
  isError?: boolean;
}

export interface ResourceReadResult {
  contents: Array<{ uri: string; text?: string; blob?: string; mimeType?: string }>;
}

export interface PromptGetResult {
  description?: string;
  messages: Array<{ role: string; content: { type: string; text?: string } }>;
}

export interface ScanOptions {
  transport: 'stdio' | 'sse';
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  format: 'json' | 'sarif' | 'text' | 'html';
  output?: string;
  severity: Severity;
  checks?: string[];
  skip?: string[];
  timeout: number;
}

export interface CveEntry {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  affected: string[];
  published: string;
  references: string[];
  detection: {
    toolNamePattern?: string;
    descriptionPattern?: string;
    serverNamePattern?: string;
    parameterPattern?: string;
  };
}
