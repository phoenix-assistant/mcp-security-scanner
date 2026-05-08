import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import type {
  McpClientWrapper,
  ToolInfo,
  ResourceInfo,
  PromptInfo,
  ToolCallResult,
  ResourceReadResult,
  PromptGetResult,
  ScanOptions,
  TargetInfo,
} from './types.js';

export class McpClient implements McpClientWrapper {
  private client: Client;
  private transport: StdioClientTransport | SSEClientTransport | null = null;

  constructor() {
    this.client = new Client(
      { name: 'mcp-security-scanner', version: '0.1.0' },
      { capabilities: {} }
    );
  }

  async connect(options: ScanOptions): Promise<TargetInfo> {
    if (options.transport === 'stdio') {
      if (!options.command) throw new Error('Command required for stdio transport');
      this.transport = new StdioClientTransport({
        command: options.command,
        args: options.args,
        env: { ...process.env, ...(options.env || {}) } as Record<string, string>,
      });
    } else {
      if (!options.url) throw new Error('URL required for SSE transport');
      this.transport = new SSEClientTransport(new URL(options.url));
    }

    await this.client.connect(this.transport);

    const serverInfo = this.client.getServerVersion();
    const tools = await this.listTools();
    const resources = await this.listResources();
    const prompts = await this.listPrompts();

    return {
      name: serverInfo?.name || options.command || options.url || 'unknown',
      transport: options.transport,
      command: options.command,
      url: options.url,
      serverInfo: serverInfo
        ? {
            name: serverInfo.name,
            version: serverInfo.version,
            protocolVersion: (serverInfo as Record<string, unknown>).protocolVersion as string | undefined,
          }
        : undefined,
      tools,
      resources,
      prompts,
    };
  }

  async listTools(): Promise<ToolInfo[]> {
    try {
      const result = await this.client.listTools();
      return (result.tools || []).map((t) => ({
        name: t.name,
        description: t.description || '',
        inputSchema: (t.inputSchema || {}) as Record<string, unknown>,
      }));
    } catch {
      return [];
    }
  }

  async listResources(): Promise<ResourceInfo[]> {
    try {
      const result = await this.client.listResources();
      return (result.resources || []).map((r) => ({
        uri: r.uri,
        name: r.name,
        description: r.description,
        mimeType: r.mimeType,
      }));
    } catch {
      return [];
    }
  }

  async listPrompts(): Promise<PromptInfo[]> {
    try {
      const result = await this.client.listPrompts();
      return (result.prompts || []).map((p) => ({
        name: p.name,
        description: p.description,
        arguments: p.arguments?.map((a) => ({
          name: a.name,
          description: a.description,
          required: a.required,
        })),
      }));
    } catch {
      return [];
    }
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<ToolCallResult> {
    try {
      const result = await this.client.callTool({ name, arguments: args });
      return {
        content: (result.content as Array<{ type: string; text?: string; data?: string; mimeType?: string }>) || [],
        isError: result.isError as boolean | undefined,
      };
    } catch (err) {
      return {
        content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }],
        isError: true,
      };
    }
  }

  async readResource(uri: string): Promise<ResourceReadResult> {
    const result = await this.client.readResource({ uri });
    return {
      contents: (result.contents || []).map((c) => ({
        uri: c.uri,
        text: 'text' in c ? c.text : undefined,
        blob: 'blob' in c ? c.blob : undefined,
        mimeType: c.mimeType,
      })),
    };
  }

  async getPrompt(name: string, args?: Record<string, string>): Promise<PromptGetResult> {
    const result = await this.client.getPrompt({ name, arguments: args });
    return {
      description: result.description,
      messages: (result.messages || []).map((m) => ({
        role: m.role,
        content: {
          type: (m.content as { type: string }).type,
          text: (m.content as { text?: string }).text,
        },
      })),
    };
  }

  async close(): Promise<void> {
    try {
      await this.client.close();
    } catch {
      // ignore close errors
    }
  }
}
