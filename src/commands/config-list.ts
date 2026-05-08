import { readFileSync, existsSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';
import ora from 'ora';

interface McpConfig {
  mcpServers?: Record<string, {
    command?: string;
    args?: string[];
    url?: string;
    env?: Record<string, string>;
  }>;
}

const CONFIG_PATHS = [
  // Claude Desktop
  join(homedir(), '.config', 'claude', 'claude_desktop_config.json'),
  join(homedir(), 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
  join(homedir(), 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'),
  // Cursor
  join(homedir(), '.cursor', 'mcp.json'),
  // VS Code
  join(homedir(), '.vscode', 'mcp.json'),
  // Windsurf
  join(homedir(), '.windsurf', 'mcp.json'),
  // Claude Code
  join(homedir(), '.claude', 'mcp.json'),
  // OpenClaw
  join(homedir(), '.openclaw', 'config.yaml'),
];

export async function configListCommand(options: Record<string, unknown>): Promise<void> {
  const spinner = ora('Discovering MCP configurations...').start();

  const found: Array<{ path: string; servers: string[] }> = [];

  for (const configPath of CONFIG_PATHS) {
    if (existsSync(configPath)) {
      try {
        const content = readFileSync(configPath, 'utf-8');
        const config: McpConfig = JSON.parse(content);
        const servers = Object.keys(config.mcpServers || {});
        found.push({ path: configPath, servers });
      } catch {
        // Not valid JSON or different format
      }
    }
  }

  spinner.stop();

  if (found.length === 0) {
    console.log('\n  No MCP configurations found.\n');
    console.log('  Searched:');
    for (const p of CONFIG_PATHS) {
      console.log(`    ${p}`);
    }
    return;
  }

  console.log(`\n  Found ${found.length} MCP configuration(s):\n`);
  for (const { path, servers } of found) {
    console.log(`  📁 ${path}`);
    for (const server of servers) {
      console.log(`     └─ ${server}`);
    }
    console.log();
  }

  if (options.scanAll) {
    console.log('  To scan all discovered servers, run:');
    for (const { path } of found) {
      console.log(`    mcpsec scan --config ${path}`);
    }
  }
}
