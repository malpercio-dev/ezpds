// Process entry for every way the server starts: bin/custos-mcp in a checkout, and the
// bundled dist/custos-mcp.js an npm install runs.
//
// Node reads NODE_USE_ENV_PROXY and NODE_EXTRA_CA_CERTS only at startup, so when the
// environment needs either (an egress proxy, as in Claude Code cloud sessions, or that
// proxy's re-terminating CA), this re-executes Node once with them set, forwarding stdio
// untouched; otherwise it runs the server in this process.

import { spawn } from 'node:child_process';
import * as fs from 'node:fs';

const CLOUD_PROXY_CA = '/root/.ccr/ca-bundle.crt';

const extraEnv: Record<string, string> = {};
if (process.env.HTTPS_PROXY && !process.env.NODE_USE_ENV_PROXY) {
  extraEnv.NODE_USE_ENV_PROXY = '1';
}
if (!process.env.NODE_EXTRA_CA_CERTS && fs.existsSync(CLOUD_PROXY_CA)) {
  extraEnv.NODE_EXTRA_CA_CERTS = CLOUD_PROXY_CA;
}

if (Object.keys(extraEnv).length > 0) {
  // The proxy agent NODE_USE_ENV_PROXY turns on is flagged experimental; its warning would
  // land on stderr of every MCP session.
  const quiet = ['--disable-warning=ExperimentalWarning', '--disable-warning=UNDICI-EHPA'];
  const nodeArgs = [...process.execArgv, ...quiet.filter((flag) => !process.execArgv.includes(flag))];
  const child = spawn(process.execPath, [...nodeArgs, ...process.argv.slice(1)], {
    env: { ...process.env, ...extraEnv },
    stdio: 'inherit',
  });
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.on(signal, () => child.kill(signal));
  }
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    else process.exit(code ?? 1);
  });
} else {
  await import('./server.ts');
}
