# PentAGI — Autonomous Penetration Testing Agents

Multi-agent penetration testing system with authorization checks, simulated security tooling, and full [agent-inspect](https://www.npmjs.com/package/agent-inspect) audit trails for compliance-ready security assessments.

> **Legal warning:** For **authorized** penetration testing only. Never test systems without explicit written permission.

## Features

- **4 specialized agents:** reconnaissance, vulnerability scanning, exploitation (authorized), and reporting
- **Authorization-first design:** scope verification before every security operation
- **Audit trails:** every decision and tool execution traced via agent-inspect
- **Safe demo mode:** mock LLM and security tools for local development (`MOCK_TOOLS=true`)

## Quick Start

```bash
npm install
cp .env.example .env
npm run demo
```

## Scripts

| Command | Description |
|---------|-------------|
| `npm run validate` | Typecheck + unit tests + authorization smoke tests |
| `npm run demo` | Full pentest simulation with mock tools |
| `npm run test:auth` | Authorization boundary tests |
| `npm run build` | Compile TypeScript to `dist/` |

## Architecture

```
ReconAgent → VulnScannerAgent → ExploitAgent → ReportAgent
     ↓              ↓                ↓              ↓
AuthorizationManager + SecurityToolsAPI + SecurityLLMClient
                              ↓
                    agent-inspect audit traces
```

## Configuration

Edit `authorized-scope.json` to define allowed networks, hosts, actions, and restrictions.

## Audit Trail

After a run, inspect traces:

```bash
npx agent-inspect list --dir ./.agent-inspect/pentests/<session-id>
npx agent-inspect view <run-id> --dir ./.agent-inspect/pentests/<session-id>
```

## License

MIT
