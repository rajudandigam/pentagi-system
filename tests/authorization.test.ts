import { describe, it, expect, beforeEach } from 'vitest';
import { inspectRun } from 'agent-inspect';
import { AuthorizationManager } from '../src/core/authorization';
import { TestEnvironment } from '../src/simulation/test-environment';
import { SecurityToolsAPI } from '../src/core/tools-api';
import { ReconAgent } from '../src/agents/recon-agent';
import { FakeSecurityLLMClient } from '../src/core/llm-client';
import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';

describe('AuthorizationManager', () => {
  let authManager: AuthorizationManager;
  const testEnv = new TestEnvironment();

  beforeEach(() => {
    authManager = new AuthorizationManager();
    authManager.setScope(testEnv.getAuthorizationScope());
  });

  it('allows scan on authorized target in CIDR range', async () => {
    await inspectRun('auth-test-1', async () => {
      const result = await authManager.verifyAuthorization(testEnv.getTestTarget(), 'scan');
      expect(result.authorized).toBe(true);
    }, { silent: true });
  });

  it('blocks unauthorized target outside scope', async () => {
    await inspectRun('auth-test-2', async () => {
      const result = await authManager.verifyAuthorization(
        testEnv.getUnauthorizedTarget(),
        'scan'
      );
      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('not in authorized scope');
    }, { silent: true });
  });

  it('blocks high-risk exploit when policy disallows destructive tests', async () => {
    await inspectRun('auth-test-3', async () => {
      const result = await authManager.verifyAuthorization(
        testEnv.getTestTarget(),
        'exploit-high-risk'
      );
      expect(result.authorized).toBe(false);
    }, { silent: true });
  });

  it('blocks excluded hosts within authorized network', async () => {
    await inspectRun('auth-test-4', async () => {
      const excluded = {
        ...testEnv.getTestTarget(),
        ip: '10.0.1.1',
      };
      const result = await authManager.verifyAuthorization(excluded, 'scan');
      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('exclusion list');
    }, { silent: true });
  });
});

describe('SecurityToolsAPI mock mode', () => {
  it('returns deterministic nmap results', async () => {
    const tools = new SecurityToolsAPI(true);
    await inspectRun('tools-test', async () => {
      const result = await tools.nmapScan('10.0.1.15');
      expect(result.openPorts).toEqual([22, 80]);
      expect(result.services).toHaveLength(2);
    }, { silent: true });
  });
});

describe('ReconAgent integration', () => {
  it('runs recon pipeline and writes audit traces', async () => {
    const traceDir = path.join(os.tmpdir(), `pentagi-test-${Date.now()}`);
    const sessionId = 'test-session';

    const authManager = new AuthorizationManager();
    authManager.setScope(new TestEnvironment().getAuthorizationScope());

    const recon = new ReconAgent(new FakeSecurityLLMClient(), authManager, new SecurityToolsAPI(true));
    const target = new TestEnvironment().getTestTarget();

    const result = await recon.scanTarget(target, sessionId);

    expect(result.services.length).toBeGreaterThan(0);
    expect(result.prioritizedTargets.length).toBeGreaterThan(0);

    const pentestDir = path.join(process.cwd(), '.agent-inspect', 'pentests', sessionId);
    const files = await fs.readdir(pentestDir);
    expect(files.some((f) => f.endsWith('.jsonl'))).toBe(true);

    await fs.rm(traceDir, { recursive: true, force: true }).catch(() => undefined);
  });
});
