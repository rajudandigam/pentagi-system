import { ReconAgent } from './agents/recon-agent';
import { VulnScannerAgent } from './agents/vuln-scanner-agent';
import { ExploitAgent } from './agents/exploit-agent';
import { ReportAgent } from './agents/report-agent';
import { createLLMClient } from './core/llm-client';
import { AuthorizationManager } from './core/authorization';
import { SecurityToolsAPI } from './core/tools-api';
import { TestEnvironment } from './simulation/test-environment';
import { Finding } from './types/finding';

async function main() {
  console.log('🔒 PentAGI - Autonomous Penetration Testing Agent\n');
  console.log('⚠️  WARNING: This is a demonstration system.');
  console.log('⚠️  NEVER use against unauthorized targets.\n');

  const llm = createLLMClient();
  const authManager = new AuthorizationManager();
  const tools = new SecurityToolsAPI();

  await authManager.loadAuthorizedScope('./authorized-scope.json');
  console.log('✓ Authorization scope loaded\n');

  const reconAgent = new ReconAgent(llm, authManager, tools);
  const vulnScanner = new VulnScannerAgent(llm, authManager);
  const exploitAgent = new ExploitAgent(llm, authManager, tools);
  const reportAgent = new ReportAgent(llm);

  const testEnv = new TestEnvironment();
  const target = testEnv.getTestTarget();
  const sessionId = `pentest-${Date.now()}`;

  console.log(`🎯 Target: ${target.ip} (${target.businessFunction})`);
  console.log(`📝 Session ID: ${sessionId}\n`);

  try {
    console.log('--- Phase 1: Reconnaissance ---');
    const reconResult = await reconAgent.scanTarget(target, sessionId);
    console.log(`✓ Discovered ${reconResult.services.length} services\n`);

    console.log('--- Phase 2: Vulnerability Assessment ---');
    const vulnerabilities = await vulnScanner.assessVulnerabilities(
      target,
      reconResult.services,
      sessionId
    );
    console.log(`✓ Found ${vulnerabilities.length} vulnerabilities\n`);

    console.log('--- Phase 3: Exploitation ---');
    const findings: Finding[] = [];

    for (const vuln of vulnerabilities.filter((v) => v.exploitable)) {
      console.log(`\nAttempting exploit: ${vuln.title}`);

      try {
        const exploitResult = await exploitAgent.attemptExploit(vuln, target, sessionId);

        if (exploitResult) {
          findings.push({
            vulnerability: vuln,
            exploitResult,
            riskAssessment: {
              businessImpact: 'high',
              likelihood: 'medium',
              overallRisk: 'high',
              reasoning: 'Exploitable vulnerability with potential data access',
            },
            timestamp: new Date(),
            tester: 'PentAGI',
          });
        }
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        console.log(`✗ Exploit blocked or failed: ${message}`);
      }
    }

    console.log(`\n✓ Completed exploitation phase: ${findings.length} successful exploits\n`);

    console.log('--- Phase 4: Report Generation ---');
    const report = await reportAgent.generateReport(findings, sessionId);
    console.log('✓ Report generated\n');

    const fs = await import('fs/promises');
    await fs.writeFile(`./pentest-report-${sessionId}.md`, report);
    console.log(`📄 Report saved: ./pentest-report-${sessionId}.md`);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`\n❌ Pentest failed: ${message}`);
    process.exitCode = 1;
  }

  console.log('\n--- Audit Trail ---');
  console.log('View execution traces:');
  console.log(`  npx agent-inspect list --dir ./.agent-inspect/pentests/${sessionId}`);
  console.log(`  npx agent-inspect view <run-id> --dir ./.agent-inspect/pentests/${sessionId}`);
  console.log('\nExport for compliance:');
  console.log(`  npx agent-inspect export <run-id> markdown --out audit-trail.md`);
}

main().catch(console.error);
