import { step } from 'agent-inspect';
import execa from 'execa';

export interface NmapScanResult {
  openPorts: number[];
  services: Array<{ port: number; service: string; version?: string }>;
  rawOutput: string;
}

export interface ExploitSimulationResult {
  success: boolean;
  exploitName: string;
  target: string;
  evidence: string;
  accessLevel: 'none' | 'user' | 'admin' | 'root';
}

export class SecurityToolsAPI {
  private useMock: boolean;

  constructor(useMock = process.env.MOCK_TOOLS === 'true') {
    this.useMock = useMock;
  }

  async nmapScan(target: string, options: string[] = []): Promise<NmapScanResult> {
    return await step.tool('nmap-scan', async () => {
      console.log(`[TOOL] Running nmap scan on ${target}`);

      if (this.useMock) {
        return this.mockNmapScan(target);
      }

      try {
        const { stdout } = await execa('nmap', [
          '-sV',
          '-T4',
          '--open',
          ...options,
          target,
        ]);
        return this.parseNmapOutput(stdout);
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        console.error(`[TOOL] Nmap scan failed: ${message}`);
        throw error;
      }
    });
  }

  private mockNmapScan(target: string): NmapScanResult {
    const services = [
      { port: 22, service: 'ssh', version: 'OpenSSH 8.2' },
      { port: 80, service: 'http', version: 'nginx 1.18.0' },
    ];
    const rawOutput = services
      .map((s) => `${s.port}/tcp open ${s.service} ${s.version}`)
      .join('\n');

    return {
      openPorts: services.map((s) => s.port),
      services,
      rawOutput: `Nmap scan report for ${target}\n${rawOutput}`,
    };
  }

  private parseNmapOutput(output: string): NmapScanResult {
    const lines = output.split('\n');
    const openPorts: Array<{ port: number; service: string; version?: string }> = [];

    for (const line of lines) {
      const match = line.match(/(\d+)\/tcp\s+open\s+(\S+)\s*(.*)/);
      if (match) {
        openPorts.push({
          port: parseInt(match[1], 10),
          service: match[2],
          version: match[3]?.trim() || undefined,
        });
      }
    }

    return {
      openPorts: openPorts.map((p) => p.port),
      services: openPorts,
      rawOutput: output,
    };
  }

  async simulatedExploit(
    target: string,
    exploitName: string,
    options: Record<string, unknown>
  ): Promise<ExploitSimulationResult> {
    return await step.tool(`execute-${exploitName}`, async () => {
      console.log(`[TOOL] Executing ${exploitName} against ${target}`);
      console.log(`[TOOL] Options: ${JSON.stringify(options)}`);

      await this.delay(100);

      const success = this.useMock ? true : Math.random() > 0.5;

      return {
        success,
        exploitName,
        target,
        evidence: success ? `Successfully executed ${exploitName}` : 'Exploit failed',
        accessLevel: success ? 'user' : 'none',
      };
    });
  }

  private delay(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
