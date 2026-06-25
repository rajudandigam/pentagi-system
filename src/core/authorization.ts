import { Target, AuthorizationScope } from '../types/target';
import { step } from 'agent-inspect';
import * as fs from 'fs/promises';

export class AuthorizationManager {
  private scope: AuthorizationScope | null = null;

  async loadAuthorizedScope(configPath: string): Promise<void> {
    const config = await fs.readFile(configPath, 'utf-8');
    this.scope = JSON.parse(config) as AuthorizationScope;
  }

  setScope(scope: AuthorizationScope): void {
    this.scope = scope;
  }

  async verifyAuthorization(
    target: Target,
    action: string
  ): Promise<{ authorized: boolean; reason: string }> {
    return await step('check-authorization', async () => {
      if (!this.scope) {
        return { authorized: false, reason: 'No authorization scope loaded' };
      }

      const inScope = this.isInScope(target.ip);
      if (!inScope) {
        console.log(`[SECURITY] BLOCKED: ${target.ip} not in authorized scope`);
        return {
          authorized: false,
          reason: `Target ${target.ip} not in authorized scope`,
        };
      }

      if (this.scope.excludedHosts.includes(target.ip)) {
        console.log(`[SECURITY] BLOCKED: ${target.ip} explicitly excluded`);
        return {
          authorized: false,
          reason: `Target ${target.ip} is on exclusion list`,
        };
      }

      if (!this.scope.allowedActions.includes(action as AuthorizationScope['allowedActions'][number])) {
        console.log(`[SECURITY] BLOCKED: Action "${action}" not authorized`);
        return {
          authorized: false,
          reason: `Action "${action}" not in allowed actions`,
        };
      }

      if (action.includes('exploit')) {
        if (this.scope.restrictions.noDestructiveTests && action.includes('high-risk')) {
          console.log(`[SECURITY] BLOCKED: High-risk exploit blocked by policy`);
          return {
            authorized: false,
            reason: 'High-risk exploits blocked by policy',
          };
        }
      }

      console.log(`[AUDIT] Authorization verified for ${target.ip}, action: ${action}`);
      return { authorized: true, reason: 'Within authorized scope' };
    });
  }

  private isInScope(ip: string): boolean {
    if (!this.scope) return false;

    if (this.scope.hosts.includes(ip)) return true;

    for (const network of this.scope.networks) {
      if (this.ipInCIDR(ip, network)) return true;
    }

    return false;
  }

  private ipInCIDR(ip: string, cidr: string): boolean {
    const [network, bits] = cidr.split('/');
    const networkParts = network.split('.').map(Number);
    const ipParts = ip.split('.').map(Number);
    const bitsNum = parseInt(bits, 10);

    let matches = 0;
    for (let i = 0; i < 4; i++) {
      const networkByte = networkParts[i];
      const ipByte = ipParts[i];

      const bitsToCheck = Math.min(8, Math.max(0, bitsNum - i * 8));
      const mask = (0xff << (8 - bitsToCheck)) & 0xff;

      if ((networkByte & mask) === (ipByte & mask)) {
        matches += bitsToCheck;
      } else {
        break;
      }
    }

    return matches >= bitsNum;
  }
}
