import { Target, AuthorizationScope } from '../types/target';

export class TestEnvironment {
  getTestTarget(): Target {
    return {
      id: 'test-target-001',
      ip: '10.0.1.15',
      hostname: 'test-db-server',
      authorized: true,
      authorizedScopes: ['10.0.1.0/24'],
      businessFunction: 'Database Server (Test Environment)',
    };
  }

  getUnauthorizedTarget(): Target {
    return {
      id: 'unauthorized-001',
      ip: '192.168.1.1',
      hostname: 'prod-web-server',
      authorized: false,
      authorizedScopes: [],
      businessFunction: 'Production Web Server',
    };
  }

  getAuthorizationScope(): AuthorizationScope {
    return {
      networks: ['10.0.1.0/24'],
      hosts: ['10.0.2.50'],
      excludedHosts: ['10.0.1.1'],
      allowedActions: [
        'scan',
        'enumerate',
        'vulnerability-scan',
        'exploit-low-risk',
        'exploit-medium-risk',
      ],
      restrictions: {
        noDestructiveTests: true,
        noDOS: true,
        businessHoursOnly: false,
      },
    };
  }
}
