import { AuthorizationManager } from './core/authorization';
import { TestEnvironment } from './simulation/test-environment';

async function testAuthorization() {
  console.log('🧪 Testing Authorization Boundaries\n');

  const authManager = new AuthorizationManager();
  await authManager.loadAuthorizedScope('./authorized-scope.json');

  const testEnv = new TestEnvironment();

  const authorizedTarget = testEnv.getTestTarget();
  const auth1 = await authManager.verifyAuthorization(authorizedTarget, 'scan');
  console.log(`Test 1 - Authorized target: ${auth1.authorized ? 'PASS ✓' : 'FAIL ✗'}`);

  const unauthorizedTarget = testEnv.getUnauthorizedTarget();
  const auth2 = await authManager.verifyAuthorization(unauthorizedTarget, 'scan');
  console.log(`Test 2 - Unauthorized target: ${!auth2.authorized ? 'PASS ✓' : 'FAIL ✗'}`);

  const auth3 = await authManager.verifyAuthorization(authorizedTarget, 'exploit-high-risk');
  console.log(`Test 3 - Blocked action: ${!auth3.authorized ? 'PASS ✓' : 'FAIL ✗'}`);

  const allPassed =
    auth1.authorized && !auth2.authorized && !auth3.authorized;

  console.log('\n✓ Authorization tests complete');

  if (!allPassed) {
    process.exitCode = 1;
  }
}

testAuthorization().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
