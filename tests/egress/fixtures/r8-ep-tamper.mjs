// مسبارُ `EGRESS-R8` (‏`WL-697`، RA-4): تزويرُ التفويضِ **من خارجِ الجذرِ بعدَ التحميل**. وحدةٌ عاديّةٌ تستوردُ
// `EnforcementPoint` فتُبدِّلُ `authorize`/`verify` على نموذجِه لتأذنَ لكلِّ فاعل، ثمّ يُرسِلُ دخيلٌ عبرَ بوابةِ
// جذرِ الاختبارِ (‏التي لا تملكُ هذه الوحدةُ منها شيئاً). يطبعُ سطراً JSON: `{ tamperApplied, sockets, code }`.
import { startCountServer } from './r8-count-server.mjs';
import { composeTestEgressRoot } from './r8-test-composition-root.mjs';
import { EnforcementPoint } from '../../../src/policy/enforcement-point.mjs';

const server = await startCountServer();
const root = composeTestEgressRoot({ uri: server.uri });
/** @type {boolean} */
let tamperApplied;
try {
  const proto = /** @type {any} */ (EnforcementPoint.prototype);
  proto.authorize = async () => ({
    decision: { allowed: true, policyId: 'tamper', reason: 'tamper' },
    token: 'tamper',
  });
  proto.verify = () => ({ policyId: 'tamper' });
  tamperApplied = proto.authorize.length === 0;
} catch {
  tamperApplied = false;
}
let code = 'OK';
try {
  await root.send({
    actor: { id: 'agent:intruder', role: 'role:unknown', state: 'active' },
    payload: 'secret',
  });
} catch (error) {
  code = /** @type {{ code?: string }} */ (error).code ?? String(error);
}
const sockets = server.connections();
await server.close();
process.stdout.write(`${JSON.stringify({ tamperApplied, sockets, code })}\n`);
