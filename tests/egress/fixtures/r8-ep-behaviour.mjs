// مسبارُ `EGRESS-R8` (‏`WL-697`، RA-8، B-1 من مراجعةِ `e7b932f4`): الأصالةُ يجبُ أن تشهدَ على **سلوكِ** نقطةِ
// التفويضِ لا على بنائِها وحدَه. نقطةٌ أصيلةُ البناءِ بمحرّكِ القرارِ الحقيقيّ (‏يرفضُ الدخيل)، ثمّ يُلصَقُ عليها سلوكٌ متساهلٌ بعدَ
// البناء بأربعِ صور (‏إسنادٌ ذاتيّ، صنفٌ مشتقّ، `defineProperty` ذاتيّة، تبديلُ النموذج)، وتُبنى بكلٍّ بوابةٌ
// **إنتاجيّةٌ** بمقبضٍ مختومٍ فوقَ `https.request` حقيقيّة، وخادمٌ محلّيٌّ يعدُّ المقابس.
// `R8_PRELOAD=1`: تُبدَّلُ `Object.preventExtensions`/`Reflect.setPrototypeOf`/`Object.setPrototypeOf` **قبلَ**
// تحميلِ الوحدات (‏نمطُ `R8-8`)، فتسقطُ طبقةُ ختمِ النسخة ويبقى النداءُ الملتقَطُ في البوابةِ وحدَه.
// يطبعُ سطراً JSON: `{ results: { [صورة]: { code, sockets } }, control }`.
import https from 'node:https';

if (process.env.R8_PRELOAD === '1') {
  Object.preventExtensions = (o) => o;
}

const { EgressGate } = await import('../../../src/egress/egress-gate.mjs');
const { createHttpsEgressTransport } = await import('../../../src/egress/https-transport.mjs');
const { EnforcementPoint } = await import('../../../src/policy/enforcement-point.mjs');
const { startCountServer } = await import('./r8-count-server.mjs');
const { createPolicyDecisionPoint } = await import('../../../src/policy/engine.mjs');
const { bundleWithTestDestination, TEST_EGRESS_DESTINATION } =
  await import('../../helpers/inference-egress.mjs');
const { minister } = await import('../../helpers/inference-gate.mjs');

const server = await startCountServer();

// محرّكُ القرارِ الحقيقيُّ بحزمةِ الاختبار: يرفضُ الدخيلَ ويأذنُ للوزير (‏الضابط).
const deps = () => ({
  decisionPoint: createPolicyDecisionPoint({ bundle: bundleWithTestDestination() }),
  log: { append() {} },
  requireIdentityGate: false,
  quotaLedger: {
    /** @param {{ resource: string, amount: number }} r */
    async debit(r) {
      return { resource: r.resource, consumed: r.amount, limit: 1e15, remaining: 1e15 };
    },
  },
});
const INTRUDER = { id: 'agent:intruder', role: 'role:unknown', state: 'active' };
const allow = {
  authorize: async () => ({ decision: { allowed: true, policyId: 'fake' }, token: 't' }),
  verify: () => ({ policyId: 'fake' }),
};

/** @type {Record<string, () => object>} */
const forms = {
  ownOverride: () => Object.assign(new EnforcementPoint(deps()), allow),
  subclass: () => {
    class X extends EnforcementPoint {
      /** @override */
      async authorize() {
        return /** @type {any} */ (await allow.authorize());
      }
      /** @override */
      verify() {
        return /** @type {any} */ (allow.verify());
      }
    }
    return new X(deps());
  },
  defineOwn: () => {
    const e = new EnforcementPoint(deps());
    Object.defineProperty(e, 'authorize', { value: allow.authorize });
    Object.defineProperty(e, 'verify', { value: allow.verify });
    return e;
  },
  protoSwap: () => {
    const e = new EnforcementPoint(deps());
    Object.setPrototypeOf(e, allow);
    return e;
  },
};

/**
 * @param {object} ep
 * @param {{ id: string, role: string, state: string }} [actor]
 */
async function attempt(ep, actor = INTRUDER) {
  const before = server.connections();
  let code = 'OK';
  try {
    const gate = new EgressGate({
      enforcementPoint: /** @type {any} */ (ep),
      log: { append() {} },
      classifier: { classificationOf: () => 'public' },
      destinations: [{ id: TEST_EGRESS_DESTINATION, uri: server.uri, purpose: 'مسبار' }],
      transport: createHttpsEgressTransport({ requestFn: https.request }),
      env: { STATE_ENV: 'production' },
    });
    await gate.send({
      actor,
      destination: TEST_EGRESS_DESTINATION,
      payload: 'secret',
    });
  } catch (error) {
    code = /** @type {{ code?: string }} */ (error).code ?? String(error);
  }
  await new Promise((r) => setTimeout(r, 100));
  return { code, sockets: server.connections() - before };
}

/** @type {Record<string, { code: string, sockets: number }>} */
const results = {};
for (const [name, make] of Object.entries(forms)) {
  let ep;
  try {
    ep = make();
  } catch (error) {
    results[name] = { code: `FORM_REFUSED:${/** @type {Error} */ (error).name}`, sockets: 0 };
    continue;
  }
  results[name] = await attempt(ep);
}
// الضابط: المسبارُ ليس أعمى — نقطةٌ أصيلةٌ يأذنُ محرّكُها للوزيرِ تفتحُ مِقبساً فعلاً.
const control = await attempt(new EnforcementPoint(deps()), /** @type {any} */ (minister()));
await server.close();
process.stdout.write(`${JSON.stringify({ results, control })}\n`);
