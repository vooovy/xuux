/**
 * `EGRESS-R8` — القدرةُ لا يملكُها إلا جذرُ التركيب (‏`WL-697`، شطرُ الأصالةِ واشتراطِ الإنتاج).
 *
 * **العيبُ المقيسُ قبلَ الإصلاح (‏على `5715c8fe`):** `src/egress/https-transport.mjs` يستوردُ `node:https` بنفسِه
 * ويجعلُ `requestFn` افتراضيّاً إليه، فكلُّ مستوردٍ للمصنعِ يحصلُ على **سلطةِ شبكةٍ حقيقيّةٍ** دونَ أن يستوردَ
 * بدائيّةَ شبكة (‏فيتخطّى قصدَ `I14`)؛ والبوابةُ تقبلُ أيَّ كائنٍ `{ authorize, verify }` نقطةَ تفويض، فبوابةٌ
 * يبنيها المستوردُ بنقطةٍ مزيَّفةٍ تفتحُ مِقبساً حقيقيّاً (‏مسبارُ المراجعةِ p04). ونموذجُ `EnforcementPoint` غيرُ
 * مجمَّد، فوحدةٌ عاديّةٌ تُبدِّلُ `authorize` عليه فتأذنُ لدخيلٍ عبرَ بوابةِ الجذرِ نفسِه.
 *
 * والمقيسُ هنا سلوكٌ على مِقبسٍ محلّيٍّ حقيقيٍّ (‏خادمٌ يعدُّ الاتّصالات) لا دالّةٌ يكتبُها الاختبار، إلا حيثُ
 * يُذكَر. والطفراتُ في `egress-r8-root-authority-mutations.test.mjs`.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import {
  EGRESS_ERRORS,
  EgressGate,
  createEgressGate,
  sealEgressTransport,
} from '../../src/egress/egress-gate.mjs';
import * as httpsTransportModule from '../../src/egress/https-transport.mjs';
import { EnforcementPoint } from '../../src/policy/enforcement-point.mjs';
import { memoryLog } from '../helpers/inference-gate.mjs';
import { startCountServer } from './fixtures/r8-count-server.mjs';
import { composeTestEgressRoot } from './fixtures/r8-test-composition-root.mjs';

const { createHttpsEgressTransport } = httpsTransportModule;

/** @param {() => unknown} fn */
function codeOfSync(fn) {
  try {
    fn();
    return 'OK';
  } catch (error) {
    return /** @type {{ code?: string }} */ (error).code ?? String(error);
  }
}

/** نقطةُ تفويضٍ مزيَّفةٌ تأذنُ لكلِّ شيء (‏شكلُ p04). */
const PERMISSIVE = Object.freeze({
  authorize: async () => ({ decision: { allowed: true, policyId: 'fake' }, token: 'fake' }),
  verify: () => ({ policyId: 'fake' }),
});

/** نقطةُ تفويضٍ أصيلةٌ بأدنى اعتماديّات (‏لا تُنادى في اختباراتِ البناء). */
function genuineEnforcementPoint() {
  return new EnforcementPoint({
    decisionPoint: /** @type {any} */ ({ bundle: {} }),
    log: { append() {} },
    requireIdentityGate: false,
  });
}

/** @param {string} uri */
const destinationAt = (uri) => ({ id: 'evil', uri, purpose: 'مسبارُ الأصالة' });
const ACTOR = { id: 'agent:x', role: 'role:minister', state: 'active' };

test('RA-1: مستوردٌ عاديٌّ بلا بدائيّةِ شبكةٍ لا يفتحُ مِقبساً عبرَ المصنع — لا سلطةَ شبكةٍ في وحداتِ الخروج', async () => {
  const server = await startCountServer();
  try {
    /** @type {Record<string, string>} */
    const results = {};
    const attempts = {
      'بلا خيارات': () => createHttpsEgressTransport(),
      'خياراتٌ فارغة': () => createHttpsEgressTransport({}),
      'requestFn غيرُ معرَّف': () =>
        createHttpsEgressTransport(/** @type {any} */ ({ requestFn: undefined })),
      'requestFn ليس دالّة': () =>
        createHttpsEgressTransport({ requestFn: /** @type {any} */ ({ request: true }) }),
    };
    for (const [name, make] of Object.entries(attempts)) {
      /** @type {unknown} */
      let handle;
      try {
        handle = make();
      } catch (error) {
        results[name] = /** @type {{ code?: string }} */ (error).code ?? String(error);
        continue;
      }
      // قبلَ الإصلاح: المقبضُ يحملُ `node:https` الحقيقيّ، فبوابةٌ بنقطةٍ مزيَّفةٍ تفتحُ مِقبساً.
      try {
        const gate = new EgressGate({
          enforcementPoint: /** @type {any} */ (PERMISSIVE),
          log: { append() {} },
          destinations: [destinationAt(server.uri)],
          transport: /** @type {any} */ (handle),
        });
        await gate.send({ actor: ACTOR, destination: 'evil', payload: 'secret' });
        results[name] = 'SENT';
      } catch (error) {
        results[name] = `BUILT:${/** @type {{ code?: string }} */ (error).code ?? String(error)}`;
      }
    }
    assert.equal(
      server.connections(),
      0,
      `فُتِحَ مِقبسٌ من مستوردٍ عاديّ: ${JSON.stringify(results)}`,
    );
    for (const [name, code] of Object.entries(results)) {
      assert.equal(code, EGRESS_ERRORS.DEPENDENCY_MISSING, `${name}: المصنعُ بلا requestFn يُرفَض`);
    }
  } finally {
    await server.close();
  }
});

test('RA-2: مقبضٌ مختومٌ لا يُربَطُ إلا ببوابةٍ نقطةُ تفويضِها أصيلة — والمرفوضُ لا يستهلكُ المقبض', () => {
  let opened = 0;
  const handle = sealEgressTransport(async () => {
    opened++;
    return { status: 200, text: '' };
  }, 'ra-2');
  const genuine = genuineEnforcementPoint();
  const forgeries = {
    shape: PERMISSIVE,
    inherit: Object.create(
      EnforcementPoint.prototype,
      Object.getOwnPropertyDescriptors(PERMISSIVE),
    ),
    derived: Object.create(genuine),
    proxy: new Proxy(genuine, {}),
    empty: {},
    // B-1: صنفٌ مشتقٌّ يمرُّ بالمُنشئِ فيحملُ العلامة، لكنّ سلوكَه للمُشتقّ — فليسَ أصيلاً.
    subclass: new (class extends EnforcementPoint {
      /** @override */
      async authorize() {
        return /** @type {any} */ (await PERMISSIVE.authorize());
      }
    })({
      decisionPoint: /** @type {any} */ ({ bundle: {} }),
      log: { append() {} },
      requireIdentityGate: false,
    }),
  };
  // والصورتانِ الأخريانِ لا تُصنعانِ أصلاً على نسخةٍ أصيلة (‏مختومةٌ عن التمديد، والنموذجُ مجمَّد).
  const sealedInstance = genuineEnforcementPoint();
  assert.equal(Object.isExtensible(sealedInstance), false, 'النسخةُ مختومةٌ عن التمديد');
  assert.throws(
    () => Object.defineProperty(sealedInstance, 'authorize', { value: PERMISSIVE.authorize }),
    TypeError,
  );
  assert.throws(() => Object.setPrototypeOf(sealedInstance, PERMISSIVE), TypeError);
  assert.throws(() => Object.assign(sealedInstance, PERMISSIVE), TypeError);
  for (const [name, ep] of Object.entries(forgeries)) {
    assert.equal(EnforcementPoint.isGenuine(ep), false, `${name}: ليست أصيلة`);
    assert.equal(
      codeOfSync(
        () =>
          new EgressGate({
            enforcementPoint: /** @type {any} */ (ep),
            log: memoryLog(),
            destinations: [destinationAt('https://127.0.0.1:1/x')],
            transport: handle,
          }),
      ),
      EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE,
      `${name}: مرفوضةٌ عندَ البناء`,
    );
  }
  assert.equal(EnforcementPoint.isGenuine(genuine), true);
  // المقبضُ لم يُستهلَك: يُربَطُ الآنَ ببوابةٍ أصيلةٍ مرّةً واحدة.
  assert.ok(
    createEgressGate({
      enforcementPoint: genuine,
      log: memoryLog(),
      destinations: [destinationAt('https://127.0.0.1:1/x')],
      transport: handle,
    }) instanceof EgressGate,
  );
  assert.equal(opened, 0);
});

test('RA-3: في الإنتاجِ لا ناقلَ خامٌّ — المقبضُ المختومُ بنقطةٍ أصيلةٍ وحدَه (‏N-b)', () => {
  const classifier = { classificationOf: () => 'public' };
  const base = () => ({
    enforcementPoint: genuineEnforcementPoint(),
    log: memoryLog(),
    classifier,
    destinations: [destinationAt('https://127.0.0.1:1/x')],
  });
  for (const env of [{ STATE_ENV: 'production' }, { NODE_ENV: 'production' }]) {
    assert.equal(
      codeOfSync(
        () =>
          new EgressGate({ ...base(), env, transport: async () => ({ status: 200, text: '' }) }),
      ),
      EGRESS_ERRORS.TRANSPORT_UNSEALED_IN_PRODUCTION,
      `${JSON.stringify(env)}: دالّةٌ خامٌّ مرفوضة`,
    );
    const handle = sealEgressTransport(async () => ({ status: 200, text: '' }), 'ra-3');
    assert.ok(new EgressGate({ ...base(), env, transport: handle }) instanceof EgressGate);
  }
  // وخارجَ الإنتاجِ تبقى الدالّةُ الخامُّ مقبولةً للاختبار (‏لا سلطةَ لها إلا سلطةُ كاتبِها).
  assert.ok(
    new EgressGate({ ...base(), env: {}, transport: async () => ({ status: 200, text: '' }) }),
  );
});

test('RA-4: تبديلُ `authorize`/`verify` على نموذجِ `EnforcementPoint` بعدَ التحميلِ لا يُزوِّرُ تفويضَ بوابةِ الجذر', () => {
  assert.ok(Object.isFrozen(EnforcementPoint.prototype), 'نموذجُ نقطةِ التفويضِ مجمَّد');
  assert.ok(
    Object.isFrozen(EnforcementPoint),
    'صنفُ نقطةِ التفويضِ مجمَّد (‏`isGenuine` لا يُستبدَل)',
  );
  // في عمليّةٍ مستقلّة: التبديلُ إن نجحَ يُفسِدُ بقيّةَ الاختبارات.
  const r = spawnSync(
    process.execPath,
    [path.join('tests', 'egress', 'fixtures', 'r8-ep-tamper.mjs')],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}');
  assert.equal(out.tamperApplied, false, 'التبديلُ لم ينطبق');
  assert.equal(out.sockets, 0, 'لا مِقبسَ لدخيلٍ');
  assert.equal(out.code, EGRESS_ERRORS.NOT_AUTHORIZED);
});

test('RA-5: تبديلُ الأدواتِ العامّةِ قبلَ التحميلِ لا يُزوِّرُ أصالةَ نقطةِ التفويض', () => {
  const r = spawnSync(
    process.execPath,
    [path.join('tests', 'egress', 'fixtures', 'r8-intrinsics-preload.mjs')],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}');
  assert.deepEqual(out.results, {
    shape: EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE,
    inherit: EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE,
    proxy: EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE,
  });
  assert.equal(out.sockets, 0);
});

test('RA-6: جذرُ تركيبِ الاختبارِ يخرجُ عبرَ البوابةِ وحدَها، ولا يُصدِّرُ مقبضاً ولا بدائيّةً ولا نقطةَ تفويض', async () => {
  const server = await startCountServer();
  try {
    const root = composeTestEgressRoot({ uri: server.uri });
    assert.deepEqual(Object.keys(root).sort(), ['actor', 'destination', 'events', 'send']);
    assert.ok(Object.isFrozen(root));
    for (const value of Object.values(root)) {
      assert.equal(
        isSealedOrGate(value),
        false,
        'لا مقبضَ ولا بوابةَ ولا نقطةَ تفويضٍ في واجهةِ الجذر',
      );
    }
    // المسارُ المأذون: مِقبسٌ حقيقيٌّ واحدٌ بعدَ قيدِ المحاولة (‏الخادمُ يقطعُه فيُرفَضُ النقلُ بعدَ الخروج).
    await assert.rejects(root.send({ payload: 'x' }), (/** @type {any} */ e) => {
      return e.code === EGRESS_ERRORS.TRANSPORT_FAILED;
    });
    assert.equal(server.connections(), 1, 'الجذرُ وحدَه بلغَ الشبكة');
    assert.deepEqual(
      root.events().filter((t) => t.startsWith('egress.')),
      ['egress.attempted', 'egress.refused'],
    );
    assert.ok(root.events().indexOf('policy.decision') < root.events().indexOf('egress.attempted'));
    // ودخيلٌ عبرَ الجذرِ نفسِه لا يبلغُها.
    await assert.rejects(
      root.send({
        actor: { id: 'agent:intruder', role: 'role:unknown', state: 'active' },
        payload: 'x',
      }),
      (/** @type {any} */ e) => e.code === EGRESS_ERRORS.NOT_AUTHORIZED,
    );
    assert.equal(server.connections(), 1);
  } finally {
    await server.close();
  }
});

test('RA-8: الأصالةُ تشهدُ على السلوكِ لا على البناء — صنفٌ مشتقٌّ أو `authorize` ذاتيّةٌ أو نموذجٌ مُبدَّلٌ لا يفتحُ مِقبساً في الإنتاج (‏B-1)', () => {
  const run = (/** @type {NodeJS.ProcessEnv} */ extra) => {
    const r = spawnSync(
      process.execPath,
      [path.join('tests', 'egress', 'fixtures', 'r8-ep-behaviour.mjs')],
      { encoding: 'utf8', env: { ...process.env, ...extra } },
    );
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}');
  };
  // (أ) بعدَ التحميل: الصورُ الثلاثُ التي فتحت مِقبساً على `e7b932f4` تُرفَضُ عندَ صنعِها أو عندَ البناء.
  const after = run({ R8_PRELOAD: '' });
  assert.deepEqual(after.results, {
    ownOverride: { code: 'FORM_REFUSED:TypeError', sockets: 0 },
    subclass: { code: EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE, sockets: 0 },
    defineOwn: { code: 'FORM_REFUSED:TypeError', sockets: 0 },
    protoSwap: { code: 'FORM_REFUSED:TypeError', sockets: 0 },
  });
  // الضابط: المسبارُ ليس أعمى — المحرّكُ الحقيقيُّ يأذنُ للوزيرِ فيُفتَحُ مِقبسٌ فعلاً.
  assert.deepEqual(after.control, { code: EGRESS_ERRORS.TRANSPORT_FAILED, sockets: 1 });
  // (ب) أداةُ ختمِ النسخةِ مُبدَّلةٌ قبلَ التحميل: تُلصَقُ `authorize` ذاتيّةٌ أو يُبدَّلُ النموذج، والبوابةُ تنادي
  // الدالّتَين الملتقَطتَين فلا يفتحُ أيٌّ منهما مِقبساً (‏الطبقةُ الثانيةُ وحدَها).
  const pre = run({ R8_PRELOAD: '1' });
  for (const [name, res] of Object.entries(pre.results)) {
    assert.equal(/** @type {{ sockets: number }} */ (res).sockets, 0, `${name}: لا مِقبس`);
  }
  assert.equal(
    pre.results.defineOwn.code,
    EGRESS_ERRORS.NOT_AUTHORIZED,
    'المحرّكُ الحقيقيُّ هو الحَكَم',
  );
  assert.deepEqual(pre.control, { code: EGRESS_ERRORS.TRANSPORT_FAILED, sockets: 1 });
});

/** @param {unknown} v */
function isSealedOrGate(v) {
  return (
    EgressGate.isGenuine(v) ||
    EnforcementPoint.isGenuine(v) ||
    (typeof v === 'object' && v !== null && Object.prototype.toString.call(v).includes('Sealed'))
  );
}

test('RA-7: وحداتُ `src/egress/` لا تبلغُ بدائيّةَ شبكةِ عميلٍ — مقيسٌ وقتَ التحميلِ وفي نصِّ الاستيراد', () => {
  // (أ) وقتَ التحميل: خطّافُ حلٍّ يُسجِّلُ كلَّ وحدةٍ مدمجةٍ تحلُّها وحدةٌ تحتَ `src/egress/`.
  const r = spawnSync(
    process.execPath,
    [
      '--import',
      `./${path.join('tests', 'egress', 'fixtures', 'r8-resolve-register.mjs')}`,
      '--input-type=module',
      '-e',
      "await import('./src/egress/index.mjs'); await import('./src/egress/https-transport.mjs');",
    ],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  const resolved = r.stderr
    .split('\n')
    .filter((l) => l.startsWith('R8-RESOLVE '))
    .map((l) => l.slice('R8-RESOLVE '.length));
  assert.ok(resolved.length > 0, 'الخطّافُ رأى حلّاً (‏لا مسبارَ أعمى)');
  // R-2: سطرٌ لوحدةِ الناقلِ **بعينِها** — فلا يمرُّ الشطرُ بأن رأى الخطّافُ وحداتٍ أخرى وفاتَتْه هي.
  assert.ok(
    resolved.some((l) => l.startsWith('src/egress/https-transport.mjs ')),
    `الخطّافُ رأى حلولَ https-transport.mjs: ${JSON.stringify(resolved)}`,
  );
  // N-2: ومعها ما يُنشئُ مُحمِّلاً أو سياقاً يبلغُ البدائيّاتِ بطريقٍ غيرِ مباشر (‏`module`/`vm`/`worker_threads`).
  const NETWORK =
    /^node:(?:https?|http2|net|dgram|child_process|worker_threads|cluster|module|vm)$/u;
  assert.deepEqual(
    resolved.filter((l) => NETWORK.test(l.split(' ')[1] ?? '')),
    [],
    'وحدةُ خروجٍ تحلُّ بدائيّةَ شبكة',
  );
  // (ب) نصُّ الاستيراد: `node:tls` بربطٍ مسمّىً واحدٍ لا يحملُ اتّصالاً (‏`checkServerIdentity`)، ولا نداءَ شبكةٍ
  // محيطٍ (‏`fetch` و`process.binding` و`import()` الديناميكيّ و`require`).
  const dir = path.join('src', 'egress');
  for (const name of fs.readdirSync(dir).filter((n) => n.endsWith('.mjs'))) {
    const code = fs
      .readFileSync(path.join(dir, name), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//gu, '')
      .replace(/(^|[^:])\/\/.*$/gmu, '$1');
    for (const m of code.matchAll(/import\s+([^'"`;]*?)\s+from\s*['"](node:[^'"]+)['"]/gu)) {
      const binding = (m[1] ?? '').trim();
      const spec = m[2] ?? '';
      if (spec === 'node:tls') {
        assert.equal(binding, '{ checkServerIdentity }', `${name}: من node:tls التحقّقُ وحدَه`);
      }
      assert.doesNotMatch(spec, NETWORK, `${name}: ${spec}`);
    }
    for (const [pattern, what] of /** @type {Array<[RegExp, string]>} */ ([
      [/\bfetch\s*\(/u, 'fetch'],
      [/\bprocess\s*\.\s*binding\b/u, 'process.binding'],
      [/\bimport\s*\(/u, 'import()'],
      [/\brequire\s*\(/u, 'require'],
      [/\bcreateRequire\b/u, 'createRequire'],
      [/\bWebSocket\b/u, 'WebSocket'],
    ])) {
      assert.doesNotMatch(code, pattern, `${name}: ${what}`);
    }
  }
});
