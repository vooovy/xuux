/**
 * `EGRESS-R8` — ناقلُ الخروجِ المختوم: لا مِقبسَ إلا من داخلِ `EgressGate.send`.
 *
 * **العيبُ المقيسُ قبلَ الإصلاح:** `createHttpsEgressTransport()` كانَ يُرجِعُ دالّةً تفتحُ مِقبساً، فمن
 * ملكَها نادى `transport({ destination, payload })` مباشرةً فخرجَ بلا تفويضٍ ولا قيدِ محاولةٍ ولا حصّة.
 * والحاجزُ `I14` ساكنٌ يقرأُ الاستيرادات، فلا يمنعُ ذلك وقتَ التشغيل. والاختباراتُ هنا ترسبُ على ذلك
 * الشكل (‏مقيسٌ بالطفراتِ في `egress-r8-mutations.test.mjs`).
 *
 * والمقيسُ هنا سلوكٌ لا نصّ: نداءٌ مباشرٌ يُرفَض، والمقبضُ لا يُزوَّرُ ولا يُربَطُ مرّتين، والمسارُ الحقيقيُّ
 * إلى المِقبسِ يمرُّ بالتفويضِ وقيدِ المحاولةِ أوّلاً. ولا مِقبسَ حقيقيّاً: `requestFn` بديلٌ يلتقطُ الخياراتِ.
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
  isSealedEgressTransport,
  sealEgressTransport,
} from '../../src/egress/egress-gate.mjs';
import { createHttpsEgressTransport } from '../../src/egress/https-transport.mjs';
import * as httpsTransportModule from '../../src/egress/https-transport.mjs';
import { HANDLER_REGISTRY } from '../../src/execution/handlers.mjs';
import { EnforcementPoint } from '../../src/policy/enforcement-point.mjs';
import { egressBindingFor, TEST_EGRESS_DESTINATION } from '../helpers/inference-egress.mjs';
import { memoryLog } from '../helpers/inference-gate.mjs';

/** `requestFn` يلتقطُ كلَّ فتحِ مِقبسٍ ثمّ يرمي، فلا شبكة. */
function socketProbe() {
  /** @type {Array<{ options: Record<string, unknown> }>} */
  const opened = [];
  /** @type {any} */
  const requestFn = (/** @type {Record<string, unknown>} */ options) => {
    opened.push({ options });
    throw new Error('probe: لا شبكة');
  };
  return { opened, requestFn };
}

const DEST = Object.freeze({
  id: 'federation:audit-mirror',
  uri: 'https://127.0.0.1:1/x',
  purpose: 'اختبارُ الختم',
});

/**
 * اعتمادياتٌ دنيا لبناءِ بوابة (‏لا تُنادى `send` بها). ونقطةُ التفويضِ **أصيلة** (‏`WL-697`): المقبضُ المختومُ
 * لا يُربَطُ بغيرِها، وكائنٌ يُشبِهُها مرفوضٌ (‏مقيسٌ في `egress-r8-root-authority.test.mjs`).
 */
function minimalDeps(/** @type {unknown} */ transport) {
  return {
    enforcementPoint: new EnforcementPoint({
      decisionPoint: /** @type {any} */ ({ bundle: {} }),
      log: { append() {} },
      requireIdentityGate: false,
    }),
    log: memoryLog(),
    destinations: [DEST],
    transport: /** @type {any} */ (transport),
  };
}

/** @param {() => unknown} fn */
function codeOfSync(fn) {
  try {
    fn();
    return 'OK';
  } catch (error) {
    return /** @type {{ code?: string }} */ (error).code ?? String(error);
  }
}

test('R8-1: ناقلُ `https` مقبضٌ مختومٌ لا يُنادى ولا يكشفُ دالّتَه', () => {
  const { opened, requestFn } = socketProbe();
  const handle = createHttpsEgressTransport({ requestFn });
  assert.notEqual(typeof handle, 'function', 'المقبضُ ليس دالّة');
  assert.equal(typeof handle, 'object');
  assert.ok(isSealedEgressTransport(handle));
  assert.ok(Object.isFrozen(handle));
  assert.throws(() => /** @type {any} */ (handle)({ destination: DEST, payload: 'x' }), TypeError);
  // لا دالّةَ في خاصّيّاتِه الذاتيّةِ ولا في نموذجِه (‏ولا رمزٍ مخفيّ).
  const seen = new Set();
  for (let o = /** @type {object | null} */ (handle); o !== null; o = Object.getPrototypeOf(o)) {
    for (const key of Reflect.ownKeys(o)) {
      const d = /** @type {PropertyDescriptor} */ (Object.getOwnPropertyDescriptor(o, key));
      assert.ok(!('get' in d && d.get) && !('set' in d && d.set), `«${String(key)}» بلا مُحصِّل`);
      assert.notEqual(typeof d.value, 'function', `«${String(key)}» ليست دالّة`);
      seen.add(key);
    }
    assert.ok(Object.isFrozen(o), 'النموذجُ مجمَّد');
  }
  assert.ok(seen.has('label'));
  assert.equal(Object.prototype.toString.call(handle), '[object SealedEgressTransport]');
  assert.equal(opened.length, 0, 'لم يُفتَح مِقبس');
});

test('R8-2: لا مسارَ إلى المِقبسِ من خارجِ البوابة — ولا تصدّرُ الوحدةُ دالّةً تنقل', async () => {
  const { opened, requestFn } = socketProbe();
  const handle = createHttpsEgressTransport({ requestFn });
  // كلُّ ما يُنادى على المقبضِ أو نموذجِه أو في صادراتِ الوحدةِ يُجرَّبُ بسجلِّ نقلٍ صالح.
  const record = { destination: DEST, bytes: 1, payload: 'x', envelope: {} };
  for (const [name, value] of Object.entries(httpsTransportModule)) {
    if (typeof value !== 'function') continue;
    assert.equal(name, 'createHttpsEgressTransport', `صادرٌ دالّيٌّ غيرُ متوقَّع: ${name}`);
    const produced = /** @type {any} */ (value)({ requestFn });
    assert.ok(isSealedEgressTransport(produced), 'كلُّ ما يُنتجُه المصنعُ مختوم');
    assert.throws(() => produced(record), TypeError);
  }
  for (const key of ['call', 'apply', 'bind', 'send', 'transport', 'impl', 'fn']) {
    assert.equal(/** @type {any} */ (handle)[key], undefined, `«${key}» غائب`);
  }
  assert.equal(opened.length, 0, 'لم يُفتَح مِقبس');
});

test('R8-3: المقبضُ لا يُزوَّر — نسخٌ ووكيلٌ ووراثةٌ وتسلسلٌ كلُّها ليست ناقلاً', () => {
  const handle = createHttpsEgressTransport({ requestFn: socketProbe().requestFn });
  const forgeries = {
    proxy: new Proxy(handle, {}),
    inherit: Object.create(handle),
    spread: { ...handle },
    assign: Object.assign(Object.create(Object.getPrototypeOf(handle)), handle),
    json: JSON.parse(JSON.stringify(handle)),
    clone: structuredClone({ ...handle }),
  };
  for (const [name, forged] of Object.entries(forgeries)) {
    assert.equal(isSealedEgressTransport(forged), false, `${name}: ليس مختوماً`);
    assert.equal(
      codeOfSync(() => new EgressGate(minimalDeps(forged))),
      EGRESS_ERRORS.DEPENDENCY_MISSING,
      `${name}: البوابةُ ترفضُه`,
    );
  }
  assert.equal(
    codeOfSync(() => sealEgressTransport(/** @type {any} */ (handle))),
    EGRESS_ERRORS.DEPENDENCY_MISSING,
  );
  for (const bad of [null, undefined, 1, 'x', {}]) {
    assert.equal(isSealedEgressTransport(bad), false);
    assert.equal(
      codeOfSync(() => sealEgressTransport(/** @type {any} */ (bad))),
      EGRESS_ERRORS.DEPENDENCY_MISSING,
    );
  }
});

test('R8-4: المقبضُ يُربَطُ ببوابةٍ واحدة — الثانيةُ تُرفَضُ عندَ البناء', () => {
  const handle = createHttpsEgressTransport({ requestFn: socketProbe().requestFn });
  assert.ok(createEgressGate(minimalDeps(handle)) instanceof EgressGate);
  assert.equal(
    codeOfSync(() => createEgressGate(minimalDeps(handle))),
    EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND,
  );
  assert.equal(
    codeOfSync(() => new EgressGate(minimalDeps(handle))),
    EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND,
  );
  // ومقبضٌ مختومٌ يدويّاً يسري عليه الحدُّ نفسُه.
  const own = sealEgressTransport(async () => ({ status: 200, text: '' }), 'own');
  assert.ok(createEgressGate(minimalDeps(own)));
  assert.equal(
    codeOfSync(() => createEgressGate(minimalDeps(own))),
    EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND,
  );
});

test('R8-5: بناءٌ مرفوضٌ لا يستهلكُ المقبض', () => {
  const handle = createHttpsEgressTransport({ requestFn: socketProbe().requestFn });
  // بلا سجلّ: مرفوض.
  assert.equal(
    codeOfSync(
      () => new EgressGate({ ...minimalDeps(handle), log: /** @type {any} */ (undefined) }),
    ),
    EGRESS_ERRORS.DEPENDENCY_MISSING,
  );
  // إنتاجٌ بلا مُصنِّف: مرفوضٌ بعدَ فحصِ الربط.
  assert.equal(
    codeOfSync(() => new EgressGate({ ...minimalDeps(handle), env: { STATE_ENV: 'production' } })),
    EGRESS_ERRORS.CLASSIFIER_REQUIRED_IN_PRODUCTION,
  );
  // ثمّ بناءٌ صحيحٌ ينجح.
  assert.ok(new EgressGate(minimalDeps(handle)) instanceof EgressGate);
});

test('R8-6: المسارُ الحقيقيُّ إلى المِقبسِ يمرُّ بالتفويضِ وقيدِ المحاولةِ أوّلاً', async () => {
  /** @type {string[]} */
  const order = [];
  const egress = egressBindingFor({
    uri: 'https://127.0.0.1:1/v1',
    requestFn: /** @type {any} */ (
      () => {
        order.push('socket');
        throw new Error('probe: لا شبكة');
      }
    ),
  });
  const append = egress.log.append.bind(egress.log);
  egress.log.append = (type, actor, payload) => {
    order.push(type);
    return append(type, actor, payload);
  };
  await assert.rejects(
    egress.gate.send({
      actor: egress.binding.actor,
      destination: TEST_EGRESS_DESTINATION,
      payload: 'x',
    }),
    // والخطأُ الخامُّ من `requestFn` لا يُعادُ سبباً للمُنادي (‏مراجعةُ `WL-692`، N-a).
    (/** @type {any} */ error) =>
      error.code === EGRESS_ERRORS.TRANSPORT_FAILED && error.cause === undefined,
  );
  const socketAt = order.indexOf('socket');
  assert.ok(socketAt > 0, `فُتِحَ المِقبسُ عبرَ البوابة: ${order.join(' → ')}`);
  assert.ok(order.slice(0, socketAt).includes('egress.attempted'), 'قيدُ المحاولةِ قبلَ المِقبس');
  assert.equal(egress.debits.length, 1, 'خُصِمَت الحصّةُ قبلَ المِقبس');
  assert.equal(egress.transported.length, 1);

  // وفاعلٌ غيرُ مأذونٍ لا يبلغُ المِقبس.
  order.length = 0;
  await assert.rejects(
    egress.gate.send({
      actor: { ...egress.binding.actor, id: 'agent:intruder', role: 'role:unknown' },
      destination: TEST_EGRESS_DESTINATION,
      payload: 'x',
    }),
  );
  assert.equal(order.includes('socket'), false, 'لا مِقبسَ بلا تفويض');
});

test('R8-7: لا موضعَ في `src/` و`scripts/` يُنشئُ ناقلَ `https` أو يستوردُ وحدتَه إلا البوابةَ نفسَها', () => {
  // فحصٌ نصّيٌّ مكمِّلٌ للسلوكِ أعلاه لا بديلٌ عنه: يشملُ الاستيرادَ الديناميكيَّ و`require` والتركيبَ بالنصّ.
  const root = process.cwd();
  /** @type {string[]} */
  const files = [];
  for (const dir of ['src', 'scripts']) {
    const walk = (/** @type {string} */ d) => {
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, entry.name);
        if (entry.isDirectory()) walk(p);
        else if (/\.(?:mjs|cjs|js)$/u.test(entry.name)) files.push(p);
      }
    };
    walk(path.join(root, dir));
  }
  const allowed = new Set([
    path.join('src', 'egress', 'https-transport.mjs'),
    // الحاجزُ يقرأُ نصَّ الوحدةِ ليفحصَه ولا يستوردُها (‏`I6`/`I14`).
    path.join('scripts', 'guard-inference.mjs'),
  ]);
  /** @type {string[]} */
  const offenders = [];
  for (const file of files) {
    const rel = path.relative(root, file);
    if (allowed.has(rel)) continue;
    const code = fs
      .readFileSync(file, 'utf8')
      .replace(/\/\*[\s\S]*?\*\//gu, '')
      .replace(/^\s*\/\/.*$/gmu, '');
    if (/\bcreateHttpsEgressTransport\s*\(/u.test(code)) offenders.push(`${rel}: نداءُ المصنع`);
    if (
      /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|\bimport\s+)['"`][^'"`]*https-transport/u.test(
        code,
      )
    ) {
      offenders.push(`${rel}: استيرادُ الوحدة`);
    }
    // استيرادٌ ديناميكيٌّ بهدفٍ مركَّبٍ لا يُقرأُ نصّاً: في `src/` كلُّ `import()` حرفيٌّ وإلا فهو رفض.
    if (rel.startsWith(`src${path.sep}`)) {
      for (const m of code.matchAll(/\bimport\s*\(\s*([^)]*)\)/gu)) {
        const spec = (m[1] ?? '').trim();
        if (!/^(['"])[^'"`$+]*\1$/u.test(spec)) offenders.push(`${rel}: import(${spec})`);
      }
      if (/(?<![#.\w])(?:createRequire|require)\s*\(/u.test(code))
        offenders.push(`${rel}: require`);
    }
  }
  // الاستثناءُ الوحيدُ مقيسٌ لا مُسلَّم: `loadHandler` يستوردُ من سجلٍّ مجمَّدٍ مساراتُه حرفيّة، فلا يكونُ
  // أحدُها وحدةَ الناقل.
  const HANDLERS_DYNAMIC = `${path.join('src', 'execution', 'handlers.mjs')}: import(modulePath)`;
  assert.ok(Object.isFrozen(HANDLER_REGISTRY));
  for (const target of Object.values(HANDLER_REGISTRY)) {
    assert.ok(
      target.startsWith(path.join(root, 'src', 'execution', 'handlers') + path.sep),
      target,
    );
    assert.doesNotMatch(target, /https-transport|egress/u);
  }
  assert.deepEqual(
    offenders.filter((o) => o !== HANDLERS_DYNAMIC),
    [],
    'مواضعُ تُنشئُ الناقلَ أو تستوردُه خارجَ البوابة',
  );
});

test('R8-8: تبديلُ النماذجِ العامّةِ قبلَ التحميلِ لا يلتقطُ دالّةَ النقلِ ولا يُعيدُ ربطَ المقبض', () => {
  // مراجعةُ `WL-692` (‏M-1): `WeakMap.prototype.set`/`get` المبدَّلانِ كانا يلتقطانِ الدالّةَ ومدخلَها القابلَ للتعديل.
  // في عمليّةٍ مستقلّةٍ لأنّ التبديلَ يجبُ أن يسبقَ تحميلَ الوحدتَين.
  const r = spawnSync(
    process.execPath,
    [path.join('tests', 'egress', 'fixtures', 'r8-global-tamper.mjs')],
    { encoding: 'utf8' },
  );
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}');
  assert.ok(out.captured > 0, 'المسبارُ التقطَ دوالَّ فعلاً (‏لا مسبارَ أعمى)');
  assert.equal(out.sockets, 0, 'لا مِقبسَ من دالّةٍ ملتقَطة');
  assert.equal(out.rebound, false, 'المقبضُ لم يُعَد ربطُه');
});
