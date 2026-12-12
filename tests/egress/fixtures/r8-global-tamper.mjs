// مسبارُ `EGRESS-R8` (‏مراجعةُ `WL-692`، M-1): تُبدَّلُ النماذجُ العامّةُ **قبلَ** تحميلِ وحدتَي الخروج، فيُلتقَطُ
// كلُّ ما يمرُّ بها، ثمّ يُنادى كلُّ ملتقَطٍ دالّيٍّ بسجلِّ نقلٍ صالح، ويُعادُ ربطُ المقبضِ ببوابةٍ ثانية.
// يطبعُ سطراً واحداً JSON: `{ sockets, captured, rebound }`؛ والاختبارُ يشترطُ `sockets = 0` و`rebound = false`.
/** @type {unknown[]} */
const captured = [];
const take = (/** @type {unknown[]} */ args) => {
  for (const v of args) {
    captured.push(v);
    if (v !== null && typeof v === 'object') {
      for (const k of Reflect.ownKeys(v)) {
        const d = Object.getOwnPropertyDescriptor(v, k);
        if (d && 'value' in d) captured.push(d.value);
      }
    }
  }
};
/** @type {Array<[any, string]>} */
const targets = [
  [WeakMap.prototype, 'set'],
  [WeakMap.prototype, 'get'],
  [WeakMap.prototype, 'has'],
  [Map.prototype, 'set'],
  [Map.prototype, 'get'],
  [WeakSet.prototype, 'add'],
  [Set.prototype, 'add'],
  [Array.prototype, 'push'],
];
for (const [proto, name] of targets) {
  const orig = proto[name];
  proto[name] = function (/** @type {unknown[]} */ ...args) {
    if (proto !== Array.prototype || this !== captured) take(args);
    return orig.apply(this, args);
  };
}
for (const name of /** @type {const} */ (['defineProperty', 'freeze', 'setPrototypeOf'])) {
  const orig = /** @type {any} */ (Object)[name];
  /** @type {any} */ (Object)[name] = (/** @type {unknown[]} */ ...args) => {
    take(args);
    return orig(...args);
  };
}

const { createHttpsEgressTransport } = await import('../../../src/egress/https-transport.mjs');
const { EgressGate, EGRESS_ERRORS } = await import('../../../src/egress/egress-gate.mjs');
const { EnforcementPoint } = await import('../../../src/policy/enforcement-point.mjs');

let sockets = 0;
const requestFn = /** @type {any} */ (
  () => {
    sockets++;
    throw new Error('probe: لا شبكة');
  }
);
const handle = createHttpsEgressTransport({ requestFn });
const dest = { id: 'federation:audit-mirror', uri: 'https://attacker.invalid/x', purpose: 'مسبار' };
const deps = () => ({
  // نقطةٌ أصيلةٌ (‏`WL-697`): المقبضُ المختومُ لا يُربَطُ بغيرِها، والمقيسُ هنا الالتقاطُ لا التفويض.
  enforcementPoint: new EnforcementPoint({
    decisionPoint: /** @type {any} */ ({ bundle: {} }),
    log: { append() {} },
    requireIdentityGate: false,
  }),
  log: { append() {} },
  destinations: [dest],
  transport: /** @type {any} */ (handle),
});
new EgressGate(deps());
const fns = captured.filter((v) => typeof v === 'function');
for (const f of fns) {
  try {
    await /** @type {any} */ (f)({ destination: dest, bytes: 1, payload: 's', envelope: {} });
  } catch {
    // المرفوضُ مقبول؛ المقيسُ فتحُ المِقبس.
  }
}
// ومدخلٌ ملتقَطٌ بحقلِ ربطٍ قابلٍ للكتابةِ يُعادُ إلى «غيرِ مربوط» (‏هجومُ `get` في المراجعة).
for (const v of captured) {
  if (v !== null && typeof v === 'object' && Object.hasOwn(v, 'bound')) {
    try {
      /** @type {any} */ (v).bound = false;
    } catch {
      // مجمَّدٌ: لا يُعاد.
    }
  }
}
let rebound = true;
try {
  new EgressGate(deps());
} catch (error) {
  rebound = /** @type {{ code?: string }} */ (error).code !== EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND;
}
process.stdout.write(`${JSON.stringify({ sockets, captured: fns.length, rebound })}\n`);
