/**
 * بوابة الخروج الخارجي — M6.05
 *
 * العيب الذي تعالجه: القدرة `network:egress` كانت **معلَنة** في كتالوج القدرات
 * وفي كتالوج الأفعال (`external-egress` في `config/policies.yaml`) بلا مسارٍ
 * واحدٍ ينفّذها. ومعنى ذلك أن أي وحدة تستدعي `fetch` مباشرة تُخرج بيانات خارج
 * حدود الدولة بلا قرار ولا سجل ولا حدّ معدّل — أي أن الإعلان كان توثيقاً لا حاجزاً.
 *
 * فالبوابة **المسار الوحيد** للخروج: لا تملك الوحدات ناقلاً خاصاً، بل تُمرَّر
 * حِزمتها هنا فتُقاس ثم تُقيَّم ثم تُسجَّل ثم تُنقل. والترتيب مقصود:
 *
 *   1. **الجهة** تُطابَق بسجلٍ معلَن أولاً: جهةٌ مجهولة تُرفض قبل أن يُقرأ محتوى
 *      الحِزمة، فلا يصير الرفض نفسه قناةً تُسرّب حجم البيانات إلى الخارج.
 *   2. **الحجم** يُقاس قبل التفويض: حِزمةٌ فوق الحدّ تُرفض بلا استهلاك حصّة.
 *   3. **حدّ المعدّل** يُحسب على الفاعل في نافذة زمنية: بغيره يصير الخروج
 *      المأذون قناةَ استنزافٍ بطلباتٍ صغيرة متتابعة، كلٌّ منها مأذون.
 *   4. **التفويض** عبر نقطة التفويض وحدها (`external-egress` فعلٌ حسّاس)، فتسري
 *      عليه سياسة منع المصنَّف الحسّاس وسياسة الجهات المعتمدة وحصّة البايتات.
 *   5. **التذكرة تُستهلَك في لحظة النقل** (`verify`) لا قبله بدقائق: إذنٌ مُصدَر
 *      ثم محفوظ لاستخدامٍ لاحق رخصةٌ دائمة، والمطلوب إذنٌ لحظي لمرّة واحدة.
 *   6. **السجل يُكتب في الحالتين**: الرفض يُسجَّل كما يُسجَّل النقل، وإلا صار سجل
 *      الخروج سجلَ النجاح فقط فلا يُرى الاعتداء.
 *
 * حدود معلنة:
 *   - البوابة لا تُشفّر الحمولة ولا تفحص محتواها. **والتصنيفُ لا يُؤخَذُ من المُنادي
 *     وحدَه** (‏`R5-B-05`، `WL-275`): ادّعاؤه يرفعُ ولا يُخفِّضُ. فإن وُصِلَ مُصنِّفٌ
 *     (`classifier`) قُرئَ التصنيفُ المسجَّلُ للمورد وغلبَ الادّعاءَ الأدنى، وموردٌ بلا
 *     تسجيلٍ يُرفَضُ؛ وبلا مُصنِّفٍ لا يَنزلُ الادّعاءُ دونَ `internal`، والمُصنِّفُ
 *     **إلزاميٌّ في الإنتاجِ** عندَ البناءِ. وتصنيفٌ لا يعرفُه السلّمُ يُرفَضُ.
 *   - عدّاد المعدّل في الذاكرة: يُصفَّر بإعادة التشغيل، فهو حدٌّ لعمليةٍ واحدة لا
 *     حدٌّ موزَّع. الحصّة الدائمة مسؤولية دفتر الحصص في نقطة التفويض.
 *   - البوابة لا تمنع وحدةً تستدعي `fetch` بنفسها؛ منعُ ذلك عزلٌ حقيقي (M6.04)
 *     وهو منفَّذٌ في WL-024. الحاجز هنا تنظيميٌّ في الشيفرة لا حاجز نواة.
 */

import { randomUUID } from 'node:crypto';
import { loadClassificationLattice } from '../data/classification.mjs';
import { isProductionRuntime } from '../root-of-trust/production-boot.mjs';
import { reportAwaitingSeal } from '../governance/quarantine.mjs';
import { EnforcementPoint } from '../policy/enforcement-point.mjs';

// B-1 (‏مراجعةُ `WL-697`): بوابةٌ بمقبضٍ مختومٍ لا تنادي `authorize`/`verify` بالبحثِ في كائنِ نقطةِ التفويض
// (‏خاصّيّةٌ ذاتيّةٌ أو نموذجٌ مُبدَّلٌ يحلُّ محلَّهما) بل بالدالّتَين الملتقَطتَين من النموذجِ المجمَّدِ عندَ تحميلِ
// هذه الوحدة، وبأداةِ نداءٍ ملتقَطةٍ كذلك (‏نمطُ `WL-692`/M-1).
const EP_AUTHORIZE = EnforcementPoint.prototype.authorize;
const EP_VERIFY = EnforcementPoint.prototype.verify;
const apply = Reflect.apply;

const DEFAULT_WINDOW_MS = 60_000;
const DEFAULT_CALLS_PER_WINDOW = 30;
const DEFAULT_MAX_PAYLOAD_BYTES = 1_048_576;

/** فعل الخروج كما هو معلَن في كتالوج الأفعال؛ يُفوَّض ويُتحقَّق من تذكرته هنا. */
export const EGRESS_ACTION = 'external-egress';

export const EGRESS_ERRORS = Object.freeze({
  DEPENDENCY_MISSING: 'EGRESS_DEPENDENCY_MISSING',
  DESTINATION_UNKNOWN: 'EGRESS_DESTINATION_UNKNOWN',
  PAYLOAD_TOO_LARGE: 'EGRESS_PAYLOAD_TOO_LARGE',
  RATE_LIMIT_EXCEEDED: 'EGRESS_RATE_LIMIT_EXCEEDED',
  NOT_AUTHORIZED: 'EGRESS_NOT_AUTHORIZED',
  TICKET_INVALID: 'EGRESS_TICKET_INVALID',
  TRANSPORT_FAILED: 'EGRESS_TRANSPORT_FAILED',
  CLASSIFICATION_UNKNOWN: 'EGRESS_CLASSIFICATION_UNKNOWN',
  CLASSIFICATION_UNRECORDED: 'EGRESS_CLASSIFICATION_UNRECORDED',
  CLASSIFIER_REQUIRED_IN_PRODUCTION: 'EGRESS_CLASSIFIER_REQUIRED_IN_PRODUCTION',
  CLASSIFICATION_SEALED: 'EGRESS_CLASSIFICATION_SEALED',
  REQUEST_INVALID: 'EGRESS_REQUEST_INVALID',
  TRANSPORT_ALREADY_BOUND: 'EGRESS_TRANSPORT_ALREADY_BOUND',
  ENFORCEMENT_POINT_NOT_GENUINE: 'EGRESS_ENFORCEMENT_POINT_NOT_GENUINE',
  TRANSPORT_UNSEALED_IN_PRODUCTION: 'EGRESS_TRANSPORT_UNSEALED_IN_PRODUCTION',
});

/**
 * مصدرُ التصنيفِ المسجَّلِ للمورد (‏`R5-B-05`). يُعيدُ التصنيفَ كما سُجِّلَ أو `null`
 * إن لم يُسجَّلِ المورد.
 * @typedef {{ classificationOf: (resourceId: string) => string | null | Promise<string | null> }} EgressClassifier
 */

/** أدنى ما يُقبَلُ من ادّعاءٍ بلا مصدرٍ يؤكِّدُه: المُنادي لا يُعلِنُ ما يملكُه عامّاً. */
const UNCONFIRMED_FLOOR = 'internal';

/** خطأ مُسمّى: البوابات والأتمتة تقرأ الرمز، والنص العربي للقارئ البشري. */
export class EgressError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [detail]
   */
  constructor(code, message, detail = {}) {
    super(message);
    this.name = 'EgressError';
    /** @type {string} */
    this.code = code;
    /** @type {Record<string, unknown>} */
    this.detail = detail;
  }
}

/**
 * @typedef {object} EgressDestination
 * @property {string} id معرّف الجهة كما تقرؤه السياسة في `context.destination`.
 * @property {string} uri العنوان المعلَن للجهة.
 * @property {string} purpose الغرض المعلَن؛ يُسجَّل مع كل نقل.
 * @property {string} [caFile] **مسارُ** جهةِ الإصدارِ الموثوقةِ لهذه الجهة (‏`WL-686`/S-5): جذرُ الثقةِ
 *   مربوطٌ بالجهةِ المسجَّلةِ لا يختارُه المُنادي.
 */

/**
 * @typedef {object} EgressRequest
 * @property {import('../policy/model.mjs').PolicyActor} actor
 * @property {string} destination
 * @property {string | Uint8Array} payload
 * @property {string} [classification] تصنيف البيانات: `public` أو `internal` أو `sensitive` أو `secret`.
 * @property {string} [resourceId] معرّف المورد المُخرَج؛ يُبنى منه مفتاح المورد.
 * @property {Record<string, unknown>} [context] سياق إضافي يُدمج في طلب التفويض.
 * @property {{ headers?: Record<string, string> } & Record<string, unknown>} [envelope] ظرفُ النقل
 *   (‏`WL-686`): ما يلزمُ الناقلَ وليس بياناتٍ — يُمرَّرُ إلى الناقلِ كما هو ولا يُكتَبُ في السجلّ.
 *   **وترويساتُه تُقاسُ مع الحمولة** لأنّها تخرجُ معها: ظرفٌ لا يُقاسُ قناةُ إخراجٍ بلا حدّ.
 */

/** حقولُ الظرفِ المعروفةُ وحدَها (‏`WL-686`/R-3)؛ وغيرُها رفضٌ لا تمريرٌ صامت. */
const ENVELOPE_FIELDS = new Set(['headers', 'expectedUri', 'caFile', 'signal', 'maxResponseBytes']);

/**
 * قيمةُ خاصّيّةٍ ذاتيّةٍ **بياناتٍ لا مُحصِّلاً** (‏R-3): المُحصِّلُ يُعيدُ قيمةً عندَ القياسِ وأخرى عندَ النقل.
 * @param {object} obj
 * @param {PropertyKey} key
 * @returns {{ ok: true, value: unknown } | { ok: false }}
 */
function ownDataValue(obj, key) {
  const d = Object.getOwnPropertyDescriptor(obj, key);
  if (d === undefined || !('value' in d)) return { ok: false };
  return { ok: true, value: d.value };
}

/**
 * لقطةٌ واحدةٌ للحمولةِ والظرف (‏`WL-686`/R-3، زمنُ الفحصِ وزمنُ الاستعمال): ما يُقاسُ ويُخصَمُ ويُسجَّلُ هو
 * **نفسُه** ما يُنقَل. الحمولةُ نصٌّ أو `Uint8Array` يُنسَخُ إلى `Buffer`؛ وغيرُهما (‏كائنٌ بـ`toString` متقلِّب) رفض.
 * والظرفُ نسخةٌ بلا نموذجٍ مجمَّدةٌ من خاصّيّاتٍ ذاتيّةٍ بياناتٍ لا مُحصِّلات، وترويساتُه نصوصٌ ذاتيّة.
 * @param {unknown} payload
 * @param {unknown} envelope
 * @returns {{ ok: true, payload: string | Buffer, envelope: Record<string, unknown> | undefined } | { ok: false, reason: string }}
 */
function snapshotOutgoing(payload, envelope) {
  /** @type {string | Buffer} */
  let body;
  if (typeof payload === 'string') body = payload;
  else if (payload instanceof Uint8Array) body = Buffer.from(payload);
  else
    return {
      ok: false,
      reason: 'الحمولةُ ليست نصّاً ولا Uint8Array؛ ما يُقاسُ يجبُ أن يكونَ ما يُنقَل.',
    };
  if (envelope === undefined) return { ok: true, payload: body, envelope: undefined };
  if (typeof envelope !== 'object' || envelope === null || Array.isArray(envelope)) {
    return { ok: false, reason: 'الظرفُ ليس كائناً.' };
  }
  /** @type {Record<string, unknown>} */
  const copy = Object.create(null);
  for (const key of Reflect.ownKeys(envelope)) {
    if (typeof key !== 'string' || !ENVELOPE_FIELDS.has(key)) {
      return { ok: false, reason: `حقلٌ غيرُ معروفٍ في الظرف: ${String(key)}` };
    }
    const read = ownDataValue(envelope, key);
    if (!read.ok) return { ok: false, reason: `حقلُ الظرفِ ${key} مُحصِّلٌ لا قيمة.` };
    if (read.value === undefined) continue;
    if (key === 'headers') {
      const headers = read.value;
      if (typeof headers !== 'object' || headers === null || Array.isArray(headers)) {
        return { ok: false, reason: 'ترويساتُ الظرفِ ليست كائناً.' };
      }
      /** @type {Record<string, string>} */
      const h = Object.create(null);
      for (const name of Reflect.ownKeys(headers)) {
        const v = typeof name === 'string' ? ownDataValue(headers, name) : { ok: false };
        if (!v.ok || typeof (/** @type {{ value: unknown }} */ (v).value) !== 'string') {
          return { ok: false, reason: `ترويسةٌ ليست نصّاً ذاتيّاً: ${String(name)}` };
        }
        h[/** @type {string} */ (name)] = /** @type {string} */ (
          /** @type {{ value: unknown }} */ (v).value
        );
      }
      copy.headers = Object.freeze(h);
    } else if (key === 'signal') {
      if (!(read.value instanceof globalThis.AbortSignal))
        return { ok: false, reason: 'إشارةُ الظرفِ ليست AbortSignal.' };
      copy.signal = read.value;
    } else if (key === 'maxResponseBytes') {
      if (typeof read.value !== 'number') return { ok: false, reason: 'حدُّ الردِّ ليس عدداً.' };
      copy.maxResponseBytes = read.value;
    } else {
      if (typeof read.value !== 'string')
        return { ok: false, reason: `حقلُ الظرفِ ${key} ليس نصّاً.` };
      copy[key] = read.value;
    }
  }
  return { ok: true, payload: body, envelope: Object.freeze(copy) };
}

// ── `EGRESS-R8` (‏`WL-692`): ناقلٌ مختومٌ لا يعملُ إلا من داخلِ `EgressGate.send` ──────────────
//
// **العيبُ:** `createHttpsEgressTransport` كانَ يُرجِعُ دالّةً تفتحُ مِقبساً، فمن ملكَها خرجَ بلا
// تفويضٍ ولا حصّةٍ ولا قيدِ محاولةٍ ولا حدِّ معدَّل؛ والحاجزُ `I14` ساكنٌ لا يمنعُ ذلك وقتَ التشغيل.
// **العلاجُ:** المصنعُ يُرجِعُ **مقبضاً مختوماً** لا يُنادى (‏كائنٌ مجمَّدٌ بلا سلوك)، والدالّةُ الحقيقيّةُ
// في **حقلٍ خاصٍّ** (‏`#impl`) لمقبضٍ من صنفٍ غيرِ مصدَّر؛ لا يقرؤه إلا بانيِ `EgressGate` عبرَ دالّتَين
// تُعرَّفانِ داخلَ الصنفِ نفسِه، فيحفظُها في حقلِه الخاصِّ (‏`#transport`) ولا ينادِيها إلا في `send` بعدَ
// التفويضِ وقيدِ المحاولة. والمقبضُ **يُربَطُ مرّةً واحدة**: بوابةٌ ثانيةٌ تُبنى به تُرفَضُ عندَ البناء
// (‏`EGRESS_TRANSPORT_ALREADY_BOUND`).
//
// **لماذا حقولٌ خاصّةٌ لا `WeakMap`** (‏مراجعةُ `WL-692`، M-1): `WeakMap.prototype.set`/`get` نموذجانِ عامّانِ
// يُبدَّلانِ قبلَ تحميلِ الوحدةِ أو بعدَه، فيلتقطُ المبدِّلُ الدالّةَ أو مدخلَها القابلَ للتعديل (‏فيُعيدُ
// `bound` إلى `false`). والحقلُ الخاصُّ وفحصُ `#impl in c` لا يمرّانِ بنموذجٍ عامٍّ يُبدَّل.
//
// **حدٌّ معلَن (‏لا يُخفى):** الختمُ يضمنُ أنّ مِقبسَ هذا الناقلِ لا يُفتَحُ إلا عبرَ `EgressGate.send`.
// و`WL-697` يضيفُ: البوابةُ لا تقبلُ مقبضاً مختوماً إلا بنقطةِ تفويضٍ أصيلةٍ **بصنفِها وسلوكِها** (‏p04، B-1)،
// والإنتاجُ لا يقبلُ ناقلاً خامّاً، والمصنعُ لا يملكُ سلطةَ شبكة (‏`requestFn` إلزاميّ). فالمُثبَتُ **«وحداتُ
// الخروجِ لا تُضيفُ سلطةَ شبكة»** (‏لا تضخيم) — لا «لا يملكُ البدائيّةَ إلا جذرُ التركيب»: في Node يملكُها كلُّ
// مستورد (‏`fetch`، `createRequire`)، وفي `src/` معيدو تصديرٍ لقدرةِ خروج (‏`askSource`،
// `RemoteSecretStoreKeyProvider`)، ولا حاجزَ ساكنٌ في المستودعِ كلِّه لاستيرادِ بدائيّاتِ الشبكة (‏`LIVE-87`).
// والباقي (‏`LIVE-81`) في `docs/decisions/WL-697-egress-r8-root-authority.md` §6.

/** نموذجُ المقبضِ: بلا سلوكٍ ولا نداءٍ، ووسمُه للقارئِ وحدَه. */
const SEALED_TRANSPORT_PROTOTYPE = Object.freeze(
  Object.create(null, {
    [Symbol.toStringTag]: { value: 'SealedEgressTransport' },
  }),
);

/** @typedef {(record: { destination: EgressDestination, bytes: number, payload: string | Uint8Array, envelope?: Record<string, unknown> }) => Promise<unknown>} EgressTransportFn */

/** @type {(candidate: unknown) => boolean} */
let isSealedHandle;
/** @type {(candidate: unknown) => boolean} */
let isBoundHandle;
/** @type {(handle: object) => EgressTransportFn} */
let bindHandle;

/** صنفُ المقبضِ — غيرُ مصدَّر، ونموذجُ نسخِه يُستبدَلُ بنموذجٍ بلا سلوكٍ فلا يُبلَغُ بانيه. */
class SealedTransportHandle {
  /** @type {EgressTransportFn} */
  #impl;
  #bound = false;

  /**
   * @param {EgressTransportFn} impl
   * @param {string} label
   */
  constructor(impl, label) {
    this.#impl = impl;
    Object.defineProperty(this, 'label', { value: label, enumerable: true });
    Object.setPrototypeOf(this, SEALED_TRANSPORT_PROTOTYPE);
    Object.freeze(this);
  }

  static {
    isSealedHandle = (c) => typeof c === 'object' && c !== null && #impl in c;
    isBoundHandle = (c) => isSealedHandle(c) && /** @type {SealedTransportHandle} */ (c).#bound;
    bindHandle = (h) => {
      const handle = /** @type {SealedTransportHandle} */ (h);
      if (handle.#bound) {
        throw new EgressError(
          EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND,
          'الناقلُ المختومُ مربوطٌ ببوابةٍ أخرى: المقبضُ يُربَطُ مرّةً واحدة، فلا يلتقطُ بانٍ ثانٍ ناقلَ جذرِ التركيب (‏`EGRESS-R8`).',
        );
      }
      handle.#bound = true;
      return handle.#impl;
    };
  }
}

/**
 * يختمُ دالّةَ نقلٍ في مقبضٍ لا يُنادى إلا من داخلِ `EgressGate`. الدالّةُ لا تُرَدُّ ولا تُقرأُ بعدَ
 * الختم؛ ومَن يختمُ دالّةً يملكُها لا يكسبُ بذلك قدرةً لم تكن له.
 * @param {EgressTransportFn} impl
 * @param {string} [label] وسمٌ للقارئِ في الأخطاء
 * @returns {Readonly<{ label: string }>}
 */
export function sealEgressTransport(impl, label = 'transport') {
  if (typeof impl !== 'function') {
    throw new EgressError(
      EGRESS_ERRORS.DEPENDENCY_MISSING,
      'لا يُختَمُ ناقلٌ ليس دالّة: المقبضُ المختومُ بلا ناقلٍ بوابةٌ لا تنقلُ أو تنقلُ ما لا يُعرَف.',
    );
  }
  return /** @type {Readonly<{ label: string }>} */ (
    /** @type {unknown} */ (new SealedTransportHandle(impl, String(label)))
  );
}

/**
 * هل المُرشَّحُ مقبضٌ مختومٌ صادرٌ عن `sealEgressTransport`؟ الشكلُ لا يكفي: الفحصُ علامةُ حقلٍ خاصٍّ
 * (‏`#impl in c`)، فلا يُزوِّرُه نسخٌ ولا وكيلٌ (‏Proxy) ولا `Object.create` ولا تبديلُ نموذجٍ عامّ.
 * @param {unknown} candidate
 * @returns {boolean}
 */
export function isSealedEgressTransport(candidate) {
  return isSealedHandle(candidate);
}

export class EgressGate {
  /** علامةٌ خاصّةٌ لا تُزوَّر (‏`WL-686`/S-1): `Object.create(EgressGate.prototype)` لا يحملُها. */
  #genuine = true;

  /** @type {Map<string, EgressDestination>} سجلُّ الجهاتِ — خاصٌّ لا يُعادُ توجيهُه بعدَ البناء. */
  #destinations = new Map();

  // R-1 (‏`WL-686`، إعادةُ المراجعةِ الأمنيّة): **كلُّ** اعتماديّةٍ وحالةٍ خاصّة. `Object.freeze(this)` سطحيٌّ؛
  // فحقلٌ عامٌّ يحملُ كائناً (‏نقطةَ التفويضِ أو السجلَّ أو خريطةَ المحاولات) كانَ يُبدَّلُ ما بداخلِه بعدَ البناء
  // فيخرجُ من بوابةٍ حقيقيّةٍ بلا تفويضٍ ولا حصّةٍ ولا أثر. والحقلُ الخاصُّ لا يبلغُه من يحملُ البوابة.
  /** @type {EgressClassifier | null} */ #classifier;
  /** @type {import('../data/classification.mjs').ClassificationLattice} */ #lattice;
  /** @type {import('../policy/enforcement-point.mjs').EnforcementPoint} */ #enforcementPoint;
  /** نقطةُ تفويضٍ أصيلةٌ (‏بوابةٌ بمقبضٍ مختوم): تُنادى بالدالّتَين الملتقَطتَين (‏B-1). */
  #capturedPolicy = false;
  /** @type {{ append: (type: string, actor: string, payload: object) => unknown }} */ #log;
  /** @type {{ append: (type: string, actor: string, payload: object) => unknown }} سجلُّ قيدِ المحاولة: `appendSealed` إن وُجِد وإلا `append` (‏`WL-691`/B1) */ #attemptLog;
  /** @type {(record: { destination: EgressDestination, bytes: number, payload: string | Uint8Array, envelope?: Record<string, unknown> }) => Promise<unknown>} */ #transport;
  /** @type {import('../governance/quarantine.mjs').QuarantineReporter | null} */ #quarantine;
  /** @type {number} */ #callsPerWindow;
  /** @type {number} */ #windowMs;
  /** @type {number} */ #maxPayloadBytes;
  /** @type {() => Date} */ #now;
  /** @type {Map<string, number[]>} أوقاتُ المحاولاتِ لكلِّ فاعلٍ داخلَ النافذة */
  #attempts = new Map();

  /**
   * هل هذا الكائنُ بوابةٌ بنتْها هذه الوحدةُ فعلاً؟ (‏`WL-686`/S-1). `instanceof` يقرأُ سلسلةَ النموذجِ
   * وحدَها فيَعبُرُه كائنٌ مُحاكٍ؛ والعلامةُ الخاصّةُ لا يحملُها إلا ما مرَّ بالمُنشئ.
   * @param {unknown} candidate
   * @returns {candidate is EgressGate}
   */
  static isGenuine(candidate) {
    return typeof candidate === 'object' && candidate !== null && #genuine in candidate;
  }

  /**
   * @param {{ enforcementPoint?: import('../policy/enforcement-point.mjs').EnforcementPoint, log?: { append: (type: string, actor: string, payload: object) => unknown }, transport?: ((record: { destination: EgressDestination, bytes: number, payload: string | Uint8Array, envelope?: Record<string, unknown> }) => Promise<unknown>) | Readonly<{ label: string }>, destinations?: readonly EgressDestination[], quarantine?: import('../governance/quarantine.mjs').QuarantineReporter | null, classifier?: EgressClassifier | null, lattice?: import('../data/classification.mjs').ClassificationLattice, env?: NodeJS.ProcessEnv, callsPerWindow?: number, windowMs?: number, maxPayloadBytes?: number, now?: () => Date }} [deps]
   */
  constructor({
    enforcementPoint,
    log,
    transport,
    destinations = [],
    quarantine = null,
    classifier = null,
    lattice,
    env = process.env,
    callsPerWindow = DEFAULT_CALLS_PER_WINDOW,
    windowMs = DEFAULT_WINDOW_MS,
    maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES,
    now,
  } = {}) {
    const sealed = isSealedHandle(transport);
    if (!enforcementPoint || !log || (typeof transport !== 'function' && !sealed)) {
      throw new EgressError(
        EGRESS_ERRORS.DEPENDENCY_MISSING,
        'بوابة الخروج تحتاج نقطة تفويض وسجلاً وناقلاً: بوابةٌ بلا أحدها تسمح بالخروج بلا قرار أو بلا أثر.',
      );
    }
    // `EGRESS-R8` (‏`WL-697`): المقبضُ المختومُ لا يُربَطُ إلا ببوابةٍ نقطةُ تفويضِها **أصيلة** (‏علامةٌ خاصّةٌ في
    // `EnforcementPoint`، لا شكلٌ ولا `instanceof`)؛ وقبلَ الربطِ فلا يستهلكُ الرفضُ المقبض. كانَ كائنٌ
    // `{ authorize, verify }` يأذنُ لكلِّ شيءٍ فيُفتَحُ المِقبس (‏مسبارُ المراجعةِ p04).
    if (sealed && !EnforcementPoint.isGenuine(enforcementPoint)) {
      throw new EgressError(
        EGRESS_ERRORS.ENFORCEMENT_POINT_NOT_GENUINE,
        'الناقلُ المختومُ لا يُربَطُ إلا ببوابةٍ نقطةُ تفويضِها `EnforcementPoint` أصيلة: كائنٌ يُشبِهُها تفويضٌ يكتبُه المُنادي لنفسِه (‏`EGRESS-R8`).',
      );
    }
    if (sealed && isBoundHandle(transport)) {
      throw new EgressError(
        EGRESS_ERRORS.TRANSPORT_ALREADY_BOUND,
        'الناقلُ المختومُ مربوطٌ ببوابةٍ أخرى: المقبضُ يُربَطُ مرّةً واحدة، فلا يلتقطُ بانٍ ثانٍ ناقلَ جذرِ التركيب (‏`EGRESS-R8`).',
      );
    }
    // R5-B-05: بلا مُصنِّفٍ يَصيرُ التصنيفُ قولَ المُنادي، فلا يُبنى ذلك في الإنتاج.
    // والإنتاجُ من البيئةِ المحقونةِ ومن العمليّةِ معاً — الحقنُ لا يُطفِئُ حدّاً.
    const production =
      isProductionRuntime(env) || (env !== process.env && isProductionRuntime(process.env));
    if (classifier === null && production) {
      throw new EgressError(
        EGRESS_ERRORS.CLASSIFIER_REQUIRED_IN_PRODUCTION,
        'بوابة الخروج في الإنتاج تحتاج مُصنِّفاً يقرأ التصنيف المسجَّل للمورد؛ بغيره يُخرَجُ الحسّاسُ بإعلانه عامّاً.',
      );
    }
    // `EGRESS-R8`/N-b (‏`WL-697`): في الإنتاجِ لا ناقلَ خامٌّ — المقبضُ المختومُ وحدَه (‏ومعه نقطةُ تفويضٍ أصيلةٌ
    // أعلاه). الدالّةُ الخامُّ لا تمرُّ بالختمِ ولا بالأصالة، فهي مخرجُ اختبارٍ لا تركيبُ إنتاج. **وهذا انضباطُ
    // تركيبٍ لا حدُّ سلطة:** سلطةُ الشبكةِ نفسُها في بدائيّتِها التي لا يملكُها إلا الجذر.
    if (!sealed && production) {
      throw new EgressError(
        EGRESS_ERRORS.TRANSPORT_UNSEALED_IN_PRODUCTION,
        'بوابةُ الخروجِ في الإنتاجِ لا تقبلُ دالّةَ نقلٍ خامّة: الناقلُ مقبضٌ مختومٌ من `createHttpsEgressTransport` يحقنُه جذرُ التركيب (‏`EGRESS-R8`).',
      );
    }
    this.#classifier = classifier;
    this.#lattice = lattice ?? loadClassificationLattice();
    this.#enforcementPoint = enforcementPoint;
    this.#capturedPolicy = sealed;
    // B1 (‏إعادةُ مراجعةِ WL-691 على `1c29bb40`): مصرِفُ الختمِ (‏`createSealedEventSink`) يُرجِعُ `append` بعدَ
    // الإدراجِ في طابورِه لا بعدَ الختم، فقيدُ المحاولةِ عبرَه لا يسبقُ النقلَ دواماً، وفشلُ ختمِه لا يظهرُ إلا
    // عندَ `drain`. فسجلٌّ له `drain` بلا `appendSealed` يُرفَضُ عندَ البناء؛ وسجلٌّ له `appendSealed` يُختَمُ
    // قيدُ محاولتِه به ويُنتظَر. **حدٌّ معلَن (‏N-2):** الكشفُ بشكلِ السجلّ؛ محوِّلٌ مؤجَّلٌ بلا `drain` ولا `appendSealed`
    // لا يُكشَف — ولا يوجدُ في `src/` اليوم، ويُراجَعُ عندَ تركيبِ `LIVE-81`.
    const sealedLog = /** @type {{ drain?: unknown, appendSealed?: unknown }} */ (log);
    if (typeof sealedLog.drain === 'function' && typeof sealedLog.appendSealed !== 'function') {
      throw new EgressError(
        EGRESS_ERRORS.DEPENDENCY_MISSING,
        'سجلُّ بوابةِ الخروجِ مصرِفٌ مؤجَّلُ الختم (‏`drain` بلا `appendSealed`): قيدُ المحاولةِ عبرَه لا يدومُ قبلَ النقل. مرِّرْ `sealedAudit(log)` (‏يُختَمُ به قيدُ المحاولةِ ويُنتظَر، والخاتمتانِ مرتَّبتانِ بعدَه) أو سجلّاً متزامناً؛ والسجلُّ المختومُ الخامُ يرفضُ `append` المتزامنَ عندَ الخاتمةِ بعدَ النقل.',
      );
    }
    this.#log = log;
    const appendSealed = sealedLog.appendSealed;
    this.#attemptLog =
      typeof appendSealed === 'function'
        ? {
            append: (
              /** @type {string} */ type,
              /** @type {string} */ actor,
              /** @type {object} */ payload,
            ) =>
              /** @type {(type: string, actor: string, payload: object) => unknown} */ (
                appendSealed
              ).call(log, type, actor, payload),
          }
        : log;
    this.#quarantine = quarantine;
    this.#callsPerWindow = callsPerWindow;
    this.#windowMs = windowMs;
    this.#maxPayloadBytes = maxPayloadBytes;
    this.#now = now ?? (() => new Date());
    for (const destination of destinations) {
      // نسخةٌ مجمَّدةٌ لا مرجعُ المُنادي: تعديلُ القائمةِ بعدَ البناءِ لا يُعيدُ توجيهَ جهةٍ مأذونة.
      // R-6: نسخةٌ بلا نموذج — حقلٌ غائبٌ (‏`caFile`) لا يُقرأُ من `Object.prototype` ملوَّثاً.
      this.#destinations.set(
        destination.id,
        Object.freeze(Object.assign(Object.create(null), destination)),
      );
    }
    // `EGRESS-R8`: الربطُ آخرَ البناء، فبوابةٌ رُفِضَ بناؤها قبلَه لا تستهلكُ المقبض.
    this.#transport = sealed
      ? bindHandle(/** @type {object} */ (transport))
      : /** @type {EgressTransportFn} */ (transport);
    // S-1 (‏`WL-686`): لا ناقلَ ولا نقطةَ تفويضٍ ولا سجلَّ يُستبدَلُ بعدَ البناء، ولا `send` خاصٌّ يُلصَقُ بالنسخة.
    Object.freeze(this);
  }

  /**
   * عنوانُ جهةٍ مسجَّلةٍ للقراءةِ وحدَها (‏`WL-686`/L2): يُتيحُ للمُنادي أن يرفضَ مخالفةَ العنوانِ
   * **قبلَ** التفويضِ (‏فلا تُخصَمُ حصّةٌ ولا تُستهلَكُ تذكرةٌ لخروجٍ لن يقع). والجهةُ غيرُ المسجَّلةِ
   * `undefined` — ورفضُها يبقى للبوابةِ نفسِها في `send` بسجلِّه.
   * @param {string} id
   * @returns {string | undefined}
   */
  destinationUri(id) {
    return this.#destinations.get(id)?.uri;
  }

  /**
   * جذرُ الثقةِ المربوطُ بجهةٍ مسجَّلةٍ للقراءةِ وحدَها (‏`WL-686`/S-5): يُتيحُ للمُنادي أن يرفضَ ظرفاً يُعلِنُ
   * جهةَ إصدارٍ غيرَ المربوطةِ **قبلَ** التفويض، كما يفعلُ بالعنوان. والناقلُ يرفضُه كذلك دفاعاً ثانياً.
   * @param {string} id
   * @returns {string | undefined}
   */
  destinationCaFile(id) {
    return this.#destinations.get(id)?.caFile;
  }

  /**
   * يقيس الحمولة بالبايت لا بالمحارف: المحرف العربي بايتان أو ثلاثة، وقياسه
   * محرفاً يجعل الحدّ المعلَن أكبر من الحقيقة.
   * @param {string | Uint8Array} payload
   * @returns {number}
   */
  static sizeOf(payload) {
    if (payload instanceof Uint8Array) return payload.byteLength;
    return Buffer.byteLength(String(payload ?? ''), 'utf8');
  }

  /**
   * حجمُ ترويساتِ الظرفِ بالبايت (‏`WL-686`): الاسمُ والقيمةُ معاً، لأنّ كليهما يخرج.
   * @param {EgressRequest['envelope']} envelope
   * @returns {number}
   */
  static envelopeSizeOf(envelope) {
    const headers = envelope?.headers;
    if (headers === undefined || headers === null) return 0;
    let total = 0;
    for (const [key, value] of Object.entries(headers)) {
      total += Buffer.byteLength(key, 'utf8') + Buffer.byteLength(String(value ?? ''), 'utf8');
    }
    return total;
  }

  /**
   * يسجّل محاولة ويعيد عددها في النافذة الجارية.
   * @param {string} actorId
   * @returns {number}
   */
  #countAttempt(actorId) {
    const nowMs = this.#now().getTime();
    const cutoff = nowMs - this.#windowMs;
    const previous = (this.#attempts.get(actorId) ?? []).filter((at) => at > cutoff);
    previous.push(nowMs);
    this.#attempts.set(actorId, previous);
    return previous.length;
  }

  /**
   * يرفض ويسجّل ويُبلّغ الحجر. الرفض حدثٌ في السجل لا استثناءٌ صامت.
   * @param {string} code
   * @param {string} message
   * @param {{ actorId: string, destination: string, bytes: number, classification: string, attemptId?: string, afterAttempt?: boolean }} facts
   * `LIVE-27` / `R10-F-04` (‏`WL-309`): الإشارةُ تُنتظَرُ حتّى يُختَمَ قيدُها (‏`reportAwaitingSeal`)
   * قبلَ رفعِ الرفض، فلا يُرَدُّ الإبلاغُ على الحاجبِ الإنتاجيِّ ولا يحلُّ محلَّ الرفضِ الأصليّ.
   * يُعيدُ الخطأَ المُسمّى ولا يرميه، والمُنادي يرميه (‏`throw await this.#refuse(…)`)، كي يبقى
   * الرفضُ `throw` ظاهراً في موضعِه ويُضيِّقُ النوعَ بعدَه.
   * @returns {Promise<EgressError>}
   */
  async #refuse(code, message, facts) {
    this.#log.append('egress.refused', facts.actorId, { code, reason: message, ...facts });
    if (this.#quarantine !== null) {
      await reportAwaitingSeal(this.#quarantine, {
        kind: 'egress-refused',
        subject: facts.actorId,
        detail: { code, destination: facts.destination, bytes: facts.bytes },
      });
    }
    return new EgressError(code, message, facts);
  }

  /**
   * R5-B-05: التصنيفُ الفعليُّ **أعلى الاثنين** — ادّعاءُ المُنادي والمسجَّلُ للمورد —
   * لا ادّعاءُ المُنادي وحدَه. فالادّعاءُ يرفعُ ولا يُخفِّضُ: `sensitive` مسجَّلٌ
   * يُعلَنُ `public` يبقى `sensitive`. وبلا مُصنِّفٍ لا ينزلُ الادّعاءُ دونَ
   * `internal`. ويُعادُ النصُّ **بهجائِه** (‏`secret` يبقى `secret`) لأنّ السياسةَ
   * تُطابِقُ الهجاءَ؛ والرتبةُ من السلّمِ بمترادفاتِه.
   * @param {string} claimed
   * @param {string} resourceId
   * @param {{ actorId: string, destination: string, bytes: number, classification: string }} facts
   * @returns {Promise<string>}
   */
  async #effectiveClassification(claimed, resourceId, facts) {
    const claimedRank = this.#lattice.rank(claimed);
    if (claimedRank < 0) {
      throw await this.#refuse(
        EGRESS_ERRORS.CLASSIFICATION_UNKNOWN,
        `التصنيف «${claimed}» غير معروف في سلّم التصنيف؛ مجهولٌ لا يُقرأ عامّاً.`,
        facts,
      );
    }
    /** @type {string} */
    let baseline = UNCONFIRMED_FLOOR;
    if (this.#classifier !== null) {
      const recorded = await this.#classifier.classificationOf(resourceId);
      if (recorded === null || recorded === undefined) {
        throw await this.#refuse(
          EGRESS_ERRORS.CLASSIFICATION_UNRECORDED,
          `المورد «${resourceId}» بلا تصنيفٍ مسجَّل؛ لا يُخرَجُ ما لا يُعرَف تصنيفُه بقول المُنادي.`,
          facts,
        );
      }
      if (this.#lattice.rank(recorded) < 0) {
        throw await this.#refuse(
          EGRESS_ERRORS.CLASSIFICATION_UNKNOWN,
          `التصنيف المسجَّل «${String(recorded)}» للمورد «${resourceId}» غير معروف في سلّم التصنيف.`,
          facts,
        );
      }
      baseline = /** @type {string} */ (recorded);
    }
    return claimedRank >= this.#lattice.rank(baseline) ? claimed : baseline;
  }

  /**
   * المسار الوحيد للخروج الخارجي.
   * @param {EgressRequest} request
   * @returns {Promise<{ bytes: number, destination: string, policyId: string | null, result: unknown }>}
   */
  async send(request) {
    // R-3: كلُّ حقلٍ من الطلبِ يُقرأُ **مرّةً واحدة**، والحمولةُ والظرفُ لقطةٌ يُقاسُ منها ويُنقَلُ هي.
    const {
      actor: requestActor,
      destination: destinationId,
      classification: requestClassification,
      resourceId: requestResourceId,
      context: requestContext,
      payload: rawPayload,
      envelope: rawEnvelope,
    } = request;
    const actor = /** @type {{ id?: unknown }} */ (requestActor ?? {});
    const actorId = typeof actor.id === 'string' ? actor.id : 'unknown';
    const claimed = requestClassification ?? UNCONFIRMED_FLOOR;
    const snapshot = snapshotOutgoing(rawPayload, rawEnvelope);
    if (!snapshot.ok) {
      throw await this.#refuse(EGRESS_ERRORS.REQUEST_INVALID, snapshot.reason, {
        actorId,
        destination: String(destinationId),
        bytes: 0,
        classification: String(claimed),
      });
    }
    const { payload, envelope } = snapshot;
    const bytes = EgressGate.sizeOf(payload) + EgressGate.envelopeSizeOf(envelope);
    const facts = { actorId, destination: destinationId, bytes, classification: claimed };

    const destination = this.#destinations.get(destinationId);
    if (destination === undefined) {
      throw await this.#refuse(
        EGRESS_ERRORS.DESTINATION_UNKNOWN,
        `الجهة «${destinationId}» غير معلَنة في سجل الجهات؛ الخروج إلى جهة غير معلَنة ممنوع ولو كان الفاعل مأذوناً بالخروج.`,
        facts,
      );
    }
    if (bytes > this.#maxPayloadBytes) {
      throw await this.#refuse(
        EGRESS_ERRORS.PAYLOAD_TOO_LARGE,
        `الحمولة ${bytes} بايت وحدّ الحِزمة ${this.#maxPayloadBytes}؛ حِزمةٌ فوق الحدّ تُرفض قبل التفويض فلا تُخصم حصّة على مرفوض.`,
        facts,
      );
    }
    const attempts = this.#countAttempt(actorId);
    if (attempts > this.#callsPerWindow) {
      throw await this.#refuse(
        EGRESS_ERRORS.RATE_LIMIT_EXCEEDED,
        `تجاوز الفاعل ${actorId} حدّ المعدّل: ${attempts} محاولة في ${this.#windowMs} مللي ثانية والحدّ ${this.#callsPerWindow}.`,
        facts,
      );
    }

    const resourceId = requestResourceId ?? destination.id;
    const classification = await this.#effectiveClassification(claimed, resourceId, facts);
    facts.classification = classification;
    const policyRequest = {
      actor: requestActor,
      action: EGRESS_ACTION,
      resource: { type: 'data', id: resourceId, classification },
      context: { ...(requestContext ?? {}), destination: destination.id, bytes },
    };
    // قناةُ القياسِ منفصلةٌ عن السياقِ (‏`R6-A-02`): `bytes` هنا هو الحجمُ الذي
    // قاسته البوابةُ من الحمولةِ نفسِها، فيُخصمُ من `egress-bytes` بالبايتِ كما
    // أُعلنَ الحدُّ. وإبقاؤه في السياقِ للسياساتِ لا يجعلُه مصدرَ الخصمِ: سياقٌ
    // يملكُه المُنادي لا يُخصمُ منه.
    const authorizeOptions = { measured: { bytes } };
    const { decision, token } = await (this.#capturedPolicy
      ? apply(EP_AUTHORIZE, this.#enforcementPoint, [policyRequest, authorizeOptions])
      : this.#enforcementPoint.authorize(policyRequest, authorizeOptions));
    if (!decision.allowed) {
      throw await this.#refuse(
        EGRESS_ERRORS.NOT_AUTHORIZED,
        `التفويض رفض الخروج برمز ${decision.code}: ${decision.reason}`,
        facts,
      );
    }

    // R5-B-05: المرتبةُ المختومةُ (‏`sovereign`) لا تخرجُ ولو أذِنَت السياسة. فسياسةُ
    // `pol:deny-egress-of-sensitive` تُطابِقُ الهجاءَ `sensitive`/`secret` لا الاسمَ
    // القانونيَّ `sovereign`، فتصنيفٌ مسجَّلٌ باسمِه القانونيِّ كانَ يَعبُرُها. والفحصُ
    // بعدَ القرارِ لا قبلَه ليبقى رفضُ السياسةِ هو المرئيَّ حيثُ تَرفُض.
    if (this.#lattice.isSealed(classification)) {
      throw await this.#refuse(
        EGRESS_ERRORS.CLASSIFICATION_SEALED,
        `التصنيف «${classification}» مرتبةٌ مختومة؛ لا تخرج خارج الحدود بأي إذنٍ تشغيلي.`,
        facts,
      );
    }

    // التذكرة تُستهلَك هنا، بعد القرار وقبل النقل بسطرٍ واحد.
    try {
      const ticket = token ?? undefined;
      const binding = { actorId, action: EGRESS_ACTION, resourceKey: `data:${resourceId}` };
      if (this.#capturedPolicy) apply(EP_VERIFY, this.#enforcementPoint, [ticket, binding]);
      else this.#enforcementPoint.verify(ticket, binding);
    } catch (error) {
      throw await this.#refuse(
        EGRESS_ERRORS.TICKET_INVALID,
        `تذكرة القرار غير مقبولة: ${error instanceof Error ? error.message : String(error)}`,
        facts,
      );
    }

    // ‏`EGRESS-R9`/`EGRESS-R5` (‏`WL-691`): قيدُ محاولةٍ يُكتَبُ **قبلَ** النقل. فإن رمى السجلُّ هنا لا يخرجُ
    // بايتٌ (‏مغلقٌ عندَ الفشل)، وكلُّ بايتٍ خرجَ له قيدٌ يسبقُه ولو فشلَ ما بعدَه. ومعرِّفُ المحاولةِ يربطُ
    // القيدَ بخاتمتِه: `egress.sent` أو `egress.refused` بـ`afterAttempt: true` (‏ربّما وصلَ الطلبُ إلى الجهة).
    // M1/B1 (‏مراجعة WL-691): يُنتظَرُ القيد. يحمي السجلَّ الذي يرمي متزامناً، والذي يُرجِعُ وعداً لا يُحسَمُ إلا
    // بعدَ الدوام (‏`appendSealed` المختوم)؛ ووعدٌ مرفوضٌ يوقفُ النقل. ومصرِفُ الختمِ المؤجَّلُ مرفوضٌ عندَ البناء.
    const attemptId = randomUUID();
    await this.#attemptLog.append('egress.attempted', actorId, {
      attemptId,
      destination: destination.id,
      uri: destination.uri,
      purpose: destination.purpose,
      bytes,
      classification,
      policyId: decision.policyId,
    });

    let result;
    try {
      result = await this.#transport({
        destination,
        bytes,
        payload,
        ...(envelope === undefined ? {} : { envelope }),
      });
    } catch (error) {
      const refusal = await this.#refuse(
        EGRESS_ERRORS.TRANSPORT_FAILED,
        `فشل النقل إلى ${destination.id}: ${error instanceof Error ? error.message : String(error)}`,
        { ...facts, attemptId, afterAttempt: true },
      );
      // سببُ الناقلِ **المُسمّى** وحدَه (‏`EgressError`، مثلاً `EGRESS_HTTPS_INSECURE`) يبقى للمُنادي لا للسجلّ؛
      // والخطأُ الخامُّ (‏`requestFn` يرمي متزامناً) لا يُعادُ سبباً (‏مراجعةُ `WL-692`، N-a).
      if (error instanceof EgressError) refusal.cause = error;
      throw refusal;
    }

    this.#log.append('egress.sent', actorId, {
      attemptId,
      destination: destination.id,
      uri: destination.uri,
      purpose: destination.purpose,
      bytes,
      classification,
      policyId: decision.policyId,
      attemptsInWindow: attempts,
    });
    return { bytes, destination: destination.id, policyId: decision.policyId, result };
  }
}

// S-1 (‏`WL-686`): لا يُستبدَلُ `send` ولا `isGenuine` على النموذجِ أو الصنفِ بعدَ التحميل.
Object.freeze(EgressGate.prototype);
Object.freeze(EgressGate);

/**
 * ينشئ بوابة الخروج.
 * @param {ConstructorParameters<typeof EgressGate>[0]} deps
 * @returns {EgressGate}
 */
export function createEgressGate(deps) {
  return new EgressGate(deps);
}
