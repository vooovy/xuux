// طبقةُ قنواتِ الإشعارات — واجهةٌ عامةٌ قابلةٌ للتوسعةِ لموصلاتٍ مستقلّة.
//
// **الفكرةُ الأساسيةُ:** لا تُبنى قناةٌ واحدةٌ بترميزٍ خاص. كلُّ قناةٍ موصلٌ
// مستقلٌّ يُحقنُ في المُرسِل، والنتيجةُ موحَّدةٌ عبرَ كلِّ القنوات. فإضافةُ
// قناةٍ جديدةٍ تعني إضافةَ موصلٍ جديدٍ لا إعادةَ كتابةِ المُرسِل.
//
// **وحدٌّ معلَنٌ أول — الحكمُ نقيٌّ واللمسُ محصور:** المُرسِلُ (`NotificationDispatcher`)
// حكمٌ نقيٌّ — يأخذُ قنواتٍ مُحقنةً ويُوجِّهُ الرسالةَ ويُقيِّدُ النتيجة. لا يُرسِلُ
// شيئاً بنفسِه. والقنواتُ (`TelegramBotChannel`، `EmailChannel`) هي اللمسُ — تُرسِلُ
// فعلاً وتُعيدُ النتيجة.
//
// **وحدٌّ معلَنٌ ثانٍ — القبولُ ليس التسليم:** لا يُدَّعى أنّ الرسالةَ وصلت لمجرّدِ
// أنّ طلبَ HTTP نجح. فرّق بين قبولِ المزوِّدِ للرسالةِ (`accepted`/`sent`) وبين
// التسليمِ الفعليِّ (`delivered`). و`delivered` لا يُكتبُ إلا بدليلِ تسليمٍ فعلي.
//
// **وحدٌّ معلَنٌ ثالثٌ — لا loopbackَ ولا mock:** لا يُعتبَرُ اختبارٌ على `localhost`
// أو `127.0.0.1` أو `mock` نجاحاً للإغلاق. والاختبارُ يرفضُ صراحةً أيَّ وجهةٍ
// تبدأُ بـ`http://localhost` أو `http://127.0.0.1`.

/**
 * @typedef {'accepted' | 'sent' | 'delivered' | 'failed' | 'unsupported' | 'not_configured'} NotificationState
 *
 * @typedef {object} NotificationResult
 * @property {string} channel — اسمُ القناةِ (telegram_bot, email, ...)
 * @property {string} ownerId — معرّفُ المالك
 * @property {string} maskedDestination — الوجهةُ بعد الإخفاء
 * @property {NotificationState} state
 * @property {number} attemptedAtMs
 * @property {string | null} providerMessageId — معرّفُ الرسالةِ لدى المزوِّد
 * @property {string | null} providerResult — نتيجةُ المزوِّد (مُنظَّفة)
 * @property {string | null} failureReason
 * @property {string | null} auditRef — مرجعُ سجلِّ التدقيق
 * @property {number | null} egressBytes — البايتاتُ المقيسةُ كما مرَّتْ عبرَ بوّابةِ الخروج (R5-B-04)؛ `null` إذا لم تُقَس
 *
 * @typedef {object} NotificationMessage
 * @property {string} ownerId
 * @property {string} channel — اسمُ القناةِ المطلوبة
 * @property {string} subject
 * @property {string} body
 * @property {number} sentAtMs
 *
 * @typedef {object} NotificationChannel
 * @property {string} name — اسمُ القناةِ (telegram_bot, email, ...)
 * @property {(message: NotificationMessage, destination: string) => Promise<NotificationResult>} send
 */

import { NOTIFICATION_ERRORS, NotificationError } from './errors.mjs';
import { EGRESS_ERRORS, EgressError } from '../egress/egress-gate.mjs';

const LOOPBACK_RE = /^(https?:\/\/)?(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])/i;

/**
 * يرفضُ وجهاتِ loopback وmock — لا يُعتبَرُ اختبارٌ عليها نجاحاً للإغلاق.
 * @param {string} destination
 * @returns {boolean}
 */
export function isLoopbackDestination(destination) {
  return LOOPBACK_RE.test(destination);
}

/**
 * يُتحقَّقُ من أنّ الوجهةَ ليست loopback — ويرفضُها إن كانت.
 * @param {string} destination
 * @throws {NotificationError} LOOPBACK_FORBIDDEN
 */
export function assertNotLoopback(destination) {
  if (isLoopbackDestination(destination)) {
    throw new NotificationError(
      NOTIFICATION_ERRORS.LOOPBACK_FORBIDDEN,
      'وجهةُ loopback أو mock لا تُعتبَرُ نجاحاً للإغلاق',
      { destination: '***' },
    );
  }
}

/**
 * يُنشئُ نتيجةَ إشعارٍ موحَّدةً عبرَ كلِّ القنوات.
 * @param {{
 *   channel: string,
 *   ownerId: string,
 *   maskedDestination: string,
 *   state: NotificationState,
 *   attemptedAtMs: number,
 *   providerMessageId?: string | null,
 *   providerResult?: string | null,
 *   failureReason?: string | null,
 *   auditRef?: string | null,
 *   egressBytes?: number | null,
 * }} input
 * @returns {NotificationResult}
 */
export function createNotificationResult(input) {
  return Object.freeze({
    channel: input.channel,
    ownerId: input.ownerId,
    maskedDestination: input.maskedDestination,
    state: input.state,
    attemptedAtMs: input.attemptedAtMs,
    providerMessageId: input.providerMessageId ?? null,
    providerResult: input.providerResult ?? null,
    failureReason: input.failureReason ?? null,
    auditRef: input.auditRef ?? null,
    egressBytes: input.egressBytes ?? null,
  });
}

/**
 * @typedef {object} DispatcherAudit — السجلُّ الذي يُقيَّدُ فيه كلُّ إرسال (‏`WL-714`، `LIVE-91`).
 * @property {(type: string, actor: string, data: object) => Promise<unknown>} appendSealed
 *   إلحاقٌ **منتظَرٌ** يُحَلُّ بعدَ أن يُختَمَ القيدُ ويُكتَب، ويُرفَضُ إن لم يُكتَب —
 *   كـ`sealedAudit(PersistentEventLog).appendSealed` في الإنتاج (‏ع-١ في `WL-701`).
 */

/**
 * المُرسِلُ — حكمٌ نقيٌّ يأخذُ قنواتٍ مُحقنةً ويُوجِّهُ الرسالةَ ويُقيِّدُ النتيجة.
 *
 * لا يُرسِلُ شيئاً بنفسِه. كلُّ قناةٍ موصلٌ مُحقنٌ، والنتيجةُ موحَّدةٌ عبرَ كلِّها.
 * والسجلُّ الدائمُ مُحقنٌ **وإلزاميٌّ** — فلا إرسالَ بلا أثر:
 *
 * - **`LIVE-91`:** المُرسِلُ لا يُبنى بلا سجلٍّ ذي `appendSealed` (‏`DISPATCHER_AUDIT_REQUIRED`). كانَ
 *   `deps.audit ?? null` و`#recordAudit` يعودُ صامتاً، فتركيبٌ ينسى السجلَّ يُرسِلُ بلا قيد.
 * - **ط-٣ / ع-٨:** القيدُ منتظَرٌ لا مُلقًى. قبلَ القناةِ يُختَمُ `notification.attempted`، فإن لم يُكتَب
 *   **لا تُنادى القناةُ** (‏`DISPATCHER_AUDIT_FAILED`، `afterSend: false`). وبعدَها يُختَمُ
 *   `notification.dispatched` بالمعرِّفِ نفسِه؛ فإن لم يُكتَب رُمِيَ `DISPATCHER_AUDIT_FAILED` بـ`afterSend: true`
 *   — «ربّما خرجت الرسالة»، وقيدُ المحاولةِ مكتوبٌ يدلُّ عليها — لا نجاحٌ يُعادُ بلا خاتمةٍ في السجلّ.
 */
export class NotificationDispatcher {
  /** @type {Map<string, NotificationChannel>} */
  #channels = new Map();

  /**
   * @param {{
   *   channels?: NotificationChannel[],
   *   clock?: () => number,
   *   audit: DispatcherAudit,
   *   forbidLoopback?: boolean,
   * }} deps
   */
  constructor(deps) {
    const audit = deps?.audit;
    if (audit === null || typeof audit !== 'object' || typeof audit.appendSealed !== 'function') {
      throw new NotificationError(
        NOTIFICATION_ERRORS.DISPATCHER_AUDIT_REQUIRED,
        'المُرسِلُ لا يُبنى بلا سجلٍّ ذي appendSealed منتظَر — لا إرسالَ بلا أثر (LIVE-91)',
        {},
      );
    }
    const appendSealed = audit.appendSealed.bind(audit);
    // غلافٌ بواجهةِ `append` المنتظَرة كـ`#attemptLog` في البوابة (‏`WL-691`): مواضعُ النشرِ أدناه
    // صريحةُ النوعِ والحمل، فيقرؤها `guard:events` (‏R2/R3) من شجرةِ الإعراب.
    this.#audit = {
      /** @param {string} type @param {string} actor @param {object} data */
      append: (type, actor, data) => appendSealed(type, actor, data),
    };
    this.#clock = deps.clock ?? (() => Date.now());
    if (typeof this.#clock() !== 'number' || !Number.isFinite(this.#clock())) {
      throw new NotificationError(
        NOTIFICATION_ERRORS.DISPATCHER_CLOCK_INVALID,
        'الساعةُ ليست دالّةً تُعيدُ عدداً',
        {},
      );
    }
    this.#forbidLoopback = deps.forbidLoopback ?? true;
    for (const channel of deps.channels ?? []) {
      this.registerChannel(channel);
    }
  }

  /** @type {() => number} */
  #clock;
  /** @type {{ append: (type: string, actor: string, data: object) => Promise<unknown> }} */
  #audit;
  #forbidLoopback;
  #sequence = 0;

  /**
   * يُسجِّلُ قناةً جديدةً — لا تُبنى قناةٌ بترميزٍ خاص.
   * @param {NotificationChannel} channel
   */
  registerChannel(channel) {
    if (!channel.name || typeof channel.send !== 'function') {
      throw new NotificationError(
        NOTIFICATION_ERRORS.DISPATCHER_CHANNEL_REQUIRED,
        'القناةُ بلا اسمٍ أو دالّةِ إرسال',
        {},
      );
    }
    this.#channels.set(channel.name, channel);
  }

  /**
   * يُوجِّهُ رسالةً عبرَ القناةِ المطلوبةِ ويُقيِّدُ النتيجةَ.
   * @param {NotificationMessage} message
   * @param {string} destination — الوجهةُ الخامُّ (تُخفى في السجلِّ)
   * @returns {Promise<NotificationResult>}
   * @throws {NotificationError} `DISPATCHER_AUDIT_FAILED` إن لم يُكتَبْ قيد — و`detail.afterSend` يقولُ أنادَت القناةُ أم لا
   */
  async dispatch(message, destination) {
    const now = this.#clock();
    const notificationId = `ntf-${now}-${++this.#sequence}`;
    const channel = this.#channels.get(message.channel);
    if (!channel) {
      const result = createNotificationResult({
        channel: message.channel,
        ownerId: message.ownerId,
        maskedDestination: maskDestination(destination),
        state: 'not_configured',
        attemptedAtMs: now,
        failureReason: 'القناةُ غيرُ مُسجَّلةٍ',
      });
      await this.#recordOutcome(result, message, notificationId, false);
      return result;
    }

    if (this.#forbidLoopback) {
      assertNotLoopback(destination);
    }

    // قيدُ المحاولةِ قبلَ أيِّ لمس: إن لم يُختَمْ فلا تُنادى القناة.
    await this.#sealed(
      () =>
        this.#audit.append('notification.attempted', message.ownerId, {
          notificationId,
          channel: message.channel,
          ownerId: message.ownerId,
          maskedDestination: maskDestination(destination),
          attemptedAtMs: now,
          messageSubject: message.subject,
        }),
      'notification.attempted',
      notificationId,
      false,
    );

    let result;
    try {
      result = await channel.send(message, destination);
    } catch (/** @type {unknown} */ error) {
      result = createNotificationResult({
        channel: message.channel,
        ownerId: message.ownerId,
        maskedDestination: maskDestination(destination),
        state: 'failed',
        attemptedAtMs: now,
        failureReason: channelThrowReason(error),
      });
    }

    await this.#recordOutcome(result, message, notificationId, true);
    return result;
  }

  /**
   * يُقيِّدُ نتيجةَ الإشعارِ في السجلِّ الدائمِ منتظَراً — لا إرسالَ بلا أثر.
   * @param {NotificationResult} result
   * @param {NotificationMessage} message
   * @param {string} notificationId
   * @param {boolean} afterSend — هل نادت القناةُ قبلَ هذا القيد
   */
  async #recordOutcome(result, message, notificationId, afterSend) {
    await this.#sealed(
      () =>
        this.#audit.append('notification.dispatched', message.ownerId, {
          notificationId,
          channel: result.channel,
          ownerId: result.ownerId,
          maskedDestination: result.maskedDestination,
          state: result.state,
          attemptedAtMs: result.attemptedAtMs,
          providerMessageId: result.providerMessageId,
          failureReason: result.failureReason,
          messageSubject: message.subject,
        }),
      'notification.dispatched',
      notificationId,
      afterSend,
    );
  }

  /**
   * ينتظرُ الإلحاقَ ويُحوِّلُ فشلَ السجلِّ إلى رمزٍ مسمّى لا يحملُ نصَّ الخطأِ الخامّ.
   * @param {() => Promise<unknown>} write
   * @param {string} event
   * @param {string} notificationId
   * @param {boolean} afterSend
   */
  async #sealed(write, event, notificationId, afterSend) {
    try {
      await write();
    } catch {
      throw new NotificationError(
        NOTIFICATION_ERRORS.DISPATCHER_AUDIT_FAILED,
        afterSend
          ? 'لم يُكتَبْ قيدُ نتيجةِ الإشعار — ربّما خرجت الرسالة، وقيدُ المحاولةِ يدلُّ عليها'
          : 'لم يُكتَبْ قيدُ محاولةِ الإشعار — لم تُنادَ القناة',
        { event, notificationId, afterSend },
      );
    }
  }

  /**
   * يُعيدُ أسماءَ القنواتِ المُسجَّلة.
   * @returns {string[]}
   */
  get channelNames() {
    return Array.from(this.#channels.keys());
  }

  /**
   * يُتحقَّقُ من أنّ قناةً مُسجَّلةٌ.
   * @param {string} name
   * @returns {boolean}
   */
  hasChannel(name) {
    return this.#channels.has(name);
  }
}

/**
 * يُخفي وجهةَ الرسالةِ في السجلِّ — لا تُكتَبُ خامَّةً.
 * @param {string} destination
 * @returns {string}
 */
export function maskDestination(destination) {
  if (destination.length <= 4) return '*'.repeat(destination.length);
  return `${destination.slice(0, 2)}***${destination.slice(-2)}`;
}

/**
 * سببُ الفشلِ حينَ ترمي القناةُ نفسُها (‏`LIVE-90` ③، `WL-722`). النتيجةُ تُقيَّدُ في `notification.dispatched` وتُعادُ
 * للمُنادي، فلا يُنسَخُ إليها إلّا **رمزُ** الخطأِ المسمّى بـ`EgressError.namedText` من القائمةِ المغلقة (‏`WL-729`: لا نصُّه) (‏بالعلامةِ الخاصّةِ ومن وصفِ الخاصّيّةِ
 * الذاتيّة — لا يُنادى `getter` ولا فخُّ وكيل)؛ وما سواه نصٌّ ثابت: رميٌ خامٌّ من قناةٍ قد يحملُ سرّاً أو تفصيلاً داخليّاً.
 * وكانَ `error instanceof Error` نفسُه يُنادي فخَّ `getPrototypeOf` لوكيلٍ مرميٍّ فيُفلِتُ رميٌ خامٌّ من `dispatch`.
 * @param {unknown} error
 * @returns {string}
 */
function channelThrowReason(error) {
  const named = EgressError.namedText(error);
  if (named === null) return 'CHANNEL_THREW: خطأٌ غيرُ مسمّى من القناة (‏نصُّه محجوبٌ، LIVE-90)';
  // `WL-729` (‏مراجعةُ `WL-727` N-A، المسبار P-B): **الاسمُ يُثبِتُ مَن بنى الخطأَ لا مصدرَ نصِّه** — مُنشئُ `EgressError`
  // مُصدَّرٌ فأيُّ قناةٍ تبني به خطأً بأيِّ نصٍّ وأيِّ رمز. فالمنسوخُ الرمزُ من القائمةِ المغلقةِ وحدَه (‏مبدأُ `WL-724`/`WL-725`
  // في بوابةِ الاستدلال)، وما سواه «غيرُ مُدرَج»، والنصُّ محجوب.
  const code = LISTED_EGRESS_CODES.has(named.code) ? named.code : 'CHANNEL_UNLISTED_NAMED_CODE';
  return `CHANNEL_THREW (${code}): نصُّه محجوبٌ (‏LIVE-90)`;
}

/** رموزُ بوابةِ الخروجِ المُدرَجةُ التي تُنسَخُ حرفاً (‏`WL-729`): القائمةُ المغلقةُ لا نمط. */
/** @type {ReadonlySet<string>} */
const LISTED_EGRESS_CODES = new Set(Object.values(EGRESS_ERRORS));
