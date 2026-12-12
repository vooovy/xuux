/**
 * ناقلُ `https` لبوابةِ الخروج — `WL-686` (‏`WL-673/T1`، الفجوة ف4، `M6.05`/G6).
 *
 * **العيبُ الذي يُغلقه هذا الملفّ:** مُوائمُ الاستدلالِ `src/inference/adapters/https.mjs`
 * كان يستوردُ `node:https` ويفتحُ المِقبسَ بنفسِه، فكان أوّلُ خروجٍ إنتاجيٍّ مُحتمَلٍ
 * للدولةِ **لا يمرُّ ببوابةِ الخروجِ** التي يشترطُها G6 («كلُّ خروجٍ خارجيٍّ مُصرَّحٌ
 * ومسجَّل»). فصارَ النقلُ هنا: **ناقلٌ تُبنى به بوابةُ الخروجِ** (‏`transport` في
 * `EgressGate`)، ولا يُنادى إلا من داخلِ `EgressGate.send` بعدَ مطابقةِ الجهةِ وقياسِ
 * الحجمِ وحدِّ المعدَّلِ والتفويضِ واستهلاكِ التذكرة.
 *
 * **أربعةُ حدودٍ لا تُخفَّف:**
 *   1. **العنوانُ من سجلِّ الجهاتِ لا من المُنادي.** الهدفُ هو `destination.uri` المسجَّلُ
 *      في البوابة؛ وإن أعلنَ المُنادي عنواناً متوقَّعاً (‏`envelope.expectedUri`) فخالفَه
 *      رُفِضَ النقلُ قبلَ فتحِ مِقبس (‏`EGRESS_HTTPS_DESTINATION_MISMATCH`) — فلا يُفوَّضُ
 *      الخروجُ إلى جهةٍ ثمّ يُنقَلُ إلى غيرِها.
 *   2. **لا نقلَ بلا تعميةٍ مُتحقَّقٍ منها.** عنوانٌ غيرُ `https:` يُرفَض
 *      (‏`EGRESS_HTTPS_INSECURE`)، وخياراتُ العميلِ من `secureClientOptions` وحدَها — ولا
 *      تُقبَلُ خياراتُ تعميةٍ من المُنادي إلا **مسارَ** شهادةِ جهةِ إصدار.
 *   3. **لا جسمَ بلا سقف.** يُقطَعُ الردُّ عندَ السقفِ ويُعادُ `overflow: true` (‏الطلبُ
 *      خرجَ فعلاً، فيُسجَّلُ خروجُه، والمُنادي يرفضُ الردّ).
 *   4. **لا سلطةَ في الناقل.** لا تفويضَ ولا سجلَّ ولا تصنيف: ذاك للبوابة. والناقلُ لا
 *      يقرأُ مفتاحاً؛ الترويساتُ تأتيه في الظرفِ (‏`envelope.headers`)، وتقيسُها البوابةُ
 *      مع الحمولةِ لأنّها تخرجُ معها.
 *
 * **حدٌّ مُعلَن:** هذا الناقلُ لا يُركَّبُ في مسارٍ يُشغَّلُ في هذه الدفعة، ولا جهةَ مسجَّلةً
 * له في الإعداد: الجهاتُ المأذونةُ وقرارُ المزوِّدِ ومفتاحُه مدخلاتُ المالكِ (‏م1/م2/م7
 * في `docs/decisions/WL-673-live-81-vision-and-inputs.md`).
 */

import process from 'node:process';
import { checkServerIdentity } from 'node:tls';

import { secureClientOptions } from '../transport/tls.mjs';

import { EGRESS_ERRORS, EgressError, sealEgressTransport } from './egress-gate.mjs';

/**
 * دالّةُ الطلبِ بشكلِ `request` من `node:https` — **يحقنُها المُركِّبُ (‏جذرُ التركيب) ولا تستوردُها هذه الوحدة**.
 * @typedef {typeof import('node:https').request} HttpsRequestFn
 */

/**
 * هل المضيفُ عنوانُ IP حرفيّ؟ (‏بديلُ `isIP` من `node:net`، `WL-697`: الوحدةُ لا تستوردُ وحدةَ شبكة.) المُحلِّلُ
 * `URL` يُطبِّعُ IPv4 إلى أربعِ خاناتٍ عشريّة، وIPv6 بينَ قوسَين (‏تُنزَعُ قبلَ النداء) فيه `:` دائماً.
 * @param {string} hostname
 * @returns {boolean}
 */
function isIpLiteral(hostname) {
  return hostname.includes(':') || /^\d{1,3}(?:\.\d{1,3}){3}$/u.test(hostname);
}

/** سقفُ الردِّ الصلبُ للناقل؛ والمُنادي يُخفِّضُه ولا يرفعُه. */
export const EGRESS_HTTPS_MAX_RESPONSE_BYTES = 1_048_576;

/** مُهلةُ الناقلِ الافتراضيّةُ (‏`WL-686`/S-4): نداءٌ بلا إشارةٍ من المُنادي لا يعلقُ أبداً. */
export const EGRESS_HTTPS_DEFAULT_TIMEOUT_MS = 30_000;

export const EGRESS_HTTPS_ERRORS = Object.freeze({
  INSECURE: 'EGRESS_HTTPS_INSECURE',
  DESTINATION_MISMATCH: 'EGRESS_HTTPS_DESTINATION_MISMATCH',
  ENVELOPE_INVALID: 'EGRESS_HTTPS_ENVELOPE_INVALID',
  HEADER_FORBIDDEN: 'EGRESS_HTTPS_HEADER_FORBIDDEN',
  TRUST_MISMATCH: 'EGRESS_HTTPS_TRUST_MISMATCH',
  TIMEOUT: 'EGRESS_HTTPS_TIMEOUT',
  REQUEST_FAILED: 'EGRESS_HTTPS_REQUEST_FAILED',
});

/**
 * ترويساتٌ لا يضعُها المُنادي (‏`WL-686`/S-3): `host` يُغيِّرُ هويّةَ TLS والمضيفَ المطلوبَ عن الجهةِ
 * المسجَّلة (‏واجهةٌ مشترَكةٌ تُبلِغُ مستأجِراً آخر)، والبقيّةُ تُفسِدُ تأطيرَ الطلبِ أو تفتحُ نفقاً.
 * والمقارنةُ بالحرفِ الصغير.
 */
export const EGRESS_HTTPS_FORBIDDEN_HEADERS = Object.freeze([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'upgrade',
  'te',
  'trailer',
  'keep-alive',
  'expect',
]);

/**
 * ظرفُ النقلِ: ما يلزمُ الناقلَ وليس بياناتٍ للدولة. يُمرَّرُ عبرَ `EgressRequest.envelope`.
 * @typedef {object} HttpsEgressEnvelope
 * @property {Record<string, string>} [headers] ترويساتٌ تخرجُ مع الحمولة (‏تقيسُها البوابة)
 * @property {string} [expectedUri] العنوانُ الذي يتوقّعُه المُنادي؛ يُطابَقُ بالمسجَّل
 * @property {string} [caFile] يُقبَلُ **مطابقاً** لـ`caFile` الجهةِ المسجَّلةِ وحدَه (‏S-5)؛ وجذرُ الثقةِ منها
 * @property {AbortSignal} [signal] إشارةُ الإجهاض (‏المُهلة)
 * @property {number} [maxResponseBytes] سقفٌ أدنى من سقفِ الناقلِ إن أُريد
 */

/**
 * يحجبُ قيمَ الترويساتِ من نصٍّ يخرجُ إلى السجلِّ أو المُنادي (‏`WL-686`/S-6): الناقلُ وحدَه يعرفُ
 * القيمَ، فهو الضامنُ ألّا يحملَها خطأٌ إلى `egress.refused`.
 * @param {string} text
 * @param {Record<string, string>} headers
 * @returns {string}
 */
function redactHeaderValues(text, headers) {
  let out = text;
  for (const value of Object.values(headers)) {
    if (typeof value !== 'string' || value.length < 4) continue;
    out = out.split(value).join('[محجوب]');
    // والقيمةُ بلا بادئةِ المخطَّطِ (‏`Bearer <مفتاح>`) تُحجَبُ كذلك.
    const bare = value.replace(/^[A-Za-z]+\s+/u, '');
    if (bare !== value && bare.length >= 4) out = out.split(bare).join('[محجوب]');
  }
  return out;
}

/**
 * @param {string} code
 * @param {string} message
 * @param {Record<string, unknown>} [detail]
 * @returns {never}
 */
function refuse(code, message, detail = {}) {
  // الرمزُ في صدرِ الرسالةِ أيضاً: البوابةُ تلفُّ خطأَ الناقلِ في `EGRESS_TRANSPORT_FAILED`
  // برسالتِه، فيبقى السببُ المُسمّى مقروءاً في سجلِّ الرفضِ وعندَ المُنادي.
  throw new EgressError(code, `${code}: ${message}`, detail);
}

/**
 * يُنشئُ ناقلَ `https` لبوابةِ الخروج **مختوماً** (‏`EGRESS-R8`، `WL-692`): يُرجِعُ مقبضاً لا يُنادى،
 * يُمرَّرُ إلى `createEgressGate({ transport })` فيُربَطُ بها مرّةً واحدة، ولا يفتحُ مِقبساً إلا من داخلِ
 * `EgressGate.send` بعدَ التفويضِ وقيدِ المحاولة. ودالّةُ النقلِ أدناه لا تُرَدُّ ولا تُصدَّرُ ولا تُعلَّقُ
 * على المقبض. والحاجزُ `scripts/guard-inference.mjs` (‏`I13`/`I14`) يبقى طبقةً ساكنةً فوقَ هذا.
 *
 * **`requestFn` إلزاميٌّ (‏`EGRESS-R8`، `WL-697`):** كانَ افتراضيّاً إلى `node:https` المستورَدِ هنا، فكلُّ
 * مستوردٍ للمصنعِ ملكَ سلطةَ شبكةٍ حقيقيّةً دونَ أن يستوردَ بدائيّةَ شبكة (‏مقيسٌ: `RA-1`). والآنَ لا سلطةَ
 * شبكةٍ في هذه الوحدة: المقبضُ يملكُ ما تملكُه `requestFn` المحقونةُ لا أكثر (‏لا تضخيم)، فمَن لا يملكُ بدائيّةَ
 * الشبكةِ لا يُصدِرُ مقبضاً يبلغُها. **والمُثبَتُ «لا تضخيم» لا «الجذرُ وحدَه يملكُ البدائيّة»** (‏مراجعةُ `WL-697`،
 * R-1): جذرُ التركيبِ **يجبُ** أن يحقنَها مرّة، لكنّ كلَّ وحدةٍ في Node تملكُ سلطةً محيطةً (‏`fetch`،
 * `createRequire`)، ولا حاجزَ ساكنٌ في المستودعِ كلِّه لمَن يستوردُ بدائيّاتِ الشبكة (‏`LIVE-87`).
 *
 * @param {{ requestFn?: HttpsRequestFn, env?: NodeJS.ProcessEnv, maxResponseBytes?: number, timeoutMs?: number }} [options]
 * @returns {Readonly<{ label: string }>}
 */
export function createHttpsEgressTransport(options = {}) {
  const requestFn = options.requestFn;
  const env = options.env ?? process.env;
  const hardCap = Math.min(
    options.maxResponseBytes ?? EGRESS_HTTPS_MAX_RESPONSE_BYTES,
    EGRESS_HTTPS_MAX_RESPONSE_BYTES,
  );
  const timeoutMs = options.timeoutMs ?? EGRESS_HTTPS_DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    refuse(
      EGRESS_HTTPS_ERRORS.ENVELOPE_INVALID,
      `مُهلةُ الناقلِ «${String(timeoutMs)}» ليست عدداً صحيحاً موجباً؛ ونقلٌ بلا مُهلةٍ نقلٌ قد يعلقُ أبداً.`,
    );
  }
  if (typeof requestFn !== 'function') {
    throw new EgressError(
      EGRESS_ERRORS.DEPENDENCY_MISSING,
      'ناقلُ `https` يحتاجُ `requestFn` يحقنُه جذرُ التركيب: هذه الوحدةُ لا تملكُ بدائيّةَ شبكة، ولا يُصدِرُ مقبضاً يبلغُ الشبكةَ مَن لا يملكُها (‏`EGRESS-R8`).',
    );
  }

  /**
   * @param {{ destination: import('./egress-gate.mjs').EgressDestination, bytes: number, payload: string | Uint8Array, envelope?: HttpsEgressEnvelope }} record
   * @returns {Promise<{ status: number, text: string, overflow: boolean }>}
   */
  const httpsEgressTransport = async function httpsEgressTransport({
    destination,
    payload,
    envelope = {},
  }) {
    /** @type {URL} */
    let target;
    try {
      target = new URL(destination.uri);
    } catch {
      refuse(
        EGRESS_HTTPS_ERRORS.INSECURE,
        `عنوانُ الجهةِ المسجَّلةِ «${destination.id}» لا يُحلَّل؛ ولا يُنقَلُ إلى نصٍّ لا يُعرَفُ مضيفُه.`,
        { destination: destination.id },
      );
    }
    if (target.protocol !== 'https:') {
      refuse(
        EGRESS_HTTPS_ERRORS.INSECURE,
        `الجهةُ «${destination.id}» مسجَّلةٌ بـ«${target.protocol}» لا «https:»؛ وخروجٌ بلا تعميةٍ خروجٌ مقروءٌ على الطريق.`,
        { destination: destination.id, protocol: target.protocol },
      );
    }
    if (target.username !== '' || target.password !== '') {
      refuse(
        EGRESS_HTTPS_ERRORS.INSECURE,
        `عنوانُ الجهةِ «${destination.id}» يحمِلُ اسماً أو كلمةَ مرورٍ في نفسِه؛ والعنوانُ يُكتَبُ في سجلِّ الخروج.`,
        { destination: destination.id },
      );
    }
    if (envelope.expectedUri !== undefined) {
      /** @type {string} */
      let expected;
      try {
        expected = new URL(envelope.expectedUri).href;
      } catch {
        expected = String(envelope.expectedUri);
      }
      if (expected !== target.href) {
        refuse(
          EGRESS_HTTPS_ERRORS.DESTINATION_MISMATCH,
          `المُنادي يتوقّعُ عنواناً غيرَ المسجَّلِ للجهةِ «${destination.id}»؛ ولا يُفوَّضُ خروجٌ إلى جهةٍ ثمّ يُنقَلُ إلى غيرِها.`,
          { destination: destination.id },
        );
      }
    }
    const headers = envelope.headers ?? {};
    for (const [key, value] of Object.entries(headers)) {
      if (typeof value !== 'string' || /[\r\n]/u.test(value) || /[\r\n:]/u.test(key)) {
        refuse(
          EGRESS_HTTPS_ERRORS.ENVELOPE_INVALID,
          `الترويسةُ «${key}» في ظرفِ النقلِ ليست نصّاً سليماً؛ ولا تُحقَنُ أسطرٌ في طلبٍ خارج.`,
          { destination: destination.id, header: key },
        );
      }
      const name = key.toLowerCase();
      if (EGRESS_HTTPS_FORBIDDEN_HEADERS.includes(name) || name.startsWith('proxy-')) {
        refuse(
          EGRESS_HTTPS_ERRORS.HEADER_FORBIDDEN,
          `الترويسةُ «${key}» لا يضعُها المُنادي: المضيفُ وهويّةُ TLS وتأطيرُ الطلبِ من الجهةِ المسجَّلةِ «${destination.id}» وحدَها.`,
          { destination: destination.id, header: key },
        );
      }
    }
    // S-5: جذرُ الثقةِ من الجهةِ المسجَّلة؛ ومُنادٍ يُعلِنُ غيرَه يُرفَضُ لا يُطاع.
    if (envelope.caFile !== undefined && envelope.caFile !== destination.caFile) {
      refuse(
        EGRESS_HTTPS_ERRORS.TRUST_MISMATCH,
        `جهةُ الإصدارِ التي يُعلِنُها المُنادي ليست المربوطةَ بالجهةِ «${destination.id}»؛ ولا يختارُ المُنادي مَن يُصدَّق.`,
        { destination: destination.id },
      );
    }
    const cap = Math.min(envelope.maxResponseBytes ?? hardCap, hardCap);
    const body = payload instanceof Uint8Array ? payload : Buffer.from(String(payload), 'utf8');
    // التعميةُ من موضعِها الواحدِ في الدولة؛ ومن المُنادي **مسارُ** جهةِ الإصدارِ وحدَه.
    const tls = secureClientOptions({
      ...(destination.caFile === undefined ? {} : { caFile: destination.caFile }),
      env,
    });
    // S-3: هويّةُ TLS من مضيفِ الجهةِ المسجَّلةِ صراحةً لا من ترويسة. و`servername` لا يكونُ عنوانَ IP
    // (‏RFC 6066)، والتحقّقُ من الشهادةِ مربوطٌ بالمضيفِ المسجَّلِ في الحالين.
    const hostname = target.hostname.replace(/^\[|\]$/gu, '');
    /** @param {string} _host @param {import('node:tls').PeerCertificate} cert */
    const verifyIdentity = (_host, cert) => checkServerIdentity(hostname, cert);

    return new Promise((resolve, reject) => {
      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let timer;
      /** @param {(value: any) => void} settle */
      const once = (settle) => (/** @type {any} */ value) => {
        if (timer !== undefined) clearTimeout(timer);
        timer = undefined;
        settle(value);
      };
      const done = once(resolve);
      const fail = once((/** @type {unknown} */ error) => {
        if (error instanceof EgressError) {
          reject(error);
          return;
        }
        const failure = /** @type {Error & { code?: unknown }} */ (error);
        const code = EGRESS_HTTPS_ERRORS.REQUEST_FAILED;
        reject(
          new EgressError(
            code,
            redactHeaderValues(
              `${code}: ${String(failure?.message ?? failure)}${typeof failure?.code === 'string' ? ` (${failure.code})` : ''}`,
              headers,
            ),
            { destination: destination.id },
          ),
        );
      });
      const call = requestFn(
        {
          ...tls,
          method: 'POST',
          hostname: target.hostname,
          ...(isIpLiteral(hostname) ? {} : { servername: hostname }),
          checkServerIdentity: verifyIdentity,
          ...(target.port === '' ? {} : { port: Number(target.port) }),
          path: `${target.pathname}${target.search}`,
          headers: { ...headers, host: target.host, 'content-length': String(body.byteLength) },
          ...(envelope.signal === undefined ? {} : { signal: envelope.signal }),
        },
        (response) => {
          /** @type {Buffer[]} */
          const chunks = [];
          let size = 0;
          let overflow = false;
          response.on('data', (/** @type {Buffer} */ chunk) => {
            if (overflow) return;
            size += chunk.byteLength;
            if (size > cap) {
              overflow = true;
              response.destroy();
              call.destroy();
              done({ status: response.statusCode ?? 0, text: '', overflow: true });
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => {
            if (overflow) return;
            done({
              status: response.statusCode ?? 0,
              text: Buffer.concat(chunks).toString('utf8'),
              overflow: false,
            });
          });
          response.on('error', (/** @type {Error} */ error) => {
            if (!overflow) fail(error);
          });
        },
      );
      call.on('error', (/** @type {Error} */ error) => fail(error));
      // S-4: مُهلةٌ كلّيّةٌ للنداءِ كلِّه (‏اتّصالاً وتعميةً وجسماً) مستقلّةٌ عن إشارةِ المُنادي.
      timer = setTimeout(() => {
        call.destroy(
          new EgressError(
            EGRESS_HTTPS_ERRORS.TIMEOUT,
            `${EGRESS_HTTPS_ERRORS.TIMEOUT}: النقلُ إلى «${destination.id}» تجاوزَ ${timeoutMs} مللي ثانية.`,
            { destination: destination.id, timeoutMs },
          ),
        );
      }, timeoutMs);
      timer.unref?.();
      call.end(body);
    });
  };
  return sealEgressTransport(
    /** @type {Parameters<typeof sealEgressTransport>[0]} */ (
      /** @type {unknown} */ (httpsEgressTransport)
    ),
    'https',
  );
}
