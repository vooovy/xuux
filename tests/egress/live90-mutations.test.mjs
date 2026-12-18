/**
 * `LIVE-90` (‏`WL-699`) — قياسُ التنقيحِ عندَ الحدودِ المتّجهةِ إلى الخارجِ بالطفرات: كلُّ طفرةٍ تُعيدُ تسرُّباً بعينِه (‏أو
 * تُعمي التنقيحَ) في نسخةٍ مؤقّتةٍ من الشجرة، ثمّ يُشغَّلُ `live90-outward-boundaries.test.mjs` عليها، **ويجبُ أن يرسبَ**
 * اختبارُها المسمّى وينجحَ غيرُه. والشجرةُ غيرُ المطفَّرةِ تنجحُ في النسخةِ نفسِها. (‏النمطُ نفسُه في `live84-mutations`.)
 */
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { registerTmpRoot } from '../helpers/tmp-roots.mjs';

const ROOT = process.cwd();
const TARGET = path.join('tests', 'egress', 'live90-outward-boundaries.test.mjs');
const GATE = path.join('src', 'egress', 'egress-gate.mjs');
const TELEGRAM = path.join('src', 'notifications', 'channels', 'telegram-bot.mjs');
const EMAIL = path.join('src', 'notifications', 'channels', 'email.mjs');
const ADAPTER = path.join('src', 'inference', 'adapters', 'https.mjs');
const INFER = path.join('src', 'inference', 'inference-gate.mjs');
const CONTRACT = path.join('src', 'inference', 'adapters', 'contract.mjs');
const DISPATCHER = path.join('src', 'notifications', 'dispatcher.mjs');

/**
 * @typedef {{ name: string, file: string, expect: string[], edits: Array<[string | RegExp, string]> }} Mutant
 * @type {Mutant[]}
 */
const MUTANTS = [
  {
    name: 'المُرسِلُ ينسخُ نصَّ رميِ القناةِ الخامَّ (‏العيبُ قبلَ الإصلاح، `LIVE-90` ③)',
    file: DISPATCHER,
    expect: ['V90-7'],
    edits: [
      [
        'failureReason: channelThrowReason(error),',
        "failureReason: error instanceof Error ? error.message : 'خطأٌ غيرُ معروف',",
      ],
    ],
  },
  {
    name: 'المُرسِلُ يحجبُ المسمّى كذلك (‏تنقيحٌ أعمى)',
    file: DISPATCHER,
    expect: ['V90-8'],
    edits: [
      [
        '  const named = EgressError.namedText(error);\n  if (named === null)',
        '  const named = null;\n  if (named === null)',
      ],
    ],
  },
  {
    name: 'Telegram ينسخُ نصَّ الخطأِ الخامَّ (‏العيبُ قبلَ الإصلاح)',
    file: TELEGRAM,
    expect: ['V90-1'],
    edits: [
      [
        'failureReason: telegramFailureReason(error),',
        'failureReason: `EGRESS_REFUSED: ${error instanceof Error ? error.message : String(error)}`,',
      ],
    ],
  },
  {
    name: 'البريدُ ينسخُ نصَّ الخطأِ الخامَّ (‏العيبُ قبلَ الإصلاح)',
    file: EMAIL,
    expect: ['V90-2'],
    edits: [
      [
        "${named?.text ?? 'خطأٌ غيرُ مسمّى (‏نصُّه محجوبٌ، LIVE-90)'}",
        '${error instanceof Error ? error.message : String(error)}',
      ],
    ],
  },
  {
    name: 'المُوائمُ ينسخُ نصَّ الرميِ الخامِّ محجوباً منه المفتاحُ وحدَه (‏العيبُ قبلَ الإصلاح)',
    file: ADAPTER,
    expect: ['V90-5'],
    edits: [
      [
        "'نداءُ المزوّدِ فشلَ في النقلِ: خطأٌ غيرُ مسمّى من بوابةِ الخروج (‏نصُّه محجوبٌ، LIVE-90)',",
        '`نداءُ المزوّدِ فشلَ في النقلِ: ${redact(String(/** @type {any} */ (error)?.message ?? error), call.secret)}`,',
      ],
    ],
  },
  {
    name: 'namedText يقرأُ الخاصّيّةَ قراءةً (‏ينادي getter) لا وصفَها',
    file: GATE,
    expect: ['V90-4'],
    edits: [
      [
        "const d = Reflect.getOwnPropertyDescriptor(/** @type {object} */ (candidate), key);\n        return d !== undefined && 'value' in d && typeof d.value === 'string' ? d.value : null;",
        "const v = /** @type {any} */ (candidate)[key];\n        return typeof v === 'string' ? v : null;",
      ],
    ],
  },
  {
    name: 'المسمّى بـinstanceof لا بالعلامة',
    file: GATE,
    expect: ['V90-1', 'V90-2', 'V90-4'],
    edits: [
      [
        '    if (!EgressError.isNamed(candidate)) return null;',
        '    if (!(candidate instanceof EgressError)) return null;',
      ],
    ],
  },
  {
    name: 'التنقيحُ الأعمى يحجبُ المسمّى كذلك',
    file: GATE,
    expect: ['V90-3', 'V90-6'],
    edits: [['    if (!EgressError.isNamed(candidate)) return null;', '    return null;']],
  },
  {
    name: 'بوابةُ الاستدلالِ تنسخُ نصَّ الخطأِ الداخليِّ الخامَّ (‏العيبُ قبلَ `WL-723`)',
    file: INFER,
    expect: ['V90-9'],
    edits: [
      [
        "  if (named === null) return 'خطأٌ داخليٌّ غيرُ مسمّى (‏نصُّه محجوبٌ، LIVE-90)';",
        '  if (named === null) return String(/** @type {any} */ (error)?.message ?? error);',
      ],
    ],
  },
  {
    name: 'بوابةُ الاستدلالِ تنسخُ نصَّ رفضِ `verify` الحرَّ',
    file: INFER,
    expect: ['V90-9'],
    edits: [
      ['${verifyRefusalCode(error)}', '${String(/** @type {any} */ (error)?.message ?? error)}'],
    ],
  },
  {
    name: 'بوابةُ الاستدلالِ تحجبُ المسمّى كذلك (‏تنقيحٌ أعمى)',
    file: INFER,
    expect: ['V90-10'],
    edits: [
      [
        '  const named = EgressError.namedText(error) ?? InferenceAdapterError.namedText(error);',
        '  const named = null;',
      ],
    ],
  },
  {
    name: 'مُوائمٌ مسمّى بـinstanceof لا بالعلامة',
    file: CONTRACT,
    expect: ['V90-10', 'V90-16'],
    edits: [
      [
        '      if (!InferenceAdapterError.isNamed(candidate)) return null;',
        '      if (!(candidate instanceof InferenceAdapterError)) return null;',
      ],
    ],
  },
  // ── `WL-724`: عودةُ كلِّ عيبٍ من المراجعةِ المستقلّة (‏D-1..D-4، T-1، O-1) ومساراتِه البديلة ──
  {
    name: 'D-1: المُوائمُ ينسخُ مُقتطَعَ ردِّ المزوّدِ في `PROVIDER_REFUSED` (‏العيبُ قبلَ `WL-724`)',
    file: ADAPTER,
    expect: ['V90-11'],
    edits: [
      [
        'نصُّه من المزوّدِ فلا يُنسَخ، LIVE-90).`,\n            { adapterId: declaration.id, status,',
        '${text.slice(0, 200)}).`,\n            { adapterId: declaration.id, status,',
      ],
    ],
  },
  {
    name: 'D-1: المُوائمُ ينسخُ ما تقتبسُه رسالةُ `JSON.parse` من الجسمِ في `RESPONSE_UNREADABLE`',
    file: ADAPTER,
    expect: ['V90-11'],
    edits: [['`ردُّ المزوّدِ ليس JSON صالحاً (‏', '`ردُّ المزوّدِ ليس JSON صالحاً ${text} (‏']],
  },
  {
    name: 'D-1 (‏مسارٌ بديل): العقدُ ينسخُ اسمَ النموذجِ المُبلَغَ عنه في `MODEL_MISMATCH`',
    file: CONTRACT,
    expect: ['V90-11'],
    edits: [
      [
        'المُوائمُ نفَّذَ على نموذجٍ غيرِ الذي',
        'المُوائمُ نفَّذَ على «${String(modelId)}» نموذجٍ غيرِ الذي',
      ],
    ],
  },
  {
    name: 'D-1/D-2: بوابةُ الاستدلالِ تنسخُ نصَّ المسمّى لأنّه مسمّى (‏العيبُ قبلَ `WL-724`)',
    file: INFER,
    expect: ['V90-10'],
    edits: [['  return `${code} (${facts', '  return `${code}: ${named.text} (${facts']],
  },
  {
    name: 'D-1: بوابةُ الاستدلالِ تنسخُ كلَّ مفاتيحِ التفصيلِ لا القائمةَ المغلقة',
    file: INFER,
    expect: ['V90-10', 'V90-18'],
    edits: [
      [
        '    for (const [key, valid] of DIAGNOSTIC_FACTS) {\n      const value = own(detail, key);\n      if (valid(value))',
        '    for (const key of Object.keys(/** @type {object} */ (detail))) {\n      const value = own(detail, key);\n      if (value !== undefined)',
      ],
    ],
  },
  {
    name: 'N-1/R2: مُتحقِّقُ قيمِ الوقائعِ يقبلُ كلَّ قيمة (‏مفاتيحُ القائمةِ وحدَها)',
    file: INFER,
    expect: ['V90-18'],
    edits: [['      if (valid(value)) parts.push', '      if (value !== undefined) parts.push']],
  },
  {
    name: 'N-1/R2: نصٌّ حرٌّ يطابقُ نمطَ رمزٍ قصيرٍ يُقبَلُ في الوقائع (‏شكلُ `WL-724`)',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        '      if (valid(value)) parts.push',
        "      if (valid(value) || (typeof value === 'string' && /^[A-Za-z0-9_.:/-]{1,80}$/u.test(value))) parts.push",
      ],
    ],
  },
  {
    name: 'N-1: `adapterId` يعودُ إلى الوقائعِ المنسوخة',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        "  ['egressCode',",
        "  ['adapterId', (v) => typeof v === 'string' && /^[A-Za-z0-9_.:/-]{1,80}$/u.test(v)],\n  ['egressCode',",
      ],
    ],
  },
  {
    name: 'N-1/P4b: رمزُ المسمّى يُنسَخُ بلا القائمةِ المغلقة',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        "KNOWN_NAMED_CODES.has(named.code) ? named.code : 'INFERENCE_UNLISTED_NAMED_CODE'",
        'named.code',
      ],
    ],
  },
  {
    name: 'N-2/P5: حدُّ `infer` يُمرِّرُ كلَّ `InferenceError` بالعلامةِ لا ما رفعَته البوابة',
    file: INFER,
    expect: ['V90-19'],
    edits: [
      [
        '      if (raisedByGate(error)) throw error;',
        '      if (InferenceError.isNamed(error)) throw error;',
      ],
    ],
  },
  {
    name: 'N-2: موضعُ قراءةِ الميزانيةِ يُعيدُ نصَّ أيِّ `InferenceError`',
    file: INFER,
    expect: ['V90-19'],
    edits: [
      [
        '        raisedByGate(error)\n          ? error.message\n          : `مخزنُ ميزانيةِ الاستدلالِ لم يُستعَد',
        '        InferenceError.isNamed(error)\n          ? error.message\n          : `مخزنُ ميزانيةِ الاستدلالِ لم يُستعَد',
      ],
    ],
  },
  {
    name: 'F-1/M7: مفتاحُ البصمةِ من رقمِ العمليّة (‏طفرةُ المراجعِ حرفاً)',
    file: CONTRACT,
    expect: ['V90-22'],
    edits: [['randomBytes(32)', 'Buffer.from(String(process.pid))']],
  },
  {
    name: 'F-2/M8: القائمةُ المغلقةُ تقبلُ بادئةَ `INFERENCE_` (‏طفرةُ المراجعِ حرفاً)',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        'KNOWN_NAMED_CODES.has(named.code)',
        "(KNOWN_NAMED_CODES.has(named.code) || named.code.startsWith('INFERENCE_'))",
      ],
    ],
  },
  {
    name: 'F-2: القائمةُ المغلقةُ تقبلُ بادئةَ `EGRESS_`',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        'KNOWN_NAMED_CODES.has(named.code)',
        "(KNOWN_NAMED_CODES.has(named.code) || named.code.startsWith('EGRESS_'))",
      ],
    ],
  },
  {
    name: 'F-3/M2: حدّا `boundedInteger` محذوفان',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        '    Number.isSafeInteger(v) &&\n    /** @type {number} */ (v) >= 0 &&\n    /** @type {number} */ (v) <= 2 ** 31',
        '    Number.isSafeInteger(v)',
      ],
    ],
  },
  {
    name: 'F-3: حدُّ `boundedInteger` الأعلى بلا مساواة (‏خطأُ حدٍّ بواحد)',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      ['    /** @type {number} */ (v) <= 2 ** 31', '    /** @type {number} */ (v) < 2 ** 31'],
    ],
  },
  {
    name: 'F-3/M3: `status` يقبلُ أيَّ عددٍ صحيح',
    file: INFER,
    expect: ['V90-18'],
    edits: [
      [
        '      Number.isInteger(v) && /** @type {number} */ (v) >= 100 && /** @type {number} */ (v) <= 599,',
        '      Number.isInteger(v),',
      ],
    ],
  },
  {
    name: 'F-4/M6: `#loadBudgets` لا يُعلِّمُ رفضَه بـ`gateRaised`',
    file: INFER,
    expect: ['V90-14'],
    edits: [
      [
        '      throw gateRaised(\n        new InferenceError(\n          INFERENCE_ERRORS.BUDGET_UNREADABLE,',
        '      throw (/** @param {Error} e */ (e) => e)(\n        new InferenceError(\n          INFERENCE_ERRORS.BUDGET_UNREADABLE,',
      ],
    ],
  },
  // ‏لا طفرةَ لموضعِ كتابةِ الميزانيةِ (‏`raisedByGate` ← `isNamed`): طفرةٌ مكافئة — كلُّ ما في `#persistBudgets` داخلَ `try`
  // يُلَفُّ بـ`gateRaised`، فلا يبلغُ الموضعَ إلّا ما رفعَته البوابة. وحالةُ «كتابة» في `V90-19` تقيسُ السلوكَ لا الطفرة.
  {
    name: 'N-3/R1: علامةُ تحميلِ الميزانيةِ قبلَ الاستعادة (‏طفرةُ المراجعِ حرفاً)',
    file: INFER,
    expect: ['V90-20'],
    edits: [
      [
        '    this.budgetRestore(entries);\n    this.budgetLoaded = true;',
        '    this.budgetLoaded = true;\n    this.budgetRestore(entries);',
      ],
    ],
  },
  {
    name: 'N-3/R3: مفتاحُ البصمةِ ثابتٌ لا عشوائيّ (‏طفرةُ المراجعِ حرفاً)',
    file: CONTRACT,
    expect: ['V90-21'],
    edits: [
      [
        'const UNTRUSTED_FINGERPRINT_KEY = randomBytes(32);',
        "const UNTRUSTED_FINGERPRINT_KEY = Buffer.from('fixed-key'); void randomBytes;",
      ],
    ],
  },
  {
    name: 'D-3: رميُ `authorize` يخرجُ بلا رفضِ تفويضٍ مقيَّد (‏العيبُ قبلَ `WL-724`)',
    file: INFER,
    expect: ['V90-13'],
    edits: [
      [
        '      throw await this.#refuse(\n        INFERENCE_ERRORS.AUTHORIZATION_FAILED,',
        '      throw error;\n      throw await this.#refuse(\n        INFERENCE_ERRORS.AUTHORIZATION_FAILED,',
      ],
    ],
  },
  {
    name: 'D-3/D-4: `#refuse` يدّعي قيداً لم يُكتَب',
    file: INFER,
    expect: ['V90-13', 'V90-14'],
    edits: [['      recorded = false;', '      recorded = true;']],
  },
  {
    name: 'D-3: رميُ السجلِّ عندَ قيدِ الرفضِ يخرجُ خامّاً',
    file: INFER,
    expect: ['V90-13', 'V90-14'],
    edits: [
      ['    } catch {\n      recorded = false;\n    }', '    } catch (e) {\n      throw e;\n    }'],
    ],
  },
  {
    name: 'D-4: `BUDGET_UNREADABLE` يُرمى بلا قيدِ رفض (‏العيبُ قبلَ `WL-724`)',
    file: INFER,
    expect: ['V90-14', 'V90-15'],
    edits: [
      [
        '      budget = this.#budgetFor(actorId);\n    } catch (error) {',
        '      budget = this.#budgetFor(actorId);\n    } catch (error) {\n      throw error;',
      ],
    ],
  },
  {
    name: 'D-4: `BUDGET_UNPERSISTED` يُرمى بعدَ الاستهلاكِ بلا قيدِ رفض (‏العيبُ قبلَ `WL-724`)',
    file: INFER,
    expect: ['V90-14'],
    edits: [
      [
        '      this.#persistBudgets();\n    } catch (error) {',
        '      this.#persistBudgets();\n    } catch (error) {\n      throw error;',
      ],
    ],
  },
  {
    name: 'مسارٌ بديل: حدُّ `infer` الكلّيُّ يُمرِّرُ الرميَ الخامّ',
    file: INFER,
    expect: ['V90-15'],
    edits: [['      if (raisedByGate(error)) throw error;', '      throw error;']],
  },
  {
    name: 'مسارٌ بديل: ما رفعَته البوابةُ يُعرَفُ بـinstanceof لا بمجموعتِها الخاصّة (‏`WL-725`)',
    file: INFER,
    expect: ['V90-19'],
    edits: [
      [
        "  return typeof candidate === 'object' && candidate !== null && GATE_RAISED.has(candidate);",
        '  return candidate instanceof InferenceError;',
      ],
    ],
  },
  {
    name: 'مسارٌ بديل: إشارةُ حجرٍ رمت تُعلَنُ مختومة',
    file: INFER,
    expect: ['V90-15'],
    edits: [['        quarantineReported = false;', '        quarantineReported = true;']],
  },
  {
    name: 'T-1: `InferenceAdapterError.namedText` يقرأُ `message` قراءةً (‏ينادي getter) — طفرةُ المراجع',
    file: CONTRACT,
    expect: ['V90-16'],
    edits: [
      [
        "      const text = own('message');",
        '      const text = String(/** @type {any} */ (candidate).message);',
      ],
    ],
  },
  {
    name: 'O-1: Telegram ينسخُ `description` بلا قيدٍ إلى `failureReason` (‏العيبُ قبلَ `WL-724`)',
    file: TELEGRAM,
    expect: ['V90-17'],
    edits: [
      [
        'failureReason: boundedTelegramText(data.description) ??',
        'failureReason: data.description ??',
      ],
    ],
  },
  {
    name: 'O-1 (‏مسارٌ بديل): `providerResult` ينسخُ `description` بلا قيد',
    file: TELEGRAM,
    expect: ['V90-17'],
    edits: [
      [
        '    return boundedTelegramText(d.description) ?? `error_code: ${code}`;',
        '    return String(d.description ?? `error_code: ${code}`);',
      ],
    ],
  },
  {
    name: 'O-1: سقفُ الطولِ يسقط',
    file: TELEGRAM,
    expect: ['V90-17'],
    edits: [['chars.length <= TELEGRAM_MAX_DESCRIPTION_CHARS', 'true']],
  },
  {
    name: 'O-1: محارفُ التحكّمِ والاتّجاهِ لا تُزال',
    file: TELEGRAM,
    expect: ['V90-17'],
    edits: [["    .replace(/[\\p{Cc}\\p{Cf}\\u2028\\u2029]+/gu, ' ')\n", '']],
  },
  {
    name: 'B-1/R-M1: القائمةُ المغلقةُ ونمطٌ عريضٌ `^INFERENCE_[A-Z_]+$` (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [
      [
        'KNOWN_NAMED_CODES.has(named.code)',
        '(KNOWN_NAMED_CODES.has(named.code) || /^INFERENCE_[A-Z_]+$/u.test(named.code))',
      ],
    ],
  },
  {
    name: 'B-1/R-M2: القائمةُ المغلقةُ ونمطٌ عريضٌ `^EGRESS_[A-Z_]+$` (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [
      [
        'KNOWN_NAMED_CODES.has(named.code)',
        '(KNOWN_NAMED_CODES.has(named.code) || /^EGRESS_[A-Z_]+$/u.test(named.code))',
      ],
    ],
  },
  {
    name: 'B-1/R-M10: `egressCode` بنمطٍ عريضٍ لا بالقائمة (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [
      [
        "['egressCode', (v) => typeof v === 'string' && EGRESS_CODES.has(v)]",
        "['egressCode', (v) => typeof v === 'string' && /^EGRESS_[A-Z_]+$/u.test(v)]",
      ],
    ],
  },
  {
    name: 'B-2/R-M4: البصمةُ بلا مرساةِ النهاية (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [['/^hmac-sha256:[0-9a-f]{16}$/u', '/^hmac-sha256:[0-9a-f]{16}/u']],
  },
  {
    name: 'B-2/R-M5: البصمةُ تقبلُ ستّ عشريّاً أطولَ بلا سقف (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [['/^hmac-sha256:[0-9a-f]{16}$/u', '/^hmac-sha256:[0-9a-f]{16,}$/u']],
  },
  {
    name: 'B-2: البصمةُ تقبلُ الحروفَ الكبيرة (‏`/i`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [['/^hmac-sha256:[0-9a-f]{16}$/u', '/^hmac-sha256:[0-9a-f]{16}$/iu']],
  },
  {
    name: 'R-M3: الحالةُ تقبلُ عدداً غيرَ صحيحٍ داخلَ المدى (‏طفرةُ مراجعةِ `WL-727`)',
    file: INFER,
    expect: ['V90-23'],
    edits: [
      [
        '      Number.isInteger(v) && /** @type {number} */ (v) >= 100',
        "      typeof v === 'number' && /** @type {number} */ (v) >= 100",
      ],
    ],
  },
  {
    name: 'N-A: المُرسِلُ ينسخُ نصَّ المسمّى (‏العيبُ قبلَ `WL-729`، المسبار P-B)',
    file: DISPATCHER,
    expect: ['V90-24'],
    edits: [
      [
        'return `CHANNEL_THREW (${code}): نصُّه محجوبٌ (‏LIVE-90)`;',
        'return `CHANNEL_THREW (${code}): ${named.text}`;',
      ],
    ],
  },
  {
    name: 'N-A: المُرسِلُ ينسخُ الرمزَ المسمّى غيرَ المُدرَج',
    file: DISPATCHER,
    expect: ['V90-24'],
    edits: [
      [
        "LISTED_EGRESS_CODES.has(named.code) ? named.code : 'CHANNEL_UNLISTED_NAMED_CODE'",
        'named.code',
      ],
    ],
  },
  {
    name: 'N-A: المُرسِلُ يقبلُ أيَّ رمزٍ ببادئةِ `EGRESS_` (‏نمطٌ لا قائمة)',
    file: DISPATCHER,
    expect: ['V90-24'],
    edits: [
      [
        'LISTED_EGRESS_CODES.has(named.code) ? named.code',
        '/^EGRESS_[A-Z_]+$/u.test(named.code) ? named.code',
      ],
    ],
  },
];

/** نسخةٌ من الشجرةِ تكفي لتشغيلِ الاختبار: الشفرةُ والإعدادُ والمساندُ، و`node_modules` رابطاً. */
function copyTree() {
  const dir = registerTmpRoot(fs.mkdtempSync(path.join(os.tmpdir(), 'xuux-live90-mutants-')));
  for (const rel of ['src', 'scripts', 'config', path.join('tests', 'helpers'), 'package.json']) {
    fs.cpSync(path.join(ROOT, rel), path.join(dir, rel), { recursive: true });
  }
  fs.mkdirSync(path.join(dir, 'tests', 'egress'), { recursive: true });
  fs.copyFileSync(path.join(ROOT, TARGET), path.join(dir, TARGET));
  fs.cpSync(
    path.join(ROOT, 'tests', 'egress', 'fixtures'),
    path.join(dir, 'tests', 'egress', 'fixtures'),
    {
      recursive: true,
    },
  );
  fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(dir, 'node_modules'), 'dir');
  return dir;
}

/** @param {string} dir */
function runTarget(dir) {
  const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', TARGET], {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, NODE_TEST_CONTEXT: undefined },
  });
  return { status: r.status, out: `${r.stdout}\n${r.stderr}` };
}

/**
 * كـ`runTarget` لكن غيرُ متزامن، لتجري الطفراتُ متوازيةً — كلٌّ في نسختِه — فلا يتجاوزُ الملفُّ حدَّ
 * `--test-timeout` على مُشغِّلِ CI بعدَ أن صارت الطفراتُ ثلاثين (‏التشغيلة 49857941014). لا تغييرَ في التوكيدات.
 * @param {string} dir
 * @param {string[]} ids
 * @returns {Promise<{ status: number | null, out: string }>}
 */
function runTargetAsync(dir, ids) {
  // ‏تُشغَّلُ الاختباراتُ المتوقَّعُ رسوبُها وحارسٌ واحدٌ لا يُتوقَّعُ رسوبُه (‏ليُثبِتَ أنَّ الرسوبَ مقصودٌ لا خطأُ تحميل)؛
  // والملفُّ كاملاً يُشغَّلُ على الشجرةِ غيرِ المطفَّرةِ في `V90-M0`.
  const sentinel = Array.from({ length: 24 }, (_, i) => `V90-${i + 1}`).find(
    (id) => !ids.includes(id),
  );
  const pattern = `^(${[...ids, sentinel].join('|')}):`;
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ['--test', '--test-reporter=tap', `--test-name-pattern=${pattern}`, TARGET],
      {
        cwd: dir,
        env: { ...process.env, NODE_TEST_CONTEXT: undefined },
      },
    );
    /** @type {Buffer[]} */
    const chunks = [];
    child.stdout.on('data', (c) => chunks.push(c));
    child.stderr.on('data', (c) => chunks.push(c));
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, out: Buffer.concat(chunks).toString('utf8') }));
  });
}

/** التوازي: نوى المُشغِّل، بحدٍّ أعلى 4. */
const PARALLEL = Math.max(1, Math.min(4, os.availableParallelism()));

test('V90-M0: الشجرةُ غيرُ المطفَّرةِ تنجحُ في النسخة', () => {
  const dir = copyTree();
  const r = runTarget(dir);
  assert.equal(r.status, 0, r.out.slice(-2000));
});

describe('V90-M: الطفرات', { concurrency: PARALLEL }, () => {
  for (const mutant of MUTANTS) {
    test(`V90-M: ${mutant.name} ⇒ يرسبُ اختبارُ التنقيح`, async () => {
      const dir = copyTree();
      const file = path.join(dir, mutant.file);
      let text = fs.readFileSync(file, 'utf8');
      for (const [from, to] of mutant.edits) {
        const after = text.replace(from, to);
        assert.notEqual(after, text, `الطفرةُ لم تنطبق — حدِّثْها ولا تُسقِطْها: ${mutant.name}`);
        text = after;
      }
      fs.writeFileSync(file, text);
      const r = await runTargetAsync(dir, mutant.expect);
      assert.notEqual(
        r.status,
        0,
        `نجحَ الاختبارُ على الطفرة: ${mutant.name}\n${r.out.slice(-1500)}`,
      );
      // والرسوبُ مقصودٌ لا عَرَضيّ: اختبارٌ غيرُ متوقَّعٍ ينجحُ على الطفرة، فلا يكونُ سببُ الرسوبِ خطأَ تحميلٍ يُسقِطُ كلَّ شيء.
      // ‏المتخطّى بنمطِ الاسمِ يظهرُ «ok … # SKIP» فلا يُعَدُّ ناجحاً؛ والحارسُ نفسُه يجبُ أن ينجحَ فعلاً.
      const passed = [...r.out.matchAll(/^ok \d+ - (V90-[0-9]+): (?!.*# SKIP).*$/gmu)].map(
        (m) => m[1],
      );
      assert.ok(
        passed.some((id) => !mutant.expect.includes(/** @type {string} */ (id))),
        `الطفرةُ أسقطَت الاختباراتِ كلَّها (‏خطأُ تحميلٍ لا رسوبٌ مقصود): ${mutant.name}\n${r.out.slice(-1500)}`,
      );
      for (const id of mutant.expect) {
        assert.match(
          r.out,
          new RegExp(`^not ok \\d+ - ${id}:`, 'mu'),
          `${id} لم يرسب على: ${mutant.name}`,
        );
      }
    });
  }
});
