// اختباراتُ حاجزِ عدّاداتِ الوثائق — WL-196 (D-5).
//
// تَفحَصُ أنّ الحاجزَ يَرفضُ الأرقامَ المنحرفةَ ويَقبلُ المطابقةَ.
// والطفراتُ تُثبِتُ أنّ تغييرَ رقمٍ يدويٍّ يُسقِطُ الحاجز.
//
// WL-546: دُمِجَ هنا tests/tooling/guard-api-contract.test.mjs (‏G1: حاجزا انزياحِ الوثيقةِ المُقيَّدةِ عن مصدرِها)
// اختبارُ حاجزِ العقدِ المنشورِ — `WL-194` (إغلاقُ الدَينِ `D-2`)، أُضيفَ مع الحاجزِ نفسِه.
//
// **العيبُ الذي يُغلَقُ:** `docs/API_CONTRACT.json` ملفٌّ مُقيَّدٌ يقرأُه مستهلِكٌ
// خارجيٌّ. وملفٌّ يُولَّدُ مرّةً ثمّ يُنسى **يكذبُ بصمتٍ**، فيُبنى العميلُ على وعدٍ
// لا يُخدَمُ. والحاجزُ يُعيدُ التوليدَ ويُقارِنُ.
//
// **وحاجزٌ يُقاسُ بقراءةِ سطورِه قد يكونُ كلُّه رسائلَ:** فهنا يُشغَّلُ **عمليّةً
// منفصلةً** على جذورٍ مصنوعةٍ ويُقاسُ **رمزُ خروجِه**. وأربعُ حالاتٍ:
//   ① جذرٌ مطابقٌ → `0`.
//   ② عقدٌ مُحرَّفٌ (مسارٌ بُدِّلَ) → `1` ويُسمّى الانزياحُ.
//   ③ عقدٌ مفقودٌ → `1`.
//   ④ عقدٌ يحملُ ما يُشبِهُ مادّةَ مفتاحٍ → `1`.

import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync, spawnSync } from 'node:child_process';
import fs, {
  readFileSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
  copyFileSync,
  mkdirSync,
  readdirSync,
} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import process from 'node:process';

const ROOT = path.resolve(
  path.dirname(new URL(import.meta.url).pathname).replace(/^\/[A-Z]:/, ''),
  '../..',
);
const GUARD = path.join(ROOT, 'scripts/guard-doc-counts.mjs');

/**
 * يَنسخُ جذرَ المشروعِ إلى مجلّدٍ مؤقّتٍ ويُعيدُ مسارَه.
 * @returns {string}
 */
function cloneRepo() {
  const tmp = mkdtempSync(path.join(os.tmpdir(), 'xuux-doc-counts-'));
  // انسخْ ما يلزمُ للحاجزِ: package.json، tests/، docs/، scripts/.
  copyFileSync(path.join(ROOT, 'package.json'), path.join(tmp, 'package.json'));
  // انسخ scripts/ لأن الحاجزَ يستوردُ doc-count-facts.mjs منها.
  mkdirSync(path.join(tmp, 'scripts'), { recursive: true });
  mkdirSync(path.join(tmp, 'scripts/lib'), { recursive: true });
  copyFileSync(
    path.join(ROOT, 'scripts/guard-doc-counts.mjs'),
    path.join(tmp, 'scripts/guard-doc-counts.mjs'),
  );
  copyFileSync(
    path.join(ROOT, 'scripts/lib/doc-count-facts.mjs'),
    path.join(tmp, 'scripts/lib/doc-count-facts.mjs'),
  );
  // ‏`R8/S3` (‏`WL-581`) و`R12` (‏`WL-580`) يستوردانِ `parseDebtRows` منها.
  copyFileSync(
    path.join(ROOT, 'scripts/lib/project-state.mjs'),
    path.join(tmp, 'scripts/lib/project-state.mjs'),
  );
  mkdirSync(path.join(tmp, 'tests'), { recursive: true });
  copyDirRecursive(path.join(ROOT, 'tests'), path.join(tmp, 'tests'));
  mkdirSync(path.join(tmp, 'docs'), { recursive: true });
  mkdirSync(path.join(tmp, 'docs/roadmap'), { recursive: true });
  copyFileSync(path.join(ROOT, 'docs/ROOT_OF_TRUST.md'), path.join(tmp, 'docs/ROOT_OF_TRUST.md'));
  copyFileSync(path.join(ROOT, 'PROJECT_STATUS.md'), path.join(tmp, 'PROJECT_STATUS.md'));
  copyFileSync(
    path.join(ROOT, 'docs/roadmap/06-debt-register.md'),
    path.join(tmp, 'docs/roadmap/06-debt-register.md'),
  );
  // العقدُ — يَقرأُهُ `R5` ليَستخرجَ سلطةَ الإغلاقِ (`WL-221`).
  mkdirSync(path.join(tmp, 'config'), { recursive: true });
  copyFileSync(
    path.join(ROOT, 'config/external-review.yaml'),
    path.join(tmp, 'config/external-review.yaml'),
  );
  // ‏مواضعُ عدّاداتِ العقدِ الحاضرةُ — يقرؤها `R11` (‏`WL-580`).
  for (const rel of [
    'README.md',
    'docs/CURRENT_STATE.md',
    'docs/roadmap/03-roadmap-to-100.md',
    'config/readiness-deferrals.yaml',
    // ‏`R12/STALE-UNMERGED` (‏`WL-589`) يقرأُ عناوينَ سجلِّ الأعمال.
    'docs/roadmap/05-work-log.md',
  ]) {
    copyFileSync(path.join(ROOT, rel), path.join(tmp, rel));
  }
  return tmp;
}

/**
 * @param {string} src
 * @param {string} dst
 */
function copyDirRecursive(src, dst) {
  mkdirSync(dst, { recursive: true });
  const entries = readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(s, d);
    } else {
      copyFileSync(s, d);
    }
  }
}

/**
 * يُشغِّلُ الحاجزَ ويُعيدُ رمزَ الخروج.
 * @param {string} root
 * @returns {number}
 */
function runGuard(root) {
  try {
    execFileSync('node', [GUARD, '--root', root], {
      encoding: 'utf8',
      stdio: 'pipe',
      timeout: 15000,
    });
    return 0;
  } catch (err) {
    const e = /** @type {{ status?: number }} */ (err);
    return e.status ?? 1;
  }
}

// ── الاختبارُ الإيجابيُّ: الأرقامُ المطابقةُ تَمرُّ ──

test('الحاجزُ يَقبلُ الأرقامَ المطابقةَ لمصدرِها', () => {
  const tmp = cloneRepo();
  try {
    assert.equal(runGuard(tmp), 0, 'الحاجزُ ينبغي أن يَمرَّ على أرقامٍ مطابقة');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 1: تغييرُ عددِ ملفاتِ الاختبارِ في ROOT_OF_TRUST.md ──

test('الطفرةُ M1: تغييرُ عددِ ملفاتِ الاختبارِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const rotPath = path.join(tmp, 'docs/ROOT_OF_TRUST.md');
    const rot = readFileSync(rotPath, 'utf8');
    writeFileSync(rotPath, rot.replace(/\d+\s*ملف اختبار/, '999 ملف اختبار'));
    assert.equal(runGuard(tmp), 1, 'تغييرُ عددِ ملفاتِ الاختبارِ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 2: تغييرُ عددِ الحواجزِ في PROJECT_STATUS.md ──

test('الطفرةُ M2: تغييرُ عددِ الحواجزِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const statusPath = path.join(tmp, 'PROJECT_STATUS.md');
    const status = readFileSync(statusPath, 'utf8');
    writeFileSync(statusPath, status.replace(/\d+\s*حاجزاً/, '999 حاجزاً'));
    assert.equal(runGuard(tmp), 1, 'تغييرُ عددِ الحواجزِ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 3: حذفُ ذِكرِ عددِ ملفاتِ الاختبارِ ──

test('الطفرةُ M3: حذفُ ذِكرِ عددِ ملفاتِ الاختبارِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const rotPath = path.join(tmp, 'docs/ROOT_OF_TRUST.md');
    const rot = readFileSync(rotPath, 'utf8');
    writeFileSync(rotPath, rot.replace(/\d+\s*ملف اختبار/, 'ملفات اختبار'));
    assert.equal(runGuard(tmp), 1, 'حذفُ العددِ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 4: تغييرُ عددِ البنودِ المفتوحةِ في PROJECT_STATUS.md ──
// (WL-375) كان الاستبدالُ يُصيبُ **أوّلَ** ظهورٍ لـ`R3-A-01` في الملفِ لا القائمةَ
// التي يَقرأُها الحارسُ — فإن أُضيفَ ذكرٌ مبكّرٌ شرعيٌّ لمعرِّفٍ في أعلى الملفِ انزلقَت
// الطفرةُ إلى سطرٍ غيرِ محروسٍ وخَضِرَ الحارسُ خطأً. الآنَ تستهدفُ القائمةَ التي يقرأُها R3
// فعلًا: السطرُ الأوّلُ الذي يَجمعُ (المفتوح · بنود · معرّفًا ببادئةٍ محروسةٍ) بعدَ نقطتَيْهِ.

/**
 * يُعِيدُ سطرَ R3 الذي يقرأُه الحارسُ وحدَه من ملفِّ الحالةِ — أي السطرَ الذي يَجمعُ
 * (المفتوح · بنود · معرّفاً ببادئةٍ محروسةٍ) فيوجدُ بذاتِه دونَ سِقامٍ. (WL-375)
 * @param {string} status
 * @returns {string|null}
 */
function guardedR3Line(status) {
  const lines = status.split('\n');
  for (const line of lines) {
    if (
      line.includes('المفتوح') &&
      line.includes('بنود') &&
      (line.includes('`D-') ||
        line.includes('`LIM-') ||
        line.includes('`REPO-') ||
        line.includes('`LIVE-') ||
        line.includes('`R3-A-'))
    ) {
      return line;
    }
  }
  return null;
}

/**
 * يُدرِجُ معرّفاً داخلَ كتلةِ القائمةِ التي يَعُدُّها الحارسُ في سطرِ R3 — بعدَ النقطتَيْنِ
 * اللاحقتَيْنِ لآخرِ «المفتوح» وقبلَ أوّلِ نقطةٍ بعدَهما. يَفشلُ إن لم يوجد سطرٌ ولا كتلةٌ.
 * @param {string} status
 * @param {string} fakeId
 * @returns {string}
 */
function injectFakeIdIntoGuardedList(status, fakeId) {
  const line = guardedR3Line(status);
  assert.ok(line, 'ينبغي أن يوجدَ سطرٌ يَقرأُه الحارسُ لـR3');
  const maftuhIdx = line.lastIndexOf('المفتوح');
  assert.ok(maftuhIdx !== -1);
  const afterMaftuh = line.slice(maftuhIdx);
  const colonIdx = afterMaftuh.indexOf(':');
  assert.ok(colonIdx !== -1, 'سطرُ R3 ينبغي أن يحملَ نقطتَيْنِ بعدَ «المفتوح»');
  const insertAt = maftuhIdx + colonIdx + 1;
  // إدراجٌ فقط — لا يُحذَفُ شيءٌ من السطرِ (لا النقطةُ ولا ما بعدَها).
  const mutatedLine = line.slice(0, insertAt) + ` ${fakeId} ` + line.slice(insertAt);
  // التوثيقُ العكسيُّ: إزالةُ النصِّ المُدرَجِ تُعيدُ السطرَ الأصليَّ بايتاً ببايت.
  const reversed = mutatedLine.slice(0, insertAt) + mutatedLine.slice(insertAt + fakeId.length + 2);
  assert.equal(reversed, line, 'إزالةُ المُدرَجِ ينبغي أن تُعيدَ السطرَ الأصليَّ بايتاً ببايت');
  const lines = status.split('\n');
  const idx = lines.indexOf(line);
  assert.ok(idx !== -1, 'ينبغي أن يُوجَدَ سطرُ R3 في الملفِ');
  lines.splice(idx, 1, mutatedLine);
  return lines.join('\n');
}

test('الطفرةُ M4: إضافةُ معرّفِ بندٍ زائفٍ إلى كتلةِ القائمةِ التي يقرأُها R3 تُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const statusPath = path.join(tmp, 'PROJECT_STATUS.md');
    const status = readFileSync(statusPath, 'utf8');
    // أضِف معرّفاً زائفاً إلى كتلةِ القائمةِ التي يقرأُها R3 — لا إلى أوّلِ ظهورٍ للمعرّفِ.
    const mutated = injectFakeIdIntoGuardedList(status, '`FAKE-1`');
    assert.notEqual(mutated, status, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(statusPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'إضافةُ معرّفٍ زائفٍ إلى القائمةِ المحروسةِ ينبغي أن تُسقِطَ الحاجز');
    assert.match(stderr, /R3\/DRIFT/, 'سببُ السقوطِ ينبغي أن يكونَ R3/DRIFT');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('M4 — الحدُّ الإيجابيُّ: ذكرٌ مبكّرٌ مشروعٌ لـ`R3-A-01` خارجَ القائمةِ لا يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const statusPath = path.join(tmp, 'PROJECT_STATUS.md');
    const status = readFileSync(statusPath, 'utf8');
    // سطرٌ تمهيديٌّ يذكرُ المعرّفَ قبلَ القائمةِ — لا يُغيّرُ ما يقرأُه الحارسُ.
    const withEarlyMention =
      '> ملاحظةٌ تاريخيّةٌ: `R3-A-01` بندٌ سياديٌّ للمراجعةِ الخارجيّةِ.\n' + status;
    writeFileSync(statusPath, withEarlyMention);
    const { code } = runGuardWithOutput(tmp);
    assert.equal(code, 0, 'الذكرُ المبكّرُ خارجَ القائمةِ ينبغي أن يبقى الحارسُ أخضرَ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('M4 — اختبارُ رجوعٍ: ذكرٌ مبكّرٌ ثمّ طفرةٌ داخلَ القائمةِ المحروسةِ تُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const statusPath = path.join(tmp, 'PROJECT_STATUS.md');
    const status = readFileSync(statusPath, 'utf8');
    // هذا هو الجوابُ الذي كانَ يُخدعُ النسخةَ القديمةَ من M4: ذكرٌ مبكّرٌ + طفرةٌ داخلَ القائمةِ.
    const withEarlyMention =
      '> ملاحظةٌ تاريخيّةٌ: `R3-A-01` بندٌ سياديٌّ للمراجعةِ الخارجيّةِ.\n' + status;
    const mutated = injectFakeIdIntoGuardedList(withEarlyMention, '`FAKE-1`');
    assert.notEqual(mutated, withEarlyMention, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(statusPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'الطفرةُ داخلَ القائمةِ ينبغي أن تُسقِطَ الحاجز رغمَ الذكرِ المبكّرِ');
    assert.match(stderr, /R3\/DRIFT/, 'سببُ السقوطِ ينبغي أن يكونَ R3/DRIFT');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرتانِ 5 و6: بِنيةُ صفوفِ §4.6 (‏`R4`، أُضيفَ في `WL-219`) ──

test('الطفرةُ M5: صفٌّ مُلتصِقٌ بسابقِه في §4.6 يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // ألصِقْ صفَّ `DOC-13` بسطرِ سابقِه — وهو العَطَبُ عينُه الذي وقعَ في `WL-218`.
    const glued = register.replace('| ✅ منفِّذ |\n| ~~`DOC-13`~~', '| ✅ منفِّذ || ~~`DOC-13`~~');
    assert.notEqual(glued, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, glued);
    assert.equal(runGuard(tmp), 1, 'صفٌّ مُلتصِقٌ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M6: علامةُ جدولٍ داخلَ كودٍ لا تُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // `|` داخلَ علامتَيْ كودٍ ليسَ فاصلَ خليّةٍ — وحاجزٌ يُبلِّغُ عن سليمٍ يُدرَّبُ الناسُ على تجاهُلِه.
    const withPipeInCode = register.replace('| ✅ منفِّذ |', '| ✅ منفِّذ `a|b|c` |');
    assert.notEqual(withPipeInCode, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, withPipeInCode);
    assert.equal(runGuard(tmp), 0, 'علامةٌ داخلَ كودٍ لا ينبغي أن تُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرتانِ 7 و8: بِنيةُ صفوفٍ خارجَ §4.6 (‏`R4`، وُسِّعَ في `WL-220` إغلاقاً لـ`DOC-14`) ──

test('الطفرةُ M7: صفٌّ بأربعةِ خلايا في §4.1 (خارجَ §4.6) يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // الدَّينُ D-2 في جدولِ §4.1 له خمسُ خلايا بعدَ التصحيحِ. أدمج الوصفَ والحالَ في خليّةٍ واحدةٍ لإعادةِ العَطَبِ الأصليَّ.
    // الفاصلُ بينَ الوصفِ والحالِ هو `~~ | **مُغلَقٌ في`.
    const marker = '~~ | **مُغلَقٌ في `WL-194`';
    const markerIdx = register.indexOf(marker);
    assert.notEqual(markerIdx, -1, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ في صفِّ D-2');
    // أزلِ الفاصلَ لدمجِ الوصفِ بالحالِ.
    const mutated = register.replace(marker, '~~ **مُغلَقٌ في `WL-194`');
    assert.notEqual(mutated, register, 'ينبغي أن تَتغيّرَ الطفرةُ');
    writeFileSync(registerPath, mutated);
    assert.equal(runGuard(tmp), 1, 'صفٌّ بأربعةِ خلايا في §4.1 ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M8: علامةُ جدولٍ داخلَ كودٍ في جدولٍ خارجَ §4.6 لا تُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // `|` داخلَ كودٍ في جدولِ §4.1 لا ينبغي أن يُسقِطَ الحاجز.
    const withPipeInCode = register.replace('| منفِّذ |', '| منفِّذ `x|y|z` |');
    assert.notEqual(withPipeInCode, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, withPipeInCode);
    assert.equal(runGuard(tmp), 0, 'علامةٌ داخلَ كودٍ في أيِّ جدولٍ لا ينبغي أن تُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 9: صفٌّ فاصلٌ بعرضٍ مكسورٍ يُسقِطُ الحاجز (‏`R4`، `WL-220`) ──

test('الطفرةُ M9: صفٌّ فاصلٌ بعددِ خلايا يُخالِفُ الترويسةَ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // ابحثْ عن أوّلِ صفٍّ فاصلٍ في السجلِّ وألصِقْ به عموداً زائداً.
    const sepMatch = register.match(/^\|[ \t:|-]+\|$/m);
    assert.ok(sepMatch, 'ينبغي أن يُعثَرَ على صفٍّ فاصلٍ');
    const broken = sepMatch[0] + '|';
    const mutated = register.replace(sepMatch[0], broken);
    assert.notEqual(mutated, register, 'ينبغي أن تَتغيّرَ الطفرةُ');
    writeFileSync(registerPath, mutated);
    assert.equal(runGuard(tmp), 1, 'صفٌّ فاصلٌ بعرضٍ مكسورٍ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرتانِ 10 و11: سلطةُ الإغلاقِ في §4.3 (‏`R5`، `WL-221`) ──

test('الطفرةُ M10: إسنادُ إغلاقِ نتيجةِ مراجعةٍ إلى المنفِّذِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // الصفّ قد يكون مَشطوباً مُعلَماً بالإغلاقِ (`~~`R6-A-12`~~ 🟢`، `WL-354`) أو بلا شطبٍ.
    const mutated = register.replace(/(\| (?:~~)?`R6-A-12`(?:~~)?[^\n]*\|) مجلس \|/, '$1 منفِّذ |');
    assert.notEqual(mutated, register, 'ينبغي أن يُعثَرَ على صفِّ `R6-A-12`');
    writeFileSync(registerPath, mutated);
    assert.equal(
      runGuard(tmp),
      1,
      'صفٌّ يُسنِدُ إغلاقَ نتيجةِ مراجعةٍ إلى المنفِّذِ ينبغي أن يُسقِطَ الحاجز',
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M11: انحرافُ سلطةِ النتائجِ في العقدِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const contractPath = path.join(tmp, 'config/external-review.yaml');
    const contract = readFileSync(contractPath, 'utf8');
    const mutated = contract.replace('resultAuthority: model-council', 'resultAuthority: executor');
    assert.notEqual(mutated, contract, 'ينبغي أن يُعثَرَ على مفتاحِ سلطةِ النتائجِ');
    writeFileSync(contractPath, mutated);
    assert.equal(runGuard(tmp), 1, 'عقدٌ يُسنِدُ سلطةَ النتائجِ للمنفِّذِ ينبغي أن يُسقِطَ الحاجز');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 12: اكتمالُ جدولِ §4.3 (‏`R6`، `WL-240`) ──

test('الطفرأةُ M12: حذفُ صفِّ نتيجةٍ من جدولِ §4.3 يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    const mutated = register.replace(
      // الصفُّ يُطابَقُ بمعرِّفِه وعمودِ مالكِه لا بنصِّ معالجتِه: نصُّ العمودِ يتغيّرُ
      // بكلِّ دفعةٍ تُعالِجُ النتيجةَ (‏`WL-276`)، والطفرةُ تحذفُ الصفَّ أيّاً كانَ نصُّه — ولا
      // بعلامةِ إغلاقِه: صارَ `~~ID~~ 🟢` لأنّ العقدَ يقولُ `closed` (‏`WL-338`، `DOC-29`).
      /^\| (?:~~)?`R5-A-03`(?:~~)?(?: 🟢)? \| منخفضة \| [^\n]* \| مجلس \|$/m,
      '',
    );
    assert.notEqual(mutated, register, 'ينبغي أن يُعثَرَ على صفِّ `R5-A-03`');
    writeFileSync(registerPath, mutated);
    assert.equal(runGuard(tmp), 1, 'حذفُ صفِّ نتيجةٍ من جدولِ §4.3 ينبغي أن يُسقِطَ الحاجزَ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('القاعدةُ R6: الجدولُ المكتملُ يَمُرُّ', () => {
  const tmp = cloneRepo();
  try {
    assert.equal(runGuard(tmp), 0, 'جدولُ §4.3 المكتملُ مقابلَ العقدِ ينبغي أن يَمُرَّ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفراتُ S1…S3: المشطوبُ لا يُعَدُّ مفتوحاً (‏`WL-268`) ──
//
// كانَ العدُّ يَلتقطُ كلَّ معرِّفٍ بينَ علامتَيْ كودٍ، فعَدَّ `~~`LIVE-14`~~ 🟢`
// مفتوحاً، فخَضِرَ الحاجزُ على «5 بنودٍ» والمفتوحُ اثنانِ.

test('الطفرةُ S1: فكُّ شطبِ بندٍ مُغلَقٍ في السجلِّ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    const unstruck = register.replace('و~~`LIVE-14`~~ 🟢', 'و`LIVE-14`');
    assert.notEqual(unstruck, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, unstruck);
    assert.equal(runGuard(tmp), 1, 'بندٌ صارَ مفتوحاً في السجلِّ ولم تَذكُرْهُ اللوحةُ ⇒ انحرافٌ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ S2: إضافةُ بندٍ **مشطوبٍ** إلى قائمةِ السجلِّ لا تُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    const added = register.replace(
      '`R3-A-01` و~~`LIVE-14`~~',
      '`R3-A-01` و~~`FAKE-9`~~ 🟢 و~~`LIVE-14`~~',
    );
    assert.notEqual(added, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, added);
    assert.equal(runGuard(tmp), 0, 'المشطوبُ مُغلَقٌ فلا يُعَدُّ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ S3: معرِّفُ فرعٍ بـ`/` يُعَدُّ — فتحُهُ في السجلِّ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    const opened = register.replace('~~`OPS-1/MAIN-DRIFT-WINDOW`~~', '`OPS-1/MAIN-DRIFT-WINDOW`');
    assert.notEqual(opened, register, 'ينبغي أن يُعثَرَ على موضعِ الطفرةِ');
    writeFileSync(registerPath, opened);
    assert.equal(
      runGuard(tmp),
      1,
      'بندٌ بمعرِّفِ فرعٍ صارَ مفتوحاً ولم تَذكُرْهُ اللوحةُ ⇒ انحرافٌ',
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفراتُ 13…15: بِنيةُ الجداولِ والأقسامِ (‏`R4/NO-SEPARATOR` و`R7`، `WL-273` إغلاقاً لـ`DOC-18`) ──

/**
 * يُشغِّلُ الحاجزَ ويُعيدُ رمزَ الخروجِ ومُخرَجَ الخطأِ — ليُقاسَ **سببُ** السقوطِ لا وقوعُه وحدَه.
 * @param {string} root
 * @returns {{ code: number, stderr: string }}
 */
function runGuardWithOutput(root) {
  try {
    execFileSync('node', [GUARD, '--root', root], {
      encoding: 'utf8',
      stdio: 'pipe',
      timeout: 15000,
    });
    return { code: 0, stderr: '' };
  } catch (err) {
    const e = /** @type {{ status?: number, stderr?: string }} */ (err);
    return { code: e.status ?? 1, stderr: String(e.stderr ?? '') };
  }
}

test('الطفرةُ M13: سطرُ `---` يَشطُرُ جدولَ §4.6 فيُسقِطُ الحاجزَ بـR4/NO-SEPARATOR', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // العَطَبُ عينُه الذي أقحمَتْه `WL-227`: فاصلٌ أفقيٌّ قبلَ صفِّ `LIVE-11`.
    const split = register.replace('\n| ~~`LIVE-11`~~', '\n---\n\n| ~~`LIVE-11`~~');
    assert.notEqual(split, register, 'ينبغي أن يُعثَرَ على صفِّ `LIVE-11`');
    writeFileSync(registerPath, split);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'جدولٌ بلا فاصلٍ ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R4\/NO-SEPARATOR/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M14: قسمٌ مكرَّرٌ من المستوى الثاني يُسقِطُ الحاجزَ بـR7/DUP-SECTION', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // العَطَبُ عينُه الذي أحدثَتْه `WL-268`: نسخةٌ ثانيةٌ من §5 كاملاً.
    const start = register.indexOf('\n## 5 —');
    const end = register.indexOf('\n## 6 —');
    assert.ok(start !== -1 && end > start, 'ينبغي أن يُعثَرَ على §5 و§6');
    const section = register.slice(start, end);
    const duplicated = register.slice(0, end) + section + register.slice(end);
    writeFileSync(registerPath, duplicated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'قسمٌ مكرَّرٌ ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R7\/DUP-SECTION/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M15: ترويسةُ قسمٍ بلا مضمونٍ تُسقِطُ الحاجزَ بـR7/EMPTY-SECTION', () => {
  const tmp = cloneRepo();
  try {
    const registerPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const register = readFileSync(registerPath, 'utf8');
    // ترويسةُ §6 فارغةٌ قبلَ نسختِها الحقيقيّةِ — والحاجزُ يَرى الفراغَ لا التكرارَ وحدَه.
    const emptied = register.replace('\n## 7 —', '\n## 6ب — قسمٌ فارغٌ\n\n---\n\n## 7 —');
    assert.notEqual(emptied, register, 'ينبغي أن يُعثَرَ على §7');
    writeFileSync(registerPath, emptied);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'قسمٌ فارغٌ ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R7\/EMPTY-SECTION/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ 16: علامةُ الإغلاقِ غيرُ الموحَّدة (‏`R8`، `WL-330` إغلاقاً لـ`DOC-23`) ──

test('الطفرةُ M16: حذفُ 🟢 من معرِّفٍ مُغلَقٍ يُسقِطُ الحاجزَ بـR8/UNMARKED', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    // احذف 🟢 من صفِّ D-1 المُغلَق (له ~~ بلا 🟢 في المعرِّف)
    const mutated = debt.replace('| ~~`D-1`~~ 🟢 |', '| ~~`D-1`~~ |');
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ D-1');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'حذفُ 🟢 من معرِّفٍ مُغلَقٍ ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R8\/UNMARKED/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ملاحظةٌ: الاختبارُ الإيجابيُّ لـR8 (العلامةُ الموحَّدةُ تَمرُّ) مُعلَّقٌ حتى يُحَلَّ انحرافُ R2/DRIFT
// ‏`WL-344`: أُضيفَ الاختبارُ الإيجابيُّ لـ`R8/UNMARKED` على السجلِّ الحقيقيِّ (‏§4 و§6) في آخرِ هذا الملفّ.

// ── الطفرةُ 17: صفٌّ مكرَّرٌ في الجدولِ الواحدِ (‏`R9`، `WL-336` لـ`DOC-28`) ──

test('الطفرةُ M17: صفُّ `LIVE-40` مكرَّراً في §4.6 (‏حادثةُ `#256`) يُسقِطُ الحاجزَ بـR9/DUP-ROW', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const lines = debt.split('\n');
    const i = lines.findIndex((line) => line.startsWith('| `LIVE-40` |'));
    assert.ok(i !== -1, 'ينبغي أن يُعثَرَ على صفِّ LIVE-40');
    // كما وقعَ: النسخةُ الأخرى من الصفِّ بعدَ صفٍّ آخرَ، بعرضٍ صحيحٍ فلا يراها `R4`.
    lines.splice(i + 2, 0, lines[i] ?? '');
    writeFileSync(debtPath, lines.join('\n'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'صفٌّ مكرَّرٌ ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R9\/DUP-ROW/);
    assert.match(stderr, /«LIVE-40»/);
    assert.doesNotMatch(stderr, /R4\/SHAPE/, 'النسخةُ بعرضٍ صحيحٍ — السببُ التكرارُ لا الشكل');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R9: معرِّفٌ في جدولَينِ مختلفَينِ (‏§4.5 و§6: `REPO-4`) لا يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const debt = readFileSync(path.join(tmp, 'docs/roadmap/06-debt-register.md'), 'utf8');
    const rows = debt.split('\n').filter((line) => /^\| (?:~~)?`REPO-4`/.test(line));
    assert.equal(rows.length, 2, 'شرطُ القياس: `REPO-4` صفٌّ في جدولَين');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفراتُ 18–20: حالةُ §4.3 من العقدِ (‏`R8`، `WL-338` لـ`DOC-29`) ──

test('الطفرةُ M18: إزالةُ علامةِ نتيجةٍ مُغلَقةٍ في العقدِ (‏`R4-B-01`) تُسقِطُ الحاجزَ بـR8/YAML-CLOSED-UNMARKED — الحادثةُ نفسُها', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const mutated = debt.replace('| ~~`R4-B-01`~~ 🟢 |', '| `R4-B-01` |');
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ R4-B-01 مُعلَّماً');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/YAML-CLOSED-UNMARKED: «R4-B-01»/);
    // ولا يراه `R8/UNMARKED` القديمُ — المعرِّفُ غيرُ مشطوبٍ؛ فالكشفُ من العقدِ لا من الشطب.
    assert.doesNotMatch(stderr, /R8\/UNMARKED/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M19: تعليمُ نتيجةٍ مفتوحةٍ بنقطةٍ في معرِّفِها (‏`M11.04-F05`) مُغلَقةً يُسقِطُ الحاجزَ بـR8/YAML-OPEN-MARKED', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const mutated = debt.replace('| `M11.04-F05` |', '| ~~`M11.04-F05`~~ 🟢 |');
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ M11.04-F05');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/YAML-OPEN-MARKED: «M11.04-F05»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M20: الحاجزُ يقرأُ الحالةَ من العقدِ — `M11.04-F07` تُجعَلُ `closed` في نسخةِ العقدِ وحدَها فيُرَدُّ صفُّها غيرُ المُعلَّم', () => {
  const tmp = cloneRepo();
  try {
    const yamlPath = path.join(tmp, 'config/external-review.yaml');
    const text = readFileSync(yamlPath, 'utf8');
    const lines = text.split('\n');
    const at = lines.findIndex((l) => /^\s*- id: ['"]?M11\.04-F07['"]?\s*$/.test(l));
    assert.ok(at !== -1, 'ينبغي أن يُعثَرَ على M11.04-F07 في العقد');
    const rel = lines.slice(at + 1).findIndex((l) => /^\s*status: open\s*$/.test(l));
    assert.ok(rel !== -1, 'ينبغي أن يُعثَرَ على حالتِها');
    lines[at + 1 + rel] = (lines[at + 1 + rel] ?? '').replace('open', 'closed');
    writeFileSync(yamlPath, lines.join('\n'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/YAML-CLOSED-UNMARKED: «M11.04-F07»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8 (‏§4.3): السجلُّ الحاليُّ يطابقُ العقدَ — لا علامةَ زائدةً ولا ناقصة', () => {
  const tmp = cloneRepo();
  try {
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
    assert.doesNotMatch(stderr, /R8\/YAML/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرةُ M21 وانحدارُها: `R8/UNMARKED` يشملُ §6 لا §4 وحدَه (‏`WL-344`، الشقُّ الثالثُ من `DOC-30`) ──
//   كانَ `R8/UNMARKED` يقرأُ من `## 4 —` إلى `## 5 —`، فصفٌّ في §6 معرِّفُه مشطوبٌ بلا 🟢 لا يراه أحد —
//   وهو حالُ `OPS-1/R6-REMEASURE` الذي حملَ 🟢 في وصفِه لا في خليّةِ معرِّفِه.

test('الطفرةُ M21: حذفُ 🟢 من معرِّفٍ مُغلَقٍ في §6 (‏`EXT-4`) يُسقِطُ الحاجزَ بـR8/UNMARKED', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const mutated = debt.replace('| ~~`EXT-4`~~ 🟢 |', '| ~~`EXT-4`~~ |');
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ EXT-4 في §6');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, 'معرِّفٌ مشطوبٌ بلا 🟢 في §6 ينبغي أن يُسقِطَ الحاجز');
    assert.match(stderr, /R8\/UNMARKED: الصفُّ «EXT-4»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/UNMARKED: السجلُّ الحاليُّ يمرُّ — كلُّ معرِّفٍ مشطوبٍ في §4 و§6 يحملُ 🟢 في خليّتِه (‏ومنه `OPS-1/R6-REMEASURE`)', () => {
  const tmp = cloneRepo();
  try {
    const debt = readFileSync(path.join(tmp, 'docs/roadmap/06-debt-register.md'), 'utf8');
    assert.ok(
      debt.includes('| ~~`OPS-1/R6-REMEASURE`~~ 🟢 |'),
      'OPS-1/R6-REMEASURE بلا 🟢 في خليّةِ معرِّفِه',
    );
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
    assert.doesNotMatch(stderr, /R8\/UNMARKED/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── الطفرتان M22 وM23 وانحدارُهما: الشدّةُ من العقدِ (‏`R10`) وصفوفُ 🔴 في `R8` (‏`WL-509`) ──
//   **الحادثةُ:** صفُّ `CO55-M11.05-R3-01` قالَ «حرجة» والعقدُ `high`، ولا قاعدةَ تقرأُ الشدّة. وصفوفُ
//   §4.3 الحاملةُ 🔴 كانَ نمطُ `R8` يتخطّاها، فنتيجةٌ `closed` في العقدِ بصفٍّ 🔴 تمرُّ صامتةً.

test('الطفرةُ M22: إعادةُ «حرجة» إلى صفِّ `CO55-M11.05-R3-01` (‏الحادثةُ نفسُها) تُسقِطُ الحاجزَ بـR10/SEVERITY', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const mutated = debt.replace(
      '| `CO55-M11.05-R3-01` 🔴 | عالية |',
      '| `CO55-M11.05-R3-01` 🔴 | حرجة |',
    );
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ CO55-M11.05-R3-01');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R10\/SEVERITY: «CO55-M11.05-R3-01»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M22ب: خفضُ شدّةِ صفٍّ بلا 🔴 (‏`UF-01`: عالية ← منخفضة) يُسقِطُ الحاجزَ بـR10/SEVERITY', () => {
  const tmp = cloneRepo();
  try {
    const debtPath = path.join(tmp, 'docs/roadmap/06-debt-register.md');
    const debt = readFileSync(debtPath, 'utf8');
    const mutated = debt.replace('| `UF-01` | عالية |', '| `UF-01` | منخفضة |');
    assert.notEqual(mutated, debt, 'ينبغي أن يُعثَرَ على صفِّ UF-01');
    writeFileSync(debtPath, mutated);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R10\/SEVERITY: «UF-01»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('الطفرةُ M23: `CO55-M11.05-R3-02` تُجعَلُ `closed` في نسخةِ العقدِ وصفُّها يحملُ 🔴 ⇒ R8/YAML-CLOSED-UNMARKED (‏كانَ يُتخطّى)', () => {
  const tmp = cloneRepo();
  try {
    const yamlPath = path.join(tmp, 'config/external-review.yaml');
    const lines = readFileSync(yamlPath, 'utf8').split('\n');
    const at = lines.findIndex((l) => /^\s*- id: ['"]?CO55-M11\.05-R3-02['"]?\s*$/.test(l));
    assert.ok(at !== -1, 'ينبغي أن يُعثَرَ على CO55-M11.05-R3-02 في العقد');
    const rel = lines.slice(at + 1).findIndex((l) => /^\s*status: open\s*$/.test(l));
    assert.ok(rel !== -1, 'ينبغي أن يُعثَرَ على حالتِها');
    lines[at + 1 + rel] = (lines[at + 1 + rel] ?? '').replace('open', 'closed');
    writeFileSync(yamlPath, lines.join('\n'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/YAML-CLOSED-UNMARKED: «CO55-M11.05-R3-02»/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R10 (‏§4.3): السجلُّ الحاليُّ يطابقُ شدّةَ العقدِ في كلِّ صفّ', () => {
  const tmp = cloneRepo();
  try {
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
    assert.doesNotMatch(stderr, /R10\/SEVERITY/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── WL-546: دُمِجَ هنا tests/tooling/guard-api-contract.test.mjs (‏G1: حاجزا انزياحِ الوثيقةِ المُقيَّدةِ عن مصدرِها) (‏كتلةٌ مستقلّةُ النطاق: أسماءٌ مشتركة) ──
{
  const repoRoot = process.cwd();
  const guard = path.join(repoRoot, 'scripts', 'guard-api-contract.mjs');
  const CONTRACT = path.join('docs', 'API_CONTRACT.json');

  /**
   * يبني جذراً مصنوعاً بأقلِّ ما يقرأُه الحاجزُ: وثيقةُ الطبقةِ، والعقدُ المُقيَّدُ،
   * والمولِّدُ المُعلَنُ.
   * @returns {string}
   */
  function makeRoot() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'api-contract-'));
    fs.cpSync(path.join(repoRoot, 'config'), path.join(root, 'config'), { recursive: true });
    fs.mkdirSync(path.join(root, 'docs'), { recursive: true });
    fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
    fs.copyFileSync(path.join(repoRoot, CONTRACT), path.join(root, CONTRACT));
    fs.copyFileSync(
      path.join(repoRoot, 'scripts', 'api-contract.mjs'),
      path.join(root, 'scripts', 'api-contract.mjs'),
    );
    return root;
  }

  /**
   * @param {string} root
   * @returns {{ status: number, output: string }}
   */
  function runGuard(root) {
    const result = spawnSync(process.execPath, [guard, '--root', root], { encoding: 'utf8' });
    return { status: result.status ?? -1, output: `${result.stdout ?? ''}${result.stderr ?? ''}` };
  }

  test('جذرٌ مطابقٌ يُقبَلُ برمزِ خروجٍ صفرٍ', (t) => {
    const root = makeRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const verdict = runGuard(root);
    assert.equal(verdict.status, 0, verdict.output);
  });

  test('عقدٌ مُحرَّفٌ يُفشِلُ الحاجزَ ويُسمّى انزياحُه', (t) => {
    const root = makeRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, CONTRACT);
    const contract = JSON.parse(fs.readFileSync(file, 'utf8'));
    contract.routes[0].path = '/state/not-declared';
    fs.writeFileSync(file, `${JSON.stringify(contract, null, 2)}\n`);
    const verdict = runGuard(root);
    assert.equal(verdict.status, 1, verdict.output);
    assert.match(verdict.output, /R2/);
  });

  test('ترويسةٌ مُبدَّلةٌ في العقدِ تُفشِلُ الحاجزَ — فالعميلُ يُوقِّعُ حيثُ لا يُقرأُ', (t) => {
    const root = makeRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, CONTRACT);
    const contract = JSON.parse(fs.readFileSync(file, 'utf8'));
    contract.headers.popSignature = 'x-state-signature';
    fs.writeFileSync(file, `${JSON.stringify(contract, null, 2)}\n`);
    const verdict = runGuard(root);
    assert.equal(verdict.status, 1, verdict.output);
    assert.match(verdict.output, /R2/);
  });

  test('عقدٌ مفقودٌ يُفشِلُ الحاجزَ لا يُتجاوَزُ', (t) => {
    const root = makeRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    fs.rmSync(path.join(root, CONTRACT));
    const verdict = runGuard(root);
    assert.equal(verdict.status, 1, verdict.output);
    assert.match(verdict.output, /R1/);
  });

  test('عقدٌ يحملُ ما يُشبِهُ مادّةَ مفتاحٍ يُفشِلُ الحاجزَ', (t) => {
    const root = makeRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, CONTRACT);
    const contract = JSON.parse(fs.readFileSync(file, 'utf8'));
    // **تُركَّبُ العَلامةُ من شَطرَينِ لا تُكتَبُ كتلةً واحدةً**: فاحصُ الأسرارِ
    // يقرأُ الشجرةَ كلَّها ويَرفضُ كتلةَ مفتاحٍ خاصٍّ حيثُ وُجِدَتْ — ولو في تزويرٍ
    // اختباريٍّ. والمقصودُ قياسُ القاعدةِ `R4` لا إدخالُ نصٍّ يُشبِهُ السرَّ في المستودعِ،
    // ولا استثناءُ الملفِّ من الفحصِ (فاستثناءٌ يُكتَبُ اليومَ يُنسى غداً).
    contract.leaked = `-----BEGIN ${'PRIVATE'} KEY-----`;
    fs.writeFileSync(file, `${JSON.stringify(contract, null, 2)}\n`);
    const verdict = runGuard(root);
    assert.equal(verdict.status, 1, verdict.output);
    assert.match(verdict.output, /R4/);
  });
}

// ── R8/S3 و R8/GREEN-ONLY: إكمالُ معيارِ `DOC-23` — `WL-581` ──
// ‏المعيار: «علامةُ إغلاقٍ واحدةٌ (‏معرِّفٌ مشطوبٌ + 🟢) على كلِّ صفٍّ مُغلَقٍ، يحرسُها حاجزٌ يرفضُ صفّاً
// مُغلَقاً في §3 بلا علامةٍ في §4». المقيسُ على `fd9c687e`: الطفرتانِ أدناه تمرّانِ خضراوَين.

const DEBT_REG = 'docs/roadmap/06-debt-register.md';

/** @param {string} tmp @param {string} id @param {string} to */
function remarkRow(tmp, id, to) {
  const p = path.join(tmp, DEBT_REG);
  const before = readFileSync(p, 'utf8');
  const from = `\n| ~~\`${id}\`~~ 🟢 |`;
  const after = before.replace(from, `\n${to}`);
  assert.notEqual(after, before, `لا صفَّ مُغلَقاً لـ${id}`);
  writeFileSync(p, after);
}

test('R8/S3 — الحادثةُ: `DOC-1` «مُغلَقةٌ كلُّها» في §3 وصفُّه في §4 بلا علامةٍ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    remarkRow(tmp, 'DOC-1', '| `DOC-1` |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «DOC-1»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — معرِّفٌ داخلَ مدىً مُعلَنٍ مُغلَقاً (‏`LIVE-15` من `LIVE-9`…`LIVE-22`) يُفحَص', () => {
  const tmp = cloneRepo();
  try {
    remarkRow(tmp, 'LIVE-15', '| `LIVE-15` |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «LIVE-15»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — «`D-3` مُغلَقٌ في `WL-195`» في §3 وصفُّه بلا علامةٍ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    remarkRow(tmp, 'D-3', '| `D-3` |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «D-3»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — ما يُذكَرُ مفتوحاً في §3 (‏`DOC-20` · `DOC-21`) لا يُعَدُّ ادّعاءَ إغلاق، والسجلُّ الحقيقيُّ يمرّ', () => {
  const tmp = cloneRepo();
  try {
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
    assert.doesNotMatch(stderr, /R8\/S3/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/GREEN-ONLY — 🟢 بلا شطبٍ في خليّةِ المعرِّفِ (‏علامةٌ غيرُ موحَّدة) يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    remarkRow(tmp, 'DOC-1', '| `DOC-1` 🟢 |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/GREEN-ONLY: .*DOC-1/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — غيابُ جدولِ §3 أو كلِّ ادّعاءِ إغلاقٍ فيه يُسقِطُ الحاجزَ (‏فشلٌ مغلق)', () => {
  const tmp = cloneRepo();
  try {
    const p = path.join(tmp, DEBT_REG);
    const t = readFileSync(p, 'utf8');
    writeFileSync(
      p,
      t.replace(/مُغلَقةٌ كلُّها|كلُّها مُغلَقةٌ|مُغلَقٌ في|مُغلَقةٌ|مسدَّدٌ/gu, 'مذكور'),
    );
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-ANCHOR/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// مراجعةُ `#598` (‏N1، N2): صيغةُ «مسدَّدٌ» في §3، وكلُّ صفوفِ المعرِّفِ لا آخرُها.
test('R8/S3 — «`D-12` مسدَّدٌ» في §3 ادّعاءُ إغلاقٍ: صفُّه بلا علامةٍ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    remarkRow(tmp, 'D-12', '| `D-12` |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «D-12»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — معرِّفٌ بصفَّينِ (‏`REPO-4` في §4.5 و§6): فكُّ علامةِ الأوّلِ وحدَه يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    // ‏`remarkRow` يستبدلُ أوّلَ ظهورٍ — صفُّ §4.5؛ وصفُّ §6 يبقى مُعلَّماً.
    remarkRow(tmp, 'REPO-4', '| `REPO-4` |');
    const text = readFileSync(path.join(tmp, DEBT_REG), 'utf8');
    assert.ok(
      text.includes('\n| ~~`REPO-4`~~ 🟢 |'),
      'شرطُ الاستنساخ: الصفُّ الثاني باقٍ مُعلَّماً.',
    );
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «REPO-4»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// مراجعةُ `#598` على `28f603bd` (‏طفرتانِ ناجيتان: إسكاتُ `R8/S3-UNKNOWN`، وفحصُ أوّلِ صفوفِ المعرِّفِ وحدَه).
test('R8/S3 — ادّعاءُ إغلاقٍ في §3 لمعرِّفٍ بلا صفٍّ (‏`ZZZ-9`) يُسقِطُ الحاجزَ بـ`R8/S3-UNKNOWN`', () => {
  const tmp = cloneRepo();
  try {
    const p = path.join(tmp, DEBT_REG);
    const before = readFileSync(p, 'utf8');
    const after = before.replace('`D-11` مسدَّدٌ', '`ZZZ-9` مسدَّدٌ');
    assert.notEqual(after, before, 'شرطُ الاستنساخ: صيغةُ «`D-11` مسدَّدٌ» في §3.');
    writeFileSync(p, after);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNKNOWN: §3 يقولُ إنّ «ZZZ-9»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R8/S3 — معرِّفٌ بصفَّينِ (‏`REPO-4`): فكُّ علامةِ الثاني (‏§6) وحدَه يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const p = path.join(tmp, DEBT_REG);
    const before = readFileSync(p, 'utf8');
    const mark = '\n| ~~`REPO-4`~~ 🟢 |';
    const first = before.indexOf(mark);
    const last = before.lastIndexOf(mark);
    assert.ok(first !== -1 && last > first, 'شرطُ الاستنساخ: صفّانِ مُعلَّمانِ لـ`REPO-4`.');
    writeFileSync(p, before.slice(0, last) + '\n| `REPO-4` |' + before.slice(last + mark.length));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R8\/S3-UNMARKED: «REPO-4»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ── R11: عدّاداتُ عقدِ المراجعةِ في مواضعِ الحالةِ الحاضرة — `WL-580` ──

/**
 * يُطبِّقُ تعديلاً نصّيّاً واحداً على ملفٍّ في الجذرِ المنسوخِ ويتحقّقُ أنّه وقع.
 * @param {string} tmp @param {string} rel @param {string | RegExp} from @param {string} to
 */
function mutateText(tmp, rel, from, to) {
  const p = path.join(tmp, rel);
  const before = readFileSync(p, 'utf8');
  const after = before.replace(from, to);
  assert.notEqual(after, before, `${rel}: لم يُعثَرْ على «${String(from)}»`);
  writeFileSync(p, after);
}

test('R11 — الحادثةُ نفسُها: صفُّ العقدِ في §2 بعدّادِ `WL-384` القديمِ (‏58 · 42 · 16) يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    mutateText(
      tmp,
      'docs/roadmap/06-debt-register.md',
      /\| 61 نتيجةً — \*\*42 مغلقةٌ · 19 مفتوحةٌ\*\*/u,
      '| 58 نتيجةً — **42 مغلقةٌ · 16 مفتوحةٌ**',
    );
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(
      stderr,
      /R11\/COUNT: §2 من سجلِّ الدَّين \(‏صفُّ العقد\) يقولُ المجموع = 58 والعقدُ \(‏مُفسِّرُ YAML\) 61/u,
    );
    assert.match(stderr, /R11\/COUNT: §2 .* المفتوح = 16 .* 19/u);
    assert.doesNotMatch(stderr, /المغلق = 42/u, 'المطابقُ لا يُبلَّغ');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R11 — العقدُ مصدرُ الحقيقة: تغييرُ حالةِ نتيجةٍ في العقدِ وحدَه يُسقِطُ كلَّ موضعٍ حاضرٍ يذكرُ العدّاد', () => {
  const tmp = cloneRepo();
  try {
    const yamlPath = path.join(tmp, 'config/external-review.yaml');
    const lines = readFileSync(yamlPath, 'utf8').split('\n');
    const at = lines.findIndex((l) => /^\s*- id: ['"]?CO55-M11\.05-R3-02['"]?\s*$/u.test(l));
    assert.ok(at !== -1);
    const rel = lines.slice(at + 1).findIndex((l) => /^\s*status: open\s*$/u.test(l));
    assert.ok(rel !== -1);
    lines[at + 1 + rel] = String(lines[at + 1 + rel]).replace('open', 'closed');
    writeFileSync(yamlPath, lines.join('\n'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    for (const where of [
      /R11\/COUNT: §2 من سجلِّ الدَّين/u,
      /R11\/COUNT: §3 من سجلِّ الدَّين/u,
      /R11\/COUNT: ترويسةُ §4\.3/u,
      /R11\/COUNT: تعليلُ `M11\.05`/u,
      /R11\/COUNT: README\.md:\d+/u,
      /R11\/COUNT: docs\/CURRENT_STATE\.md:\d+/u,
      /R11\/COUNT: docs\/roadmap\/03-roadmap-to-100\.md:\d+/u,
    ])
      assert.match(stderr, where);
    assert.doesNotMatch(stderr, /R11\/COUNT: تعليلُ `M11\.0[46]`/u, 'المساران الآخرانِ لم يتغيّرا');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R11 — تعليلاتُ التأجيلِ لكلِّ مسار: جولاتٌ ومجموعٌ ومغلقٌ ومفتوحٌ ومفتوحٌ عالٍ', () => {
  /** @type {Array<[string | RegExp, string, RegExp]>} */
  const cases = [
    ['يسجّلُ 13 جولةً', 'يسجّلُ 12 جولةً', /تعليلُ `M11\.04`.* الجولات = 12 .* 13/u],
    [
      'و12 نتيجةً — 6 مغلقةً و6 مفتوحةً',
      'و12 نتيجةً — 6 مغلقةً و7 مفتوحةً',
      /تعليلُ `M11\.05`.* المفتوح = 7 .* 6/u,
    ],
    [
      'و7 مفتوحةً (منها 6 عاليةَ',
      'و7 مفتوحةً (منها 5 عاليةَ',
      /تعليلُ `M11\.04`.* المفتوح العالي = 5 .* 6/u,
    ],
    [
      /18 نتيجةً —\s+12 مغلقةً/u,
      '18 نتيجةً —\n      11 مغلقةً',
      /تعليلُ `M11\.06`.* المغلق = 11 .* 12/u,
    ],
  ];
  for (const [from, to, re] of cases) {
    const tmp = cloneRepo();
    try {
      mutateText(tmp, 'config/readiness-deferrals.yaml', from, to);
      const { code, stderr } = runGuardWithOutput(tmp);
      assert.equal(code, 1, `${String(from)}: ${stderr}`);
      assert.match(stderr, re);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('R11 — الصيغُ الحاضرةُ في README وCURRENT_STATE وخارطةِ الطريق، والمقتبسُ التاريخيُّ بين «» خارجَ النطاق', () => {
  /** @type {Array<[string, string | RegExp, string, RegExp]>} */
  const cases = [
    [
      'README.md',
      '19 نتيجةً من 61 مفتوحةٌ',
      '16 نتيجةً من 58 مفتوحةٌ',
      /README\.md:\d+ يقولُ المفتوح = 16/u,
    ],
    [
      'README.md',
      '**61 نتيجةً: 42 `closed` · 19 `open`**',
      '**58 نتيجةً: 42 `closed` · 16 `open`**',
      /README\.md:\d+ يقولُ المجموع = 58/u,
    ],
    [
      'docs/CURRENT_STATE.md',
      '**61 نتيجةً — 42 `closed` · 19 `open`**',
      '**61 نتيجةً — 45 `closed` · 19 `open`**',
      /CURRENT_STATE\.md:\d+ يقولُ المغلق = 45/u,
    ],
    [
      'docs/roadmap/03-roadmap-to-100.md',
      '19 نتيجةً `open` في `config/external-review.yaml`',
      '16 نتيجةً `open` في `config/external-review.yaml`',
      /03-roadmap-to-100\.md:\d+ يقولُ المفتوح = 16/u,
    ],
  ];
  for (const [rel, from, to, re] of cases) {
    const tmp = cloneRepo();
    try {
      mutateText(tmp, rel, from, to);
      const { code, stderr } = runGuardWithOutput(tmp);
      assert.equal(code, 1, `${rel}: ${stderr}`);
      assert.match(stderr, re);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
  // ‏اقتباسٌ تاريخيٌّ بين «» بعدّادٍ قديمٍ لا يُسقِط.
  const tmp = cloneRepo();
  try {
    mutateText(
      tmp,
      'README.md',
      '19 نتيجةً من 61 مفتوحةٌ',
      '19 نتيجةً من 61 مفتوحةٌ (‏وكانَ «16 نتيجةً من 58 مفتوحةٌ» قبلَ `WL-470`)',
    );
    assert.equal(runGuard(tmp), 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R11 — كلُّ موضعٍ محروسٍ إلزاميُّ الحضور: حذفُ الصيغةِ يُسقِطُ بـR11/ANCHOR لا يُسكِت', () => {
  /** @type {Array<[string, string | RegExp, string, RegExp]>} */
  const cases = [
    [
      'docs/roadmap/06-debt-register.md',
      /\| 61 نتيجةً — \*\*42 مغلقةٌ · 19 مفتوحةٌ\*\*/u,
      '| واحدٌ وستّونَ نتيجةً',
      /R11\/ANCHOR: صفُّ `config\/external-review\.yaml` في §2/u,
    ],
    [
      'docs/roadmap/06-debt-register.md',
      'والمفتوحُ منها 19:',
      'والمفتوحُ منها:',
      /R11\/ANCHOR: صفُّ «نتائجُ المراجعةِ المستقلّةِ» في §3/u,
    ],
    [
      'docs/roadmap/06-debt-register.md',
      '(من 61 نتيجةً: 42 مغلقةٌ · 19 مفتوحةٌ',
      '(من العقد',
      /R11\/ANCHOR: ترويسةُ §4\.3/u,
    ],
    [
      'config/readiness-deferrals.yaml',
      'يسجّلُ 13 جولةً و31 نتيجةً',
      'يسجّلُ جولاتٍ ونتائجَ',
      /R11\/ANCHOR: تعليلُ `M11\.04`/u,
    ],
    [
      'docs/roadmap/03-roadmap-to-100.md',
      '19 نتيجةً `open` في `config/external-review.yaml`',
      'النتائجُ المفتوحةُ في العقد',
      /R11\/ANCHOR: لا عدّادَ .*03-roadmap-to-100\.md/u,
    ],
  ];
  for (const [rel, from, to, re] of cases) {
    const tmp = cloneRepo();
    try {
      mutateText(tmp, rel, from, to);
      const { code, stderr } = runGuardWithOutput(tmp);
      assert.equal(code, 1, `${rel}: ${stderr}`);
      assert.match(stderr, re);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

// ── R12: مصفوفةُ الدَّينِ المفتوحِ في §8 تُطابقُ الصفوفَ غيرَ المعلَّمةِ — `WL-580` ──

const REG = 'docs/roadmap/06-debt-register.md';

/** @param {string} tmp @param {RegExp} rowRe */
function matrixRow(tmp, rowRe) {
  const text = readFileSync(path.join(tmp, REG), 'utf8');
  const at = text.indexOf('## 8 — ');
  assert.notEqual(at, -1, 'لا §8 في السجلّ');
  const line = text
    .slice(at)
    .split('\n')
    .find((l) => rowRe.test(l));
  assert.ok(line, `لا صفَّ يطابقُ ${String(rowRe)} في §8`);
  return line;
}

test('R12 — المصفوفةُ الحاضرةُ تطابقُ الصفوفَ المفتوحةَ (‏68: بعدَ إغلاقِ DOC-23 وDOC-24 وLIVE-62 وLIVE-63، ودخولِ LIVE-77 في WL-585، وخروجِ LIVE-45 في WL-586، وخروجِ LIVE-77 في WL-587، ودخولِ LIVE-78 في WL-597، ثمّ 72: دخولِ LIVE-78/CONTENT-INTEGRITY في WL-603 وLIVE-39/PHYSICAL في WL-605 وLIVE-78/DIGEST-COVERAGE في WL-606، ثمّ 74: دخولِ LIVE-78/ARCHIVE-TOCTOU وLIVE-78/VERIFY-ORDER في WL-614، ثمّ 76: دخولِ LIVE-78/VERIFY-CLI-TOCTOU وLIVE-78/LEDGER-COMMIT-UNKNOWN من مراجعتِه، ثمّ 74: خروجِ LIVE-78/ARCHIVE-TOCTOU وLIVE-78/VERIFY-ORDER بحكمِ المراجعةِ المستقلّةِ في WL-615، ثمّ 72: خروجِ LIVE-78/VERIFY-CLI-TOCTOU وLIVE-78/LEDGER-COMMIT-UNKNOWN بحكمِ المراجعةِ المستقلّةِ في WL-616، ثمّ 73: دخولِ LIVE-75/C1-RACE في WL-617، ثمّ 75: دخولِ LIVE-75/RLS-INITPLAN وDOC-32 في WL-618، ثمّ 76: دخولِ LIVE-75/RLS-SILENT-SKIP في WL-620، وفي WL-621 خروجِ LIVE-75/C1-RACE ودخولِ DOC-33، ثمّ 75: خروجِ DOC-26 بإغلاقِه في WL-647، ثمّ 72: خروجِ DOC-21 وLIVE-54 وOPS-1/R7-COST بإغلاقِها في WL-657، ثمّ 66: خروجِ LIVE-67/69/70/71/72/74 بإغلاقِها في WL-663، ثمّ 65: خروجِ LIVE-26 في WL-665، ثمّ 68: دخولِ LIVE-79/80/81 في WL-666، ثمّ 69: دخولِ LIVE-82 في WL-671، ثمّ 68: خروجِ LIVE-82 في WL-680، ثمّ 71: دخولِ EGRESS-R5/R8/R9 في WL-686، ثمّ 73: دخولِ LIVE-83 وLIVE-84 في WL-692، ثمّ 75: دخولِ LIVE-87 وLIVE-88 في WL-697) ويمرُّ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 0, stderr);
    const text = readFileSync(path.join(tmp, REG), 'utf8');
    const sec = text.slice(text.indexOf('## 8 — '));
    const ids = sec.split('\n').filter((l) => /^\| `[A-Z]/u.test(l));
    assert.equal(ids.length, 75);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — حذفُ صفِّ دَينٍ مفتوحٍ من المصفوفة (‏`LIVE-39`) يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const row = matrixRow(tmp, /^\| `LIVE-39` \|/u);
    mutateText(tmp, REG, `${row}\n`, '');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/MISSING: .*`LIVE-39`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — صفٌّ لدَينٍ مُغلَقٍ (‏`LIVE-44`) في المصفوفةِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const row = matrixRow(tmp, /^\| `LIVE-39` \|/u);
    mutateText(tmp, REG, `${row}\n`, `${row}\n${row.replace('`LIVE-39`', '`LIVE-44`')}\n`);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/EXTRA: .*`LIVE-44`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — إغلاقُ دَينٍ في §4 دونَ إخراجِه من المصفوفةِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    mutateText(tmp, REG, '| `DOC-20` |', '| ~~`DOC-20`~~ 🟢 |');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/EXTRA: .*`DOC-20`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — تكرارُ صفٍّ في المصفوفةِ يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const row = matrixRow(tmp, /^\| `EXT-3` \|/u);
    mutateText(tmp, REG, `${row}\n`, `${row}\n${row}\n`);
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/DUP: .*`EXT-3`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — صنفٌ خارجَ A…F يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    const row = matrixRow(tmp, /^\| `LIVE-39` \|/u);
    mutateText(tmp, REG, row, row.replace(/\| E \|$/u, '| مؤجّل |'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/CLASS: .*`LIVE-39`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12/COUNT — الحادثةُ: «75 صفّاً» تبقى على جدولٍ تغيّرَ (‏72، و66 منذُ WL-663، و65 منذُ WL-665، و68 منذُ WL-666، و69 منذُ WL-671، و68 منذُ WL-680، و71 منذُ WL-686، و73 منذُ WL-692، و75 منذُ WL-697) فيُسقِطُ الحاجز، وكانَ يمرّ', () => {
  const tmp = cloneRepo();
  try {
    // ‏`WL-618`: الجدولُ 75 صفّاً، فالحادثةُ نفسُها بفرقِها الأصليّ (‏صفٌّ زائدٌ في النثر)؛ و76 منذُ `WL-620`، و75 منذُ `WL-647` (‏خروجُ `DOC-26`)، و72 منذُ `WL-657` (‏خروجُ `DOC-21` و`LIVE-54` و`OPS-1/R7-COST`)، و66 منذُ `WL-663` (‏خروجُ ستّةِ صفوفِ الإيقاف)، و65 منذُ `WL-665` (‏خروجُ `LIVE-26`).
    mutateText(tmp, REG, '**75 صفّاً،', '**76 صفّاً،');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/COUNT: §8 يقولُ 76 صفّاً والجدولُ 75/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12/COUNT — عددُ الصنفِ في سطرِ «العدد:» من الجدول: F = 5 على F = 0 يُسقِط، وتبديلُ صنفِ صفٍّ يُسقِطُ صنفَيه', () => {
  const tmp = cloneRepo();
  try {
    mutateText(tmp, REG, '**F = 0**', '**F = 5**');
    const r1 = runGuardWithOutput(tmp);
    assert.equal(r1.code, 1, r1.stderr);
    assert.match(r1.stderr, /R12\/COUNT: §8 يقولُ F = 5 والجدولُ 0/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const tmp2 = cloneRepo();
  try {
    // WL-586: `LIVE-45` (‏صفُّ `F` الوحيد) أُغلِقَ فخرجَ؛ والشاهدُ صفُّ `A` ‏`DOC-26` (‏ومنذُ `WL-615` صفُّ `A` الوحيد: صفّا مراجعةِ `WL-614` صارا `B`؛ ثمّ صفّانِ منذُ `WL-617` بدخولِ `LIVE-75/C1-RACE`، ثمّ ثلاثةٌ منذُ `WL-618` بدخولِ `LIVE-75/RLS-INITPLAN`، ثمّ عادَ وحيداً في `WL-619`: `C1-RACE` إلى `B` و`RLS-INITPLAN` إلى `C`؛ ثمّ صفّانِ في `WL-620` بدخولِ `LIVE-75/RLS-SILENT-SKIP`؛ و`WL-621` لا يُغيِّرُ `A`، و`D` صارَ 39 بانتقالِ `DOC-32` و`RLS-INITPLAN`؛ ثمّ عادَ وحيداً في `WL-622`: `RLS-SILENT-SKIP` إلى `B`؛ و`WL-624` لا يُغيِّرُ `A`، و`D` صارَ 41 بانتقالِ `DOC-33` و`RLS-SILENT-SKIP`؛ ثمّ خرجَ `DOC-26` بإغلاقِه في `WL-647` فصارَ `A` فارغاً، فالشاهدُ منذُها صفُّ `C` ‏`LIVE-26`؛ و`C` صارَ 13 و`B` ‏2 في `WL-663`؛ ثمّ خرجَ `LIVE-26` بإغلاقِه في `WL-665` فالشاهدُ صفُّ `C` ‏`LIVE-24`، و`C` ‏12؛ ثمّ 13 بدخولِ `LIVE-80` في `WL-666`، ثمّ 14 بانتقالِ `LIVE-79` من `A` في `WL-668`، ثمّ 15 بانتقالِ `LIVE-81` من `A` في `WL-669`).
    const row = matrixRow(tmp2, /^\| `LIVE-24` \|/u);
    mutateText(tmp2, REG, row, row.replace(/\| C \|$/u, '| D |'));
    const r2 = runGuardWithOutput(tmp2);
    assert.equal(r2.code, 1, r2.stderr);
    assert.match(r2.stderr, /R12\/COUNT: §8 يقولُ D = 49 والجدولُ 50/u);
    assert.match(r2.stderr, /R12\/COUNT: §8 يقولُ C = 17 والجدولُ 16/u);
  } finally {
    rmSync(tmp2, { recursive: true, force: true });
  }
});

test('R12/COUNT — غيابُ «**N صفّاً**» أو صنفٍ من سطرِ «العدد:» يُسقِطُ (‏فشلٌ مغلق)، والصنفُ يُعلَنُ ولو صفراً ولا يُحذَف', () => {
  const tmp = cloneRepo();
  try {
    // العددانِ يُقرآنِ من السجلِّ لا يُكتَبانِ حرفيّاً (‏`WL-673`): رفعَ `WL-672` صنفَ B من 2 إلى 3 بصفِّ `LIVE-82`
    // فصارَ النصُّ الحرفيُّ «B = 2» غائباً ورسبَ الاختبارُ قبلَ أن يقيسَ الحاجز. التأكيداتُ كما هي.
    mutateText(tmp, REG, /\*\*\d+ صفّاً،/u, '**صفوفاً،');
    mutateText(tmp, REG, / · \*\*B = \d+\*\*/u, '');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/COUNT: نثرُ §8 لا يُعلِنُ/u);
    assert.match(stderr, /R12\/COUNT: سطرُ «العدد:» في §8 بلا «\*\*B = n\*\*»/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12/STALE-UNMERGED — الحادثة (‏`WL-589`): «`WL-579` في `#596` غيرِ المدموج» في صفِّ `LIVE-75` ومُدخلتُه في السجلّ يُسقِط، وكانَ يمرّ', () => {
  const tmp = cloneRepo();
  try {
    mutateText(
      tmp,
      REG,
      '(‏`WL-577` في `#594` و`WL-579` في `#596` مدموجانِ في فرعِ التكاملِ ومقيَّدانِ في الصفِّ منذُ `WL-589`)',
      '(‏`WL-577` مدموجٌ في فرعِ التكاملِ ولم يُقيَّدْ في الصفّ؛ `WL-579` في `#596` غيرِ المدموج)',
    );
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/STALE-UNMERGED: صفُّ `LIVE-75` في §8 يقولُ `WL-579` غيرُ مدموجٍ/u);
    // المقطعُ الأوّلُ لا يقولُ «غير المدموج» فلا يُنسَبُ إلى `WL-577`.
    assert.doesNotMatch(stderr, /`WL-577` غيرُ مدموجٍ/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12/STALE-UNMERGED — ضابطٌ سلبيّ: مُدخلةٌ بلا عنوانٍ في السجلِّ (‏`WL-9999`) «غيرُ مدموجة» لا تُسقِط، وبلا تشكيلٍ تُسقِطُ إن وُجِدَت', () => {
  const tmp = cloneRepo();
  try {
    const row = matrixRow(tmp, /^\| `LIVE-75` \|/u);
    mutateText(
      tmp,
      REG,
      row,
      row.replace(
        '| `RISK-0054 = NO-GO` |',
        '| `RISK-0054 = NO-GO`؛ `WL-9999` في `#9999` غيرِ المدموج |',
      ),
    );
    const r1 = runGuardWithOutput(tmp);
    assert.equal(r1.code, 0, r1.stderr);
    const row2 = matrixRow(tmp, /^\| `LIVE-75` \|/u);
    mutateText(
      tmp,
      REG,
      row2,
      row2.replace('`WL-9999` في `#9999` غيرِ المدموج', '`WL-578` في #595 غير المدموج'),
    );
    const r2 = runGuardWithOutput(tmp);
    assert.equal(r2.code, 1, r2.stderr);
    assert.match(r2.stderr, /R12\/STALE-UNMERGED: صفُّ `LIVE-75` في §8 يقولُ `WL-578`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12/STALE-UNMERGED — سجلُّ أعمالٍ غائبٌ أو بلا عناوين لا يُسكِتُ القاعدة (‏فشلٌ مغلق)', () => {
  const tmp = cloneRepo();
  try {
    rmSync(path.join(tmp, 'docs/roadmap/05-work-log.md'));
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/WORKLOG/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R12 — غيابُ §8 أو ترويستِها يُسقِطُ الحاجز', () => {
  const tmp = cloneRepo();
  try {
    mutateText(tmp, REG, '## 8 — مصفوفةُ الدَّينِ المفتوحِ', '## 8 — ملاحظات');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R12\/ANCHOR/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R11 — عقدٌ بلا قائمةِ `findings` لا يُسكِتُ القاعدة (‏فشلٌ مغلق): يُسقِطُ الحاجزَ بـ`R11/ANCHOR`', () => {
  const tmp = cloneRepo();
  try {
    mutateText(tmp, 'config/external-review.yaml', /^findings:/mu, 'findingz:');
    const { code, stderr } = runGuardWithOutput(tmp);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /R11\/ANCHOR: .*`findings`/u);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
