/**
 * `EGRESS-R8` (‏`WL-697`) — قياسُ حمايةِ «القدرةُ لا يملكُها إلا جذرُ التركيب» بالطفرات: كلُّ طفرةٍ تنزعُ حمايةً
 * بعينِها في نسخةٍ مؤقّتةٍ من الشجرة، ثمّ يُشغَّلُ `egress-r8-root-authority.test.mjs` عليها، **ويجبُ أن يرسبَ**
 * اختبارُها المسمّى. والشجرةُ غيرُ المطفَّرةِ يجبُ أن تنجحَ في النسخةِ نفسِها. ولا تُمَسُّ ملفّاتُ المستودع.
 * (‏النمطُ نفسُه في `egress-r8-mutations.test.mjs`.)
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { registerTmpRoot } from '../helpers/tmp-roots.mjs';

const ROOT = process.cwd();
const TARGET = path.join('tests', 'egress', 'egress-r8-root-authority.test.mjs');
const GATE = path.join('src', 'egress', 'egress-gate.mjs');
const HTTPS = path.join('src', 'egress', 'https-transport.mjs');
const EP = path.join('src', 'policy', 'enforcement-point.mjs');

/**
 * `expect`: اختباراتُ الأصالةِ التي **يجبُ** أن ترسبَ على الطفرة — رسوبُ غيرِها لا يُحتسَب.
 * `edits`: أزواجُ استبدالٍ في الملفّ، كلٌّ منها يجبُ أن ينطبق.
 * @typedef {{ name: string, file: string, expect: string[], edits?: Array<[string | RegExp, string]>, create?: string }} Mutant
 * @type {Mutant[]}
 */
const MUTANTS = [
  {
    name: 'المصنعُ يستوردُ `node:https` ويجعلُه افتراضيّاً (‏الشكلُ قبلَ الإصلاح)',
    file: HTTPS,
    expect: ['RA-1', 'RA-7'],
    edits: [
      [
        "import process from 'node:process';",
        "import { request as httpsRequest } from 'node:https';\nimport process from 'node:process';",
      ],
      [
        'const requestFn = options.requestFn;',
        'const requestFn = options.requestFn ?? httpsRequest;',
      ],
    ],
  },
  {
    name: 'المصنعُ لا يشترطُ `requestFn` (‏مقبضٌ بلا قدرةٍ يُصدَرُ صامتاً)',
    file: HTTPS,
    expect: ['RA-1'],
    edits: [["if (typeof requestFn !== 'function') {", 'if (false) {']],
  },
  {
    name: 'وحدةُ الناقلِ تستوردُ `node:net` من جديد',
    file: HTTPS,
    expect: ['RA-7'],
    edits: [
      [
        "import process from 'node:process';",
        "import { isIP } from 'node:net';\nimport process from 'node:process';\nvoid isIP;",
      ],
    ],
  },
  {
    name: 'وحدةُ الناقلِ تستوردُ `node:net` استيرادَ أثرٍ بلا ربط (‏لا يراهُ شطرُ النصّ؛ شطرُ التحميلِ وحدَه — R-2)',
    file: HTTPS,
    expect: ['RA-7'],
    edits: [
      [
        "import process from 'node:process';",
        "import 'node:net';\nimport process from 'node:process';",
      ],
    ],
  },
  {
    name: 'البوابةُ لا تشترطُ نقطةَ تفويضٍ أصيلةً للمقبضِ المختوم',
    file: GATE,
    expect: ['RA-2', 'RA-5'],
    edits: [['if (sealed && !EnforcementPoint.isGenuine(enforcementPoint)) {', 'if (false) {']],
  },
  {
    name: 'رفضُ الأصالةِ يستهلكُ المقبضَ (‏الربطُ قبلَ الفحص)',
    file: GATE,
    expect: ['RA-2'],
    edits: [
      [
        'if (sealed && !EnforcementPoint.isGenuine(enforcementPoint)) {',
        'if (sealed && (bindHandle(/** @type {object} */ (transport)), !EnforcementPoint.isGenuine(enforcementPoint))) {',
      ],
    ],
  },
  {
    name: 'الأصالةُ بالشكلِ لا بالعلامةِ الخاصّة',
    file: EP,
    expect: ['RA-2', 'RA-5'],
    edits: [
      [
        '#genuine in candidate &&\n      candidate.#exact === true',
        "typeof (/** @type {any} */ (candidate)).authorize === 'function'",
      ],
    ],
  },
  {
    name: 'الأصالةُ بـ`instanceof` (‏سلسلةُ النموذجِ تُزوَّر)',
    file: EP,
    expect: ['RA-2', 'RA-5'],
    edits: [
      [
        '#genuine in candidate &&\n      candidate.#exact === true',
        'candidate instanceof EnforcementPoint',
      ],
    ],
  },
  {
    name: 'نموذجُ نقطةِ التفويضِ غيرُ مجمَّد',
    file: EP,
    expect: ['RA-4'],
    edits: [['Object.freeze(EnforcementPoint.prototype);\n', '']],
  },
  {
    name: 'صنفُ نقطةِ التفويضِ غيرُ مجمَّد (‏`isGenuine` يُستبدَل)',
    file: EP,
    expect: ['RA-4'],
    edits: [['Object.freeze(EnforcementPoint);\n', '']],
  },
  {
    name: 'الأصالةُ بالعلامةِ وحدَها بلا دقّةِ الصنف (‏صنفٌ مشتقٌّ «أصيل» — B-1)',
    file: EP,
    expect: ['RA-2', 'RA-8'],
    edits: [['candidate.#exact === true', 'true']],
  },
  {
    name: 'النسخةُ لا تُختَمُ عن التمديد (‏`authorize` ذاتيّةٌ ونموذجٌ مُبدَّلٌ يُقبَلانِ — B-1)',
    file: EP,
    expect: ['RA-2', 'RA-8'],
    edits: [['if (this.#exact) preventExtensions(this);', '']],
  },
  {
    name: 'البوابةُ تنادي `authorize`/`verify` بالبحثِ في الكائنِ لا بالملتقَطتَين (‏B-1)',
    file: GATE,
    expect: ['RA-8'],
    edits: [['this.#capturedPolicy = sealed;', 'this.#capturedPolicy = false;']],
  },
  {
    name: 'الإنتاجُ يقبلُ دالّةَ نقلٍ خامّة (‏N-b)',
    file: GATE,
    expect: ['RA-3'],
    edits: [['if (!sealed && production) {', 'if (false) {']],
  },
];

/** نسخةٌ من الشجرةِ تكفي لتشغيلِ الاختبار: الشفرةُ والإعدادُ والمساندُ، و`node_modules` رابطاً. */
function copyTree() {
  const dir = registerTmpRoot(fs.mkdtempSync(path.join(os.tmpdir(), 'xuux-r8-ra-mutants-')));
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

test('RA-M0: الشجرةُ غيرُ المطفَّرةِ تنجحُ في النسخة', () => {
  const dir = copyTree();
  const r = runTarget(dir);
  assert.equal(r.status, 0, r.out.slice(-2000));
});

for (const mutant of MUTANTS) {
  test(`RA-M: ${mutant.name} ⇒ يرسبُ اختبارُ الأصالة`, () => {
    const dir = copyTree();
    const file = path.join(dir, mutant.file);
    if (mutant.create !== undefined) {
      fs.writeFileSync(file, mutant.create);
    } else {
      let text = fs.readFileSync(file, 'utf8');
      for (const [from, to] of mutant.edits ?? []) {
        const after = text.replace(from, to);
        assert.notEqual(after, text, `الطفرةُ لم تنطبق — حدِّثْها ولا تُسقِطْها: ${mutant.name}`);
        text = after;
      }
      fs.writeFileSync(file, text);
    }
    const r = runTarget(dir);
    assert.notEqual(
      r.status,
      0,
      `نجحَ الاختبارُ على الطفرة: ${mutant.name}\n${r.out.slice(-1500)}`,
    );
    // والرسوبُ مقصودٌ لا عَرَضيّ: اختبارٌ غيرُ متوقَّعٍ ينجحُ على الطفرة، فلا يكونُ سببُ الرسوبِ خطأَ تحميلٍ يُسقِطُ كلَّ شيء.
    const passed = [...r.out.matchAll(/^ok \d+ - (RA-\d+):/gmu)].map((m) => m[1]);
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
