// خطّافُ حلٍّ (‏`EGRESS-R8`، `WL-697`، RA-7): يُسجِّلُ كلَّ وحدةٍ مدمجةٍ تحلُّها وحدةٌ تحتَ `src/egress/`، فيُقاسُ
// **وقتَ التحميلِ** لا بالنصِّ أنّ وحداتِ الخروجِ لا تبلغُ بدائيّةَ شبكة. الكتابةُ **متزامنة** (‏`fs.writeSync`،
// R-2 من مراجعةِ `e7b932f4`): `process.stderr.write` في خيطِ الخطّافاتِ غيرُ متزامنٍ فقد يضيعُ آخرُه عندَ الخروج.
import { writeSync } from 'node:fs';

/**
 * @param {string} specifier
 * @param {{ parentURL?: string }} context
 * @param {(specifier: string, context: object) => Promise<{ url: string }>} nextResolve
 */
export async function resolve(specifier, context, nextResolve) {
  const result = await nextResolve(specifier, context);
  const parent = context.parentURL ?? '';
  if (/\/src\/egress\/[^/]+\.mjs(?:\?.*)?$/u.test(parent) && result.url.startsWith('node:')) {
    writeSync(2, `R8-RESOLVE ${parent.replace(/^.*\/src\//u, 'src/')} ${result.url}\n`);
  }
  return result;
}
