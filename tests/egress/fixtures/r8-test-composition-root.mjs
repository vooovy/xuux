// ⚠️ جذرُ تركيبٍ **للاختبارِ وحدَه** (‏`EGRESS-R8`، `WL-697`) — ليس جذرَ الإنتاج ولا بديلاً عنه.
//
// جذرُ الإنتاجِ الحقيقيُّ (‏`scripts/production-entry.mjs` و`src/production/**`) منطقةٌ محميّةٌ لا يُركِّبُ
// الخروجَ اليوم (‏`LIVE-81`)، ولا يُمَسُّ بلا إذنِ المالك. فهذا الملفُّ يُجسِّدُ **دورةَ حياةِ القدرةِ** التي
// يجبُ أن يتبعَها ذلك الجذرُ يومَ يُركِّبُ الخروج، ليُقاسَ عليها ما يمكنُ قياسُه الآن:
//
//   1. الجذرُ وحدَه يملكُ بدائيّةَ الشبكة: يستوردُ `node:https` بنفسِه (‏هنا عبرَ مِسنَدِ الاختبارِ
//      `tests/helpers/inference-egress.mjs`)، ولا تستوردُها وحداتُ `src/egress/` (‏`WL-697`).
//   2. يحقنُها **مرّةً** في `createHttpsEgressTransport({ requestFn })` فيحصلُ على مقبضٍ مختوم.
//   3. يبني به `EgressGate` **بنقطةِ تفويضٍ أصيلة** (‏`EnforcementPoint` بعلامتِه الخاصّة)؛ فيُستهلَكُ
//      المقبضُ (‏يُربَطُ مرّةً واحدة).
//   4. لا يُصدِّرُ إلا `send`: لا المقبضَ ولا `requestFn` ولا نقطةَ التفويضِ ولا البوابةَ نفسَها.
//
// وما لا يقيسُه هذا الملفّ (‏ولا يدّعيه): أنّ جذرَ الإنتاجِ يفعلُ ذلك فعلاً عندَ الإقلاع — ذاك `LIVE-81`.

import { egressBindingFor, TEST_EGRESS_DESTINATION } from '../../helpers/inference-egress.mjs';

/**
 * يُركِّبُ الخروجَ مرّةً ويُرجِعُ واجهةً لا تحملُ قدرةً غيرَ `send` عبرَ البوابة.
 * @param {{ uri: string, requestFn?: any }} options
 */
export function composeTestEgressRoot(options) {
  const egress = egressBindingFor({
    uri: options.uri,
    ...(options.requestFn === undefined ? {} : { requestFn: options.requestFn }),
  });
  const gate = egress.gate;
  const actor = egress.binding.actor;
  return Object.freeze({
    destination: TEST_EGRESS_DESTINATION,
    actor,
    /** @param {{ actor?: any, payload: string }} request */
    send: (request) =>
      gate.send({
        actor: request.actor ?? actor,
        destination: TEST_EGRESS_DESTINATION,
        payload: request.payload,
      }),
    /** للقياسِ وحدَه: أنواعُ القيودِ بالترتيب. */
    events: () => egress.log.events.map((/** @type {{ type: string }} */ e) => e.type),
  });
}
