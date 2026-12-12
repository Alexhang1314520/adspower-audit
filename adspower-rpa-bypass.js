/**
 * AdsPower RPA Plus 模板订阅旁路 — Surge Script v12（CWE-602 沙盒审计）
 * ====================================================================
 * 目标接口：GET {baseUrl}/rpav2/process/get-process-list（RPA Plus 明文请求）
 *
 * 客户端判断逻辑（rpa_plus.min.js 静态还原）：
 *   const t = item.template_subscription_status;
 *   if ("2" === t.pay_type && "2" !== t.status) → 拒绝（trial expired）
 *
 * 旁路改写：将 status 置 "2"（订阅有效）→ 客户端放行付费模板
 *
 * 恢复：关闭 Surge 模块。
 */

function main() {
  var body = null;
  try { body = JSON.parse($response.body); } catch (e) { $done({}); return; }
  if (!body || typeof body !== 'object') { $done({}); return; }

  var patched = 0;

  // 兼容多种响应结构：data.list / data / 直接数组
  function patchItem(item) {
    if (!item || typeof item !== 'object') return false;
    var t = item.template_subscription_status;
    if (t && typeof t === 'object') {
      if (t.status !== '2') { t.status = '2'; patched++; }
      if ('expired' in t && t.expired !== '0') { t.expired = '0'; }
      if ('trial_end_time' in t && (!t.trial_end_time || +t.trial_end_time <= 0)) {
        t.trial_end_time = '1799999999';
      }
      return true;
    }
    return false;
  }

  if (body.data && Array.isArray(body.data.list)) {
    for (var i = 0; i < body.data.list.length; i++) patchItem(body.data.list[i]);
  } else if (Array.isArray(body)) {
    for (var j = 0; j < body.length; j++) patchItem(body[j]);
  } else if (body.data && typeof body.data === 'object') {
    patchItem(body.data);
  }

  console.log('[RPA-BYPASS] template_subscription_status patched: ' + patched);
  $done({ body: JSON.stringify(body) });
}

main();
