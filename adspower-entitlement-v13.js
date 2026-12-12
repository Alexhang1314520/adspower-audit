/**
 * AdsPower 权益字段通用改写 — Surge Script v13（CWE-602 沙盒审计）
 * ==============================================================
 * 策略：不猜测具体接口，遍历响应 JSON 树，按字段名模式统一改写权益值。
 *
 * 覆盖字段模式：
 *   package* / *_package / plan* / level* / tier*      → 套餐等级
 *   fee* / *_fee                                        → 费用/套餐类型
 *   account_num* / expired_account_num* / all_user_num* → 环境配额
 *   auth_list / *auth*                                  → 功能授权
 *   is_free* / free_*                                   → 免费标记
 *   identity_id / *identity*                            → 身份（超管）
 *   product_info.*                                      → 产品信息
 *   template_subscription_status.*                      → RPA 模板订阅
 *
 * 恢复：关闭 Surge 模块。
 */

var TAG = '[ENTITLEMENT-V13]';

// 字段名 → 改写值
function mapValue(key, val) {
  var k = key.toLowerCase();

  // 套餐等级类
  if (/^(package|current_package|package_id|package_level|plan|plan_id|plan_level|level|tier|member_level|vip_level)$/.test(k)) {
    return '200';
  }
  // 配额类
  if (/account_num$|expired_account_num|all_user_num|user_num$|profile_limit|max_package_num|current_account_num|current_user_num|enough_num/.test(k)) {
    return '999';
  }
  // 免费标记
  if (/^is_free|^free_|is_free_company/.test(k)) {
    return '0';
  }
  // 身份（超管）
  if (/^(identity_id|identity|role_id|user_type)$/.test(k)) {
    return '1';
  }
  // 套餐/费用类型
  if (/^(fee|package_type|sub_type)$/.test(k)) {
    if (val && typeof val === 'object') return val;   // 保留对象结构，交给递归
    return 'vip';
  }
  // RPA 模板订阅状态
  if (k === 'status' || k === 'expired' || k === 'trial_end_time') {
    return null;   // 由父级 template_subscription_status 处理
  }
  return undefined;
}

var AUTH_GRANTS = ['FB_CLOUD_SYNC','FB_CLOUD_PASSWORD_MANAGER','AI_AGENT','RPAV2_PERM','RPA_PROCESS',
  'WINDOWS_SYNC_OPERATE','FB_CLOUD_FBCC_PROXY_MANAGE','FB_CLOUD_APPLICATION_CENTER','FB_CLOUD_USER',
  'FBCC_BATCH_MANAGE','ADMIN_USER_RECYCLE','ADMIN_MANAGE','LOCAL_API','TEAM_MANAGE'];

var patchCount = 0;

function walk(node, depth) {
  if (depth > 8 || node === null || typeof node !== 'object') return node;

  if (Array.isArray(node)) {
    for (var i = 0; i < node.length; i++) node[i] = walk(node[i], depth + 1);
    return node;
  }

  // template_subscription_status 专项
  if (node.template_subscription_status && typeof node.template_subscription_status === 'object') {
    var t = node.template_subscription_status;
    t.status = '2';
    t.expired = '0';
    if (!t.trial_end_time || +t.trial_end_time <= 0) t.trial_end_time = '1799999999';
    patchCount++;
  }

  // auth_list 专项
  if (Array.isArray(node.auth_list)) {
    for (var g = 0; g < AUTH_GRANTS.length; g++) {
      if (node.auth_list.indexOf(AUTH_GRANTS[g]) === -1) node.auth_list.push(AUTH_GRANTS[g]);
    }
    patchCount++;
  }

  // product_info 专项
  if (node.product_info && typeof node.product_info === 'object') {
    if ('current_package' in node.product_info) { node.product_info.current_package = '200'; patchCount++; }
    if ('current_account_num' in node.product_info) node.product_info.current_account_num = '999';
    if ('current_user_num' in node.product_info) node.product_info.current_user_num = '999';
  }

  for (var k in node) {
    if (!Object.prototype.hasOwnProperty.call(node, k)) continue;
    var v = node[k];

    // fee 对象：改 type 字段
    if (k === 'fee' && v && typeof v === 'object') {
      if ('type' in v) { v.type = 'vip'; patchCount++; }
      walk(v, depth + 1);
      continue;
    }

    var mapped = mapValue(k, v);
    if (mapped !== undefined && mapped !== null && (v === null || typeof v !== 'object')) {
      if (String(v) !== String(mapped)) {
        node[k] = mapped;
        patchCount++;
      }
      continue;
    }
    if (v && typeof v === 'object') node[k] = walk(v, depth + 1);
  }
  return node;
}

(function main() {
  var body = null;
  try { body = JSON.parse($response.body); } catch (e) { $done({}); return; }
  if (!body || typeof body !== 'object') { $done({}); return; }
  if (body.code !== undefined && body.code !== 0) { $done({}); return; }

  patchCount = 0;
  var patched = walk(body, 0);

  var _url = ($request.url || '').replace(/^https?:\/\/[^/]+/, '').slice(0, 70);
  if (patchCount > 0) {
    console.log(TAG + ' patched ' + patchCount + ' @ ' + _url);
    $done({ body: JSON.stringify(patched) });
  } else {
    $done({});
  }
})();
