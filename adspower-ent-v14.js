/**
 * AdsPower 权益全字段改写 — Surge Script v14（CWE-602 沙盒审计）
 * ============================================================
 * 基于 v8 已验证的扁平结构（无递归/无闭包），扩展覆盖全部权益接口与字段。
 *
 * 改写目标：
 *   get-info / wallet-info      → package/account_num/auth_list/product_info
 *   get-login-info(-v2)         → identity_id/fee/is_free_company（外层明文字段）
 *   open-user-list/get-user-list→ profile 能力字段
 *   get-company-config          → is_free_company
 *   get-process-list (RPA)      → template_subscription_status.status = "2"
 *   任意响应含 auth_list       → 补全授权项
 *
 * 恢复：关闭 Surge 模块。
 */

const TAG = '[ENT-V14]';

const AUTH_GRANTS = ['FB_CLOUD_SYNC','FB_CLOUD_PASSWORD_MANAGER','AI_AGENT','RPAV2_PERM','RPA_PROCESS',
  'WINDOWS_SYNC_OPERATE','FB_CLOUD_FBCC_PROXY_MANAGE','FB_CLOUD_APPLICATION_CENTER','FB_CLOUD_USER',
  'FBCC_BATCH_MANAGE','ADMIN_USER_RECYCLE','ADMIN_MANAGE','LOCAL_API','TEAM_MANAGE'];

const VIP_FIELDS = {
  is_free_company: '0', api_merged: '1', tabAssistantExt: '1',
  tabAssistantFeatures: 'chromeWebstoreValidationHeaders', cdp_mask: '1', ban_dev_tools: '0',
  renderer_accessibility: '1', network_information_type: 'full', gyroscope: '1',
  tls_switch: '1', tls: '1', gpu_switch: '1', sync_localstorage_cache: '1',
  sync_indexeddb_cache: '1', sync_extension_cache: '1', sync_history: '1', sync_passkey: '1',
  translate_webpages: '1', browser_security_lock: '0', whitelist_open: '0', optimize_launch: '1',
};

function grantAuth(d) {
  if (!d) return;
  if (Object.prototype.toString.call(d.auth_list) === '[object Array]') {
    for (var i = 0; i < AUTH_GRANTS.length; i++) {
      var found = false;
      for (var j = 0; j < d.auth_list.length; j++) {
        if (d.auth_list[j] === AUTH_GRANTS[i]) { found = true; break; }
      }
      if (!found) d.auth_list.push(AUTH_GRANTS[i]);
    }
  }
}

function patchData(d) {
  if (!d || typeof d !== 'object') return 0;
  var n = 0;

  if ('package' in d && String(d.package) !== '200') { d.package = '200'; n++; }
  if ('account_num' in d && String(d.account_num) !== '999') { d.account_num = '999'; n++; }
  if ('expired_account_num' in d) { d.expired_account_num = '999'; n++; }
  if ('all_user_num' in d) { d.all_user_num = '999'; n++; }
  if ('user_num' in d) { d.user_num = '999'; n++; }
  if ('is_free_company' in d) { d.is_free_company = '0'; n++; }
  if ('identity_id' in d) { d.identity_id = '1'; n++; }

  if (d.fee && typeof d.fee === 'object') {
    if ('type' in d.fee) d.fee.type = 'vip';
    else d.fee.type = 'vip';
    n++;
  }

  if (d.product_info && typeof d.product_info === 'object') {
    if ('current_package' in d.product_info) { d.product_info.current_package = '200'; n++; }
    if ('current_account_num' in d.product_info) d.product_info.current_account_num = '999';
    if ('current_user_num' in d.product_info) d.product_info.current_user_num = '999';
  }

  if (Object.prototype.toString.call(d.auth_list) !== '[object Array]') { d.auth_list = AUTH_GRANTS.slice(); n++; }
  else { grantAuth(d); n++; }

  // 配额包信息（客户端本地预判的数据源）
  var pkgs = ['account_package_info','temp_user_package_info','expired_account_package_info','lifelong_user_package_info'];
  for (var pi = 0; pi < pkgs.length; pi++) {
    var pk = d[pkgs[pi]];
    if (pk && typeof pk === 'object') {
      if ('package_num' in pk) { pk.package_num = '999'; n++; }
      if ('max_package_num' in pk) { pk.max_package_num = '999'; n++; }
      if ('enough_num' in pk) pk.enough_num = '1';
      if ('enough_time' in pk) pk.enough_time = '1';
      if ('have_account_package' in pk) pk.have_account_package = '1';
      if ('is_max_package_num' in pk) pk.is_max_package_num = '0';
      if ('prompt_expired' in pk) pk.prompt_expired = '0';
      if ('buy_auth' in pk) pk.buy_auth = '1';
    }
  }
  return n;
}

function main() {
  var url = $request.url || '';
  var path = url.replace(/^https?:\/\/[^/]+/, '');

  var body = null;
  try { body = JSON.parse($response.body); } catch (e) { body = null; }
  if (!body || typeof body !== 'object') { $done({}); return; }

  var patched = 0;

  // 0) 配额实时统计（get-usage-stats-real-time）：data 为数组
  if (Object.prototype.toString.call(body.data) === '[object Array]') {
    for (var qi = 0; qi < body.data.length; qi++) {
      var q = body.data[qi];
      if (q && typeof q === 'object') {
        if ('total' in q) { q.total = '999'; patched++; }
        if ('used' in q && +q.used > 0) { q.used = '0'; patched++; }
        if ('used_num' in q) { q.used_num = '0'; patched++; }
        if ('max_num' in q) { q.max_num = '999'; patched++; }
        if ('limit' in q) { q.limit = '999'; patched++; }
      }
    }
    if (patched > 0) {
      console.log(TAG + ' quota-array patched=' + patched + ' ' + path.slice(0, 50));
      $done({ body: JSON.stringify(body) });
      return;
    }
  }

  // 1) 顶层 data 对象
  if (body.data && typeof body.data === 'object') {
    patched += patchData(body.data);

    // profile 列表
    if (body.data.list && Object.prototype.toString.call(body.data.list) === '[object Array]') {
      for (var i = 0; i < body.data.list.length; i++) {
        var item = body.data.list[i];
        if (!item || typeof item !== 'object') continue;
        var p = item.profile || item;
        for (var f in VIP_FIELDS) { p[f] = VIP_FIELDS[f]; }
        patched++;
        // RPA 模板订阅
        if (item.template_subscription_status && typeof item.template_subscription_status === 'object') {
          item.template_subscription_status.status = '2';
          item.template_subscription_status.expired = '0';
          if (!item.template_subscription_status.trial_end_time ||
              +item.template_subscription_status.trial_end_time <= 0) {
            item.template_subscription_status.trial_end_time = '1799999999';
          }
          patched++;
        }
      }
    }

    // 单 profile 响应
    if (body.data.profile && typeof body.data.profile === 'object') {
      for (var g in VIP_FIELDS) { body.data.profile[g] = VIP_FIELDS[g]; }
      patched++;
    }

    // RPA 顶层模板状态
    if (body.data.template_subscription_status && typeof body.data.template_subscription_status === 'object') {
      body.data.template_subscription_status.status = '2';
      body.data.template_subscription_status.expired = '0';
      patched++;
    }
  }

  if (patched > 0) {
    console.log(TAG + ' patched=' + patched + ' ' + path.slice(0, 55));
    $done({ body: JSON.stringify(body) });
  } else {
    $done({});
  }
}

main();
