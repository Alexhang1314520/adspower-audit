/**
 * AdsPower VIP Branch Audit — Surge Script v7（CWE-602 沙盒审计）
 * ============================================================
 * 精确注入版 v7：默认透传真实云端，改写四个已实证的权益决策点。
 *
 * 已实证的决策链（IDA + 抓包取证）：
 *   1. /sys/admin/company/get-info（明文 JSON，无加密）
 *      - account_num / expired_account_num / all_user_num  → 环境数上限显示
 *      - package                                            → 套餐徽标
 *      - auth_list                                          → 功能授权
 *        ※ main.min.js: $.includes("FB_CLOUD_SYNC") || (同步字段全部置0)
 *        ※ → auth_list 直接决定 browser/start 时 profile 的能力字段
 *   2. /sys/user/profile/get-login-info(-v2)（v2 的业务数据在 data.d AES 加密串内，
 *      密钥经无认证 DH 协商 —— 本版仅改外层明文字段，加密层留待 v8）
 *   3. /fbcc/user/get-open-user-list 等 profile 源 → VIP 能力字段注入
 *
 * 恢复：关闭 Surge 模块即可。
 */

const TAG = '[ADS-AUDIT-V9-DETECT]';

// auth_list 授权扩展（已实证的常量 + bundle 提取）
const AUTH_GRANTS = [
  'FB_CLOUD_SYNC',                 // 数据同步（main.min.js 直接 includes 检查）
  'FB_CLOUD_PASSWORD_MANAGER',     // 密码管理
  'AI_AGENT', 'RPAV2_PERM', 'RPA_PROCESS',
  'WINDOWS_SYNC_OPERATE',
  'FB_CLOUD_FBCC_PROXY_MANAGE', 'FB_CLOUD_APPLICATION_CENTER', 'FB_CLOUD_USER',
  'FBCC_BATCH_MANAGE', 'ADMIN_USER_RECYCLE', 'ADMIN_MANAGE',
];

// profile 能力字段（VIP 完全体）
const VIP_FIELDS = {
  is_free_company: '0',
  api_merged: '1',
  tabAssistantExt: '1',
  tabAssistantFeatures: 'chromeWebstoreValidationHeaders',
  cdp_mask: '1',
  ban_dev_tools: '0',
  renderer_accessibility: '1',
  network_information_type: 'full',
  gyroscope: '1',
  tls_switch: '1',
  tls: '1',
  gpu_switch: '1',
  sync_localstorage_cache: '1',
  sync_indexeddb_cache: '1',
  sync_extension_cache: '1',
  sync_history: '1',
  sync_passkey: '1',
  translate_webpages: '1',
  browser_security_lock: '0',
  whitelist_open: '0',
  optimize_launch: '1',
};

function main() {
  const url = $request.url || '';
  const method = ($request.method || 'GET').toUpperCase();
  const path = url.replace(/^https?:\/\/[^/]+/, '');

  let body = null;
  try {
    body = JSON.parse($response.body);
  } catch (e) {
    body = null;
  }

  // 原响应不可解析 → 透传
  if (!body || typeof body !== 'object') {
    $done({});
    return;
  }

  // ---- 决策点 1：公司/套餐信息（明文，环境上限与授权列表） ----
  if (path.indexOf('company/get-info') !== -1 && body.data && typeof body.data === 'object') {
    const d = body.data;
    if ('account_num' in d) d.account_num = '999';
    if ('expired_account_num' in d) d.expired_account_num = '999';
    if ('all_user_num' in d) d.all_user_num = '999';
    if ('user_num' in d) d.user_num = '999';
    if ('package' in d) d.package = '200';
    if ('account_package_info' in d && d.account_package_info) {
      d.account_package_info.enough_num = '1';
      d.account_package_info.have_account_package = '1';
    }
    if ('temp_user_package_info' in d && d.temp_user_package_info) {
      d.temp_user_package_info.enough_num = '1';
      d.temp_user_package_info.have_account_package = '1';
    }
    if (Array.isArray(d.auth_list)) {
      d.auth_list = d.auth_list.concat(AUTH_GRANTS.filter(a => d.auth_list.indexOf(a) === -1));
    } else {
      d.auth_list = AUTH_GRANTS.slice();
    }
    console.log(TAG + ' company/get-info 改写: package=' + d.package + ', account_num=' + d.account_num + ', auth_list=' + d.auth_list.length + ' 项');
    $done({ body: JSON.stringify(body) });
    return;
  }

  // ---- 决策点 1b：钱包/套餐信息（get-wallet-info —— UI 徽标的另一个数据源） ----
  if (path.indexOf('get-wallet-info') !== -1) {
    if (body.data && typeof body.data === 'object') {
      const pi = body.data.product_info;
      if (pi && typeof pi === 'object') {
        if ('current_package' in pi) pi.current_package = '200';
        if ('current_account_num' in pi) pi.current_account_num = '999';
        if ('current_user_num' in pi) pi.current_user_num = '999';
        console.log(TAG + ' wallet-info 改写: current_package=' + pi.current_package);
        $done({ body: JSON.stringify(body) });
      } else {
        $done({});
      }
      return;
    }
    $done({});
    return;
  }

  // ---- 探针：get-login-info-v2 的 data.d 置空（验证 UI 徽标数据源） ----
  if (path.indexOf('get-login-info-v2') !== -1) {
    if (body.data && typeof body.data === 'object') {
      delete body.data.d;                       // 客户端拦截器无 d 即不解密
      body.data.identity_id = '1';
      body.data.fee = { type: 'vip' };
      console.log(TAG + ' v2 探针: data.d 已置空（徽标数据源判定实验）');
    }
    $done({ body: JSON.stringify(body) });
    return;
  }

  // ---- 决策点 2：登录信息（外层明文字段；v2 的 data.d 加密层保持原样） ----
  if (path.indexOf('get-login-info') !== -1) {
    if (body.data && typeof body.data === 'object') {
      body.data.identity_id = '1';
      if (body.data.fee && typeof body.data.fee === 'object') {
        body.data.fee.type = 'vip';
      } else if (!('d' in body.data)) {
        body.data.fee = { type: 'vip' };
      }
      if ('is_free_company' in body.data) body.data.is_free_company = '0';
      console.log(TAG + ' get-login-info 外层改写（含 d 加密串时仅叠加字段）');
    }
    $done({ body: JSON.stringify(body) });
    return;
  }

  // ---- 决策点 3：profile 列表/详情 ----
  if (
    path.indexOf('open-user-list') !== -1 ||
    path.indexOf('get-user-list') !== -1 ||
    path.indexOf('user-detail') !== -1
  ) {
    let patched = 0;
    const list = body.data && body.data.list;
    if (Array.isArray(list)) {
      for (const item of list) {
        const p = item && (item.profile || item);
        if (p && typeof p === 'object') {
          Object.assign(p, VIP_FIELDS);
          patched++;
        }
      }
    }
    if (body.data && typeof body.data === 'object' && !Array.isArray(list)) {
      const p = body.data.profile || body.data;
      if (p && typeof p === 'object' && ('id' in p || 'acc_id' in p)) {
        Object.assign(p, VIP_FIELDS);
        patched++;
      }
    }
    if (patched > 0) {
      console.log(TAG + ' profile 提权: ' + patched + ' 项');
      $done({ body: JSON.stringify(body) });
    } else {
      $done({});
    }
    return;
  }

  // ---- 决策点 4：公司配置 ----
  if (path.indexOf('get-company-config') !== -1) {
    if (body.data && typeof body.data === 'object') {
      body.data.is_free_company = '0';
      console.log(TAG + ' company-config 改写');
      $done({ body: JSON.stringify(body) });
    } else {
      $done({});
    }
    return;
  }

  // ---- 其余全部透传 ----
  $done({});
}

main();
