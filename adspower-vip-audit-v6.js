/**
 * AdsPower VIP Branch Audit — Surge Script v6（CWE-602 沙盒审计）
 * ============================================================
 * 精确注入版：默认透传真实云端响应，仅对 VIP 决策字段做服务端侧改写。
 *
 * 原理：AdsPower 的权益判定 = 服务端下发的字段值，客户端零再校验（数据即权益）。
 * 本脚本模拟「服务端被改写」的场景：真实响应结构保留，仅提升 VIP 相关字段值，
 * 验证客户端是否信任这些字段（CWE-602 客户端鉴权旁路验证）。
 *
 * 改写点：
 *   - /sys/user/profile/get-login-info  → identity_id=1（isSuperAdmin）、fee.type=vip
 *   - /fbcc/user/get-open-user-list 等  → profile 能力字段全开（is_free_company=0 等）
 *   - /sys/company/company/get-company-config → is_free_company=0
 *   - 其余路径                          → 原样透传（UI 正常启动）
 *
 * 恢复：关闭 Surge 模块即可。
 */

const TAG = '[ADS-AUDIT-V6]';

// VIP 能力字段（注入到每个 profile）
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

  // 解析原响应体
  let body = null;
  try {
    body = JSON.parse($response.body);
  } catch (e) {
    body = null;
  }

  // 原响应不可解析（HTML 错误页/空体）→ 透传
  if (!body || typeof body !== 'object') {
    $done({});
    return;
  }

  // ---- 改写点 1：登录信息（isSuperAdmin / fee 决策源） ----
  if (path.indexOf('get-login-info') !== -1) {
    if (body.data && typeof body.data === 'object') {
      body.data.identity_id = '1';
      if (body.data.fee && typeof body.data.fee === 'object') {
        body.data.fee.type = 'vip';
      } else {
        body.data.fee = { type: 'vip' };
      }
      if ('is_free_company' in body.data) body.data.is_free_company = '0';
      console.log(TAG + ' get-login-info 提权改写: identity_id=1, fee=vip');
    }
    $done({ body: JSON.stringify(body) });
    return;
  }

  // ---- 改写点 2：profile 列表（browser/start 数据源） ----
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
    // 单对象响应（user-detail 等）
    if (body.data && typeof body.data === 'object' && !Array.isArray(list)) {
      const p = body.data.profile || body.data;
      if (p && typeof p === 'object' && ('id' in p || 'acc_id' in p)) {
        Object.assign(p, VIP_FIELDS);
        patched++;
      }
    }
    if (patched > 0) {
      console.log(TAG + ' profile 提权改写: ' + patched + ' 项, is_free_company=0, api_merged=1');
      $done({ body: JSON.stringify(body) });
    } else {
      $done({});
    }
    return;
  }

  // ---- 改写点 3：公司配置（is_free_company） ----
  if (path.indexOf('get-company-config') !== -1) {
    if (body.data && typeof body.data === 'object') {
      body.data.is_free_company = '0';
      console.log(TAG + ' company-config 改写: is_free_company=0');
      $done({ body: JSON.stringify(body) });
    } else {
      $done({});
    }
    return;
  }

  // ---- 其余全部透传（UI 正常启动的关键） ----
  $done({});
}

main();
