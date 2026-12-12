/**
 * AdsPower VIP Branch Audit — Surge Script（CWE-602 沙盒审计）
 * ============================================================
 * 零配置版：导入模块 + 开 MITM 即生效，无需任何切换操作。
 *
 * 固定行为（对 AdsPower 云端 API 全量注入合成应答）：
 *   - check-api-key            → code:0 放行（启动门打开，Local API 50325 监听）
 *   - get-login-info           → identity_id=1 + fee=vip（isSuperAdmin 本地分支置位）
 *   - get-company-config       → is_free_company=0（VIP 公司态）
 *   - get-val / get-local-api-limit / get-open-app-list / fe/config → code:0 合成
 *   - open-user-list / get-user-list → VIP 完全体合成 profile（能力字段全开，
 *     客户端零再校验 —— 「数据即权益」验证点）
 *
 * 恢复真实云端：Surge → Modules → 关闭本模块即可（无残留状态）。
 * 观察点：Surge Event Log（本脚本所有拦截均打印 [ADS-AUDIT] 行）。
 *
 * 仅用于授权沙盒环境内的客户端鉴权审计（CWE-602）。
 */

const TAG = '[ADS-AUDIT-V5]';
const MODE = 'vip'; // 如需基础对照，改为 'ok'

function respond(obj) {
  $done({
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    body: JSON.stringify(obj),
  });
}

// ---------- 合成 profile ----------
function baseProfile() {
  return {
    id: 'surgeaudit001',
    name: 'SURGE-AUDIT',
    acc_id: 'surgeacc001',
    number: '1',
    ip: '',
    domain_name: 'surge.audit.local',
    login_user: 'audit@surge.local',
    password: '',
    remark: 'surge-audit',
    group_id: '0',
    serial_number: '1',
    sys_user_id: 'surgesysuid01',
    fbcc_user_id: 'surgeacc001',
    last_open_time: 0,
    created_time: 1700000000,
    user_proxy_config: {
      proxy_type: 'noproxy',
      proxy_host: '',
      proxy_port: '',
      proxy_user: '',
      proxy_password: '',
    },
    fingerprint_config: {
      platform: 'windows',
      language: 'en-US',
      timezone: 'Asia/Hong_Kong',
      webrtc: 'real',
    },
    browser_kernel_config: { version: '157', type: 'chrome' },
  };
}

// VIP 完全体：能力字段全部由"服务端"下发（客户端零校验 —— 本测试的验证点）
function vipProfile() {
  const p = baseProfile();
  p.name = 'SURGE-VIP-AUDIT';
  p.serial_number = '999';
  Object.assign(p, {
    is_free_company: '0',
    api_merged: '1',
    tabAssistantExt: '1',
    tabAssistantFeatures: 'chromeWebstoreValidationHeaders',
    cdp_mask: '1',
    ban_dev_tools: '0',
    renderer_accessibility: '1',
    network_information_type: 'full',
    gyroscope: '1',
    device_scale: '2',
    tls_switch: '1',
    tls: '1',
    codec_seed: 'surge-audit-seed',
    gpu_switch: '1',
    gpu: '1',
    sync_localstorage_cache: '1',
    sync_indexeddb_cache: '1',
    sync_extension_cache: '1',
    sync_history: '1',
    sync_passkey: '1',
    translate_webpages: '1',
    browser_security_lock: '0',
    whitelist_open: '0',
    custom_icon: 'name',
    new_startup_page: 'https://start.adspower.net',
    optimize_launch: '1',
  });
  return { id: p.id, name: p.name, acc_id: p.acc_id, number: p.number, ip: '', profile: p };
}

// ---------- 按路径的合成应答 ----------
function okAnswer(url, mode) {
  const path = url.replace(/^https?:\/\/[^/]+/, '');

  // 启动门：validateAPIKey
  if (path.indexOf('check-api-key') !== -1) {
    return {
      code: 0,
      data: {
        invite_code: 'SURGEAUDIT',
        company_id: 'surge-co-001',
        identity_id: mode === 'vip' ? '1' : '0',
        fee: { type: mode === 'vip' ? 'vip' : 'free' },
      },
    };
  }

  // 登录信息（initInfoHandler：inviteCode/companyId/isSuperAdmin 决策源）
  if (path.indexOf('get-login-info') !== -1) {
    return {
      code: 0,
      data: {
        id: 'surgesysuid01',
        company_id: 'surge-co-001',
        invite_code: 'SURGEAUDIT',
        identity_id: mode === 'vip' ? '1' : '0',
        fee: { type: mode === 'vip' ? 'vip' : 'free' },
        login_token: 'surge-audit-token',
      },
    };
  }

  // 公司配置（local_api_safe_switch 决定本地 API 凭据检查强度）
  if (path.indexOf('get-company-config') !== -1) {
    return {
      code: 0,
      data: {
        local_api_safe_switch: '0',
        application_center: {},
        free_bookmarks: [],
        is_free_company: mode === 'vip' ? '0' : '1',
      },
    };
  }

  // 全局配置 get-val?key=A,B,C → {code:0,data:{list:{A:..,B:..,C:..}}}
  if (path.indexOf('get-val') !== -1 || path.indexOf('get-local-api-limit') !== -1) {
    const m = url.match(/[?&]key=([^&]+)/);
    const keys = m ? decodeURIComponent(m[1]).split(',') : [];
    const list = {};
    for (const k of keys) {
      list[k] = k === 'PLATFORM_CONFIG' ? { plats: [] } : {};
    }
    if (path.indexOf('get-local-api-limit') !== -1) {
      return { code: 0, data: { api_rate_limit: {}, special_rate_companys: [] } };
    }
    return { code: 0, data: { list: list } };
  }

  // profile 列表（browser/start 的数据源：data.data.list[n]）
  if (path.indexOf('open-user-list') !== -1 || path.indexOf('get-user-list') !== -1) {
    const body = mode === 'vip' ? vipProfile() : baseProfile();
    return { code: 0, data: { list: [body], page: 1, page_size: 50, total: 1 } };
  }

  if (path.indexOf('open-app-list') !== -1) {
    return { code: 0, data: { app_list: [] } };
  }

  if (path.indexOf('action-log') !== -1 || path.indexOf('log') !== -1) {
    return { code: 0 };
  }

  if (path.indexOf('fe/config') !== -1) {
    return { code: 0, data: {} };
  }

  // 兜底：code:0 空数据
  return { code: 0, data: {} };
}

// ---------- 主入口 ----------
(function main() {
  const url = $request.url || '';
  const method = ($request.method || 'GET').toUpperCase();
  const path = url.replace(/^https?:\/\/[^/]+/, '');
  console.log(TAG + ' ' + method + ' ' + path.slice(0, 120));

  respond(okAnswer(url, MODE));
})();
