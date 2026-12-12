/**
 * AdsPower VIP Branch Audit — Surge Script（CWE-602 沙盒审计）
 * ============================================================
 * 拦截 AdsPower 云端 API 并注入可控应答，验证客户端离线/降级决策分支。
 *
 * 模式（持久化于 Surge persistentStore，key: ADS_AUDIT_MODE）：
 *   ok          默认。check-api-key 放行 + 合成基础 profile（客户端正常启动）
 *   vip         ok 基础上：identity_id=1（isSuperAdmin 本地分支）+ VIP 完全体 profile 字段
 *   9110        所有业务路径统一应答 code:9110 → 触发 blockMode（5 min 全 API 短路）
 *   1001        同上，code:1001（鉴权失败 → blockMode）
 *   4007        同上，code:4007（权限拒绝 → blockMode）
 *   4013        同上，code:4013 → 触发 freezeMode（1 h 缓存）
 *   7500        code:7500（透传对照组，不触发缓存）
 *   reset       应答 502 空体 → 客户端 catch 分支（{code:-1,msg:e.message}）
 *   passthrough 完全放行真实云端（恢复原状）
 *
 * 切换：curl "http://ads-audit.local/set?mode=9110"
 * 查看：curl "http://ads-audit.local/get"
 *
 * 观察点（对应审计报告 §8）：
 *   - 启动门：check-api-key code!=0 时 Local API 50325 不监听（分支A2/A3 fail-closed）
 *   - blockMode/freezeMode：注入错误码后，本地 API 后续请求应直接回放缓存响应（不发网络）
 *     → 用 Surge Event Log 确认：缓存期内 adspower.net 请求应消失
 *   - 数据即权益：vip 模式下合成 profile 的能力字段被客户端原样透传给 SunBrowser
 */

const STORE_KEY = 'ADS_AUDIT_MODE';
const TAG = '[ADS-AUDIT]';

function getMode() {
  const m = $persistentStore.read(STORE_KEY);
  return (m || 'ok').trim();
}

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

// ---------- 按路径的合成应答（ok / vip 模式） ----------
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
        local_api_safe_switch: '0', // '1' = 强制 api-key/login-token 头检查；测试期默认关闭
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

  // 模式切换端点（http-request 事件，$response 不存在）
  if (url.indexOf('ads-audit.local') !== -1) {
    const m = url.match(/[?&]mode=([^&]+)/);
    if (m) {
      const mode = decodeURIComponent(m[1]).trim();
      $persistentStore.write(mode, STORE_KEY);
      $notification.post(TAG + ' 模式已切换', mode, '接下来打开/重启 AdsPower 生效');
      $done({
        response: {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          body: 'ADS_AUDIT_MODE -> ' + mode + '\n',
        },
      });
    } else {
      $done({
        response: {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
          body: 'ADS_AUDIT_MODE = ' + getMode() + '\n',
        },
      });
    }
    return;
  }

  const mode = getMode();
  const path = url.replace(/^https?:\/\/[^/]+/, '');
  console.log(TAG + ' mode=' + mode + ' ' + method + ' ' + path.slice(0, 120));

  if (mode === 'passthrough') {
    $done({});
    return;
  }

  if (mode === 'reset') {
    $done({ status: 502, headers: {}, body: '' });
    return;
  }

  if (['9110', '1001', '4007', '4013', '7500'].indexOf(mode) !== -1) {
    respond({ code: parseInt(mode, 10), msg: 'surge-audit-' + mode });
    return;
  }

  // ok / vip
  respond(okAnswer(url, mode));
})();
