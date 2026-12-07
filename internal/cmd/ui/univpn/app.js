// UniVPN Client Frontend Controller
//
// 这套界面只服务 UniVPN 后端（/api/univpn/*）。V5VPN / aTrust 各有
// 独立前端，三边不共享 api 层、不共享页面结构，也不在运行时按协议
// 隐藏控件——UniVPN 没有的能力这里根本没有对应的 DOM。
//
// 与 atrust 前端的关键差异：登录的应答可能是「挑战」而不是终态——
// status === 'SMSPending' 切到验码表单，'PasswordExpired' 切到改密
// 表单。挑战会话保存在 UniVPNService 里，页面刷新（loadAppConfig
// 重新拉状态）也能把用户放回对应的挑战视图。
(function() {
  // Application State
  let config = null;
  let currentGateway = null;
  let isConnected = false;
  let logPollTimer = null;
  // 当前登录卡里展示的区块：'login' | 'sms' | 'password'
  let loginStage = 'login';

  // ==================== 协议过滤 ====================
  //
  // 只认 protocol === 'univpn' 的网关。与后端相反：后端把空串当作
  // V5VPN，所以这里绝不能"非 univpn 即本协议"，否则老配置里的
  // V5VPN 网关会出现在 UniVPN 界面并打到 UniVPN 端点（后端会 409）。
  function isUniVPNGateway(gw) {
    return !!(gw && gw.protocol === 'univpn');
  }

  // DOM Elements - Views
  const viewLogin = document.getElementById('view-login');
  const viewConnected = document.getElementById('view-connected');
  const loginAlert = document.getElementById('login-alert');

  // DOM Elements - Login View
  const loginForm = document.getElementById('login-form');
  const gatewaySelect = document.getElementById('gateway-select');
  const openSettingsBtn = document.getElementById('open-settings-btn');
  const gwIpPort = document.getElementById('gw-ip-port');
  const usernameInput = document.getElementById('username-input');
  const passwordInput = document.getElementById('password-input');
  const togglePwdBtn = document.getElementById('toggle-pwd-btn');
  const rememberPwdCheckbox = document.getElementById('remember-pwd-checkbox');
  const autoLoginCheckbox = document.getElementById('auto-login-checkbox');
  const connectBtn = document.getElementById('connect-btn');
  const connectBtnText = document.getElementById('connect-btn-text');
  const connectSpinner = connectBtn.querySelector('.btn-spinner');

  // DOM Elements - SMS Challenge Form
  const smsForm = document.getElementById('sms-form');
  const smsCodeInput = document.getElementById('sms-code-input');
  const smsSubmitBtn = document.getElementById('sms-submit-btn');
  const smsSubmitBtnText = document.getElementById('sms-submit-btn-text');
  const smsSpinner = smsSubmitBtn.querySelector('.btn-spinner');
  const smsCancelBtn = document.getElementById('sms-cancel-btn');

  // DOM Elements - Password Change Form
  const pwdForm = document.getElementById('pwd-form');
  const pwdOldInput = document.getElementById('pwd-old-input');
  const pwdNewInput = document.getElementById('pwd-new-input');
  const pwdConfirmInput = document.getElementById('pwd-confirm-input');
  const pwdSubmitBtn = document.getElementById('pwd-submit-btn');
  const pwdSubmitBtnText = document.getElementById('pwd-submit-btn-text');
  const pwdSpinner = pwdSubmitBtn.querySelector('.btn-spinner');
  const pwdCancelBtn = document.getElementById('pwd-cancel-btn');

  // DOM Elements - Connected View
  const connectedGwName = document.getElementById('connected-gw-name');
  const sessionUserVal = document.getElementById('session-user-val');
  const sessionIpVal = document.getElementById('session-ip-val');
  const sessionIdVal = document.getElementById('session-id-val');
  const disconnectBtn = document.getElementById('disconnect-btn');
  const toggleLogsBtn = document.getElementById('toggle-logs-btn');
  const logsPanel = document.getElementById('logs-panel');
  const closeLogsBtn = document.getElementById('close-logs-btn');
  const clearLogsBtn = document.getElementById('clear-logs-btn');
  const logConsole = document.getElementById('log-console');

  // DOM Elements - Settings Modal
  const settingsModal = document.getElementById('settings-modal');
  const closeModalBtn = document.getElementById('close-modal-btn');
  const modalDoneBtn = document.getElementById('modal-done-btn');
  const gatewaysTbody = document.getElementById('gateways-tbody');
  const addGwBtn = document.getElementById('add-gw-btn');

  // Backend Bridge API
  //
  // 只打 UniVPN 的端点。几个「共用」端点是有意为之：
  //   /api/config、/api/gateways  —— 网关表只有一份（setting.xml）
  //   /api/logs                   —— 日志宿主是各后端共用的 VPNService
  //   /api/window-size、/api/open-url、/api/check-updates —— 与协议无关
  const api = {
    async getConfig() {
      if (window.VPNService && window.VPNService.getConfig) {
        return await window.VPNService.getConfig();
      }
      const res = await fetch('/api/config');
      return await res.json();
    },
    async setTheme(theme) {
      if (window.VPNService && window.VPNService.setTheme) {
        return await window.VPNService.setTheme(theme);
      }
      const res = await fetch('/api/theme', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ theme })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || '主题切换失败');
      return data;
    },
    // UniVPN 的认证链是单个表单往返（login.html），但短信挑战会再
    // 追加一轮；40s 超时与 atrust 对齐，覆盖冷启动网关。
    async login(gwId, username, password, remember, auto) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 40000);

      try {
        const res = await fetch('/api/univpn/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ gwId, username, password, remember, auto }),
          signal: controller.signal
        });
        clearTimeout(timeoutId);
        const data = await res.json();
        if (!res.ok) {
          const error = new Error(data.error || 'UniVPN 登录失败');
          error.code = data.code || '';
          throw error;
        }
        return data;
      } catch (err) {
        clearTimeout(timeoutId);
        if (err.name === 'AbortError') {
          throw new Error('UniVPN 网关响应超时(40s)，请检查网络与网关地址');
        }
        throw err;
      }
    },
    async smsLogin(code) {
      const res = await fetch('/api/univpn/sms-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code })
      });
      const data = await res.json();
      if (!res.ok) {
        const error = new Error(data.error || '验证码提交失败');
        error.code = data.code || '';
        throw error;
      }
      return data;
    },
    async changePassword(oldPassword, newPassword) {
      const res = await fetch('/api/univpn/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ oldPassword, newPassword })
      });
      const data = await res.json();
      if (!res.ok) {
        const error = new Error(data.error || '修改密码失败');
        error.code = data.code || '';
        throw error;
      }
      return data;
    },
    async logout() {
      if (window.UniVPNService && window.UniVPNService.logout) {
        return await window.UniVPNService.logout();
      }
      const res = await fetch('/api/univpn/logout', { method: 'POST' });
      return await res.json();
    },
    async getStatus() {
      if (window.UniVPNService && window.UniVPNService.getStatus) {
        return await window.UniVPNService.getStatus();
      }
      const res = await fetch('/api/univpn/status');
      return await res.json();
    },
    async getLogs() {
      if (window.VPNService && window.VPNService.getLogs) {
        return await window.VPNService.getLogs();
      }
      const res = await fetch('/api/logs');
      return await res.json();
    },
    async clearLogs() {
      if (window.VPNService && window.VPNService.clearLogs) {
        return await window.VPNService.clearLogs();
      }
      await fetch('/api/logs', { method: 'DELETE' });
    },
    async saveGateway(gw) {
      if (window.VPNService && window.VPNService.saveGateway) {
        return await window.VPNService.saveGateway(gw);
      }
      const res = await fetch('/api/gateways', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(gw)
      });
      return await res.json();
    },
    async deleteGateway(id) {
      if (window.VPNService && window.VPNService.deleteGateway) {
        return await window.VPNService.deleteGateway(id);
      }
      const res = await fetch(`/api/gateways/${encodeURIComponent(id)}`, { method: 'DELETE' });
      return await res.json();
    },
    async openURL(url) {
      if (window.VPNService && window.VPNService.openURL) {
        return await window.VPNService.openURL(url);
      }
      try {
        await fetch('/api/open-url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url })
        });
      } catch (e) {
        window.open(url, '_blank');
      }
    },
    async setWindowSize(mode) {
      try {
        await fetch('/api/window-size', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode })
        });
      } catch (_) {}
    },
    async checkUpdates() {
      if (window.VPNService && window.VPNService.checkForUpdates) {
        return await window.VPNService.checkForUpdates();
      }
      const res = await fetch('/api/check-updates', { method: 'POST' });
      return await res.json();
    }
  };

  // ==================== 登录区块切换 ====================
  //
  // 挑战视图是登录卡的"下一页"，不是弹窗：三个表单互斥展示，
  // pendingAction 决定刷新后回到哪一页。
  function setLoginStage(stage) {
    loginStage = stage;
    loginForm.style.display = stage === 'login' ? '' : 'none';
    smsForm.style.display = stage === 'sms' ? '' : 'none';
    pwdForm.style.display = stage === 'password' ? '' : 'none';
    hideLoginAlert();
  }

  // Password visibility toggle
  togglePwdBtn.addEventListener('click', () => {
    if (passwordInput.type === 'password') {
      passwordInput.type = 'text';
      togglePwdBtn.textContent = '🔒';
    } else {
      passwordInput.type = 'password';
      togglePwdBtn.textContent = '👁';
    }
  });

  // Theme: localStorage is only a first-paint cache; setting.xml is the
  // source of truth and is reconciled in loadAppConfig().
  const THEME_KEY = 'v5vpn-rea-theme';
  function applyTheme(theme) {
    const normalized = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', normalized);
    try { localStorage.setItem(THEME_KEY, normalized); } catch (_) {}
  }

  document.querySelectorAll('.js-theme-toggle').forEach(btn => {
    btn.addEventListener('click', async () => {
      const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try {
        await api.setTheme(next);
      } catch (err) {
        applyTheme(next === 'light' ? 'dark' : 'light');
        console.error('Failed to save theme:', err);
      }
    });
  });

  // External links (GitHub footer etc.): open in system browser, not WebView
  document.querySelectorAll('.js-open-external').forEach(a => {
    a.addEventListener('click', (e) => {
      e.preventDefault();
      const url = a.dataset.url || a.href;
      if (url) api.openURL(url);
    });
  });

  // Footer update buttons: trigger the update check with clear UI feedback
  document.querySelectorAll('.js-check-updates').forEach(btn => {
    btn.addEventListener('click', async () => {
      const original = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = '⏳ 正在检查…';
      try {
        const res = await api.checkUpdates();
        if (res && res.error) {
          btn.innerHTML = '❌ 检查失败';
          alert('检查更新失败：\n' + res.error + '\n\n您可以手动前往 GitHub Releases 页面查看。');
        } else if (res && res.hasUpdate) {
          btn.innerHTML = '🎉 发现新版 ' + res.latestVersion;
          const notes = res.releaseNotes ? ('\n\n更新说明：\n' + res.releaseNotes) : '';
          const msg = `发现新版本 ${res.latestVersion}（当前版本: ${res.currentVersion}）${notes}\n\n是否打开浏览器前往下载？`;
          if (confirm(msg)) {
            await api.openURL(res.releaseURL || 'https://github.com/hygkui/v5vpn-rea-client/releases');
          }
        } else if (res) {
          btn.innerHTML = '✔ 已是最新版 (' + res.currentVersion + ')';
        } else {
          btn.innerHTML = '✔ 已是最新版本';
        }
      } catch (e) {
        btn.innerHTML = '❌ 检查异常';
        alert('检查更新异常：' + (e.message || e));
      } finally {
        setTimeout(() => {
          btn.innerHTML = original;
          btn.disabled = false;
        }, 3000);
      }
    });
  });

  // Modal Controls
  openSettingsBtn.addEventListener('click', () => {
    renderGatewayManagerTable();
    settingsModal.style.display = 'flex';
    api.setWindowSize('settings');
  });

  function closeSettingsModal() {
    settingsModal.style.display = 'none';
    api.setWindowSize(isConnected ? 'connected' : 'login');
  }

  closeModalBtn.addEventListener('click', closeSettingsModal);
  modalDoneBtn.addEventListener('click', closeSettingsModal);
  settingsModal.addEventListener('click', (e) => {
    if (e.target === settingsModal) closeSettingsModal();
  });

  // Logs Panel Toggle
  toggleLogsBtn.addEventListener('click', () => {
    const isVisible = logsPanel.style.display !== 'none';
    logsPanel.style.display = isVisible ? 'none' : 'block';
    if (!isVisible) {
      logConsole.scrollTop = logConsole.scrollHeight;
    }
  });

  closeLogsBtn.addEventListener('click', () => {
    logsPanel.style.display = 'none';
  });

  clearLogsBtn.addEventListener('click', async () => {
    await api.clearLogs();
    logConsole.innerHTML = '';
  });

  // Gateway Selection & Population
  //
  // 只填充 UniVPN 网关：其它协议的网关在这一套界面里不出现，也选不中。
  function populateGateways(gateways, lastUsed) {
    gatewaySelect.innerHTML = '';
    const own = (gateways || []).filter(isUniVPNGateway);
    if (own.length === 0) {
      gatewaySelect.innerHTML = '<option value="">(暂无 UniVPN 网关配置，请在设置中添加)</option>';
      gwIpPort.textContent = '--';
      currentGateway = null;
      return;
    }

    own.forEach(gw => {
      const opt = document.createElement('option');
      opt.value = gw.id || gw.name;
      opt.textContent = `${gw.name} (${gw.ip}:${gw.port})`;
      if (gw.name === lastUsed || gw.id === lastUsed) {
        opt.selected = true;
      }
      gatewaySelect.appendChild(opt);
    });

    onGatewayChanged();
  }

  function onGatewayChanged() {
    const selectedVal = gatewaySelect.value;
    if (!config || !config.gateways) return;
    const own = config.gateways.filter(isUniVPNGateway);
    currentGateway = own.find(g => (g.id === selectedVal || g.name === selectedVal));
    if (!currentGateway && own.length > 0) {
      currentGateway = own[0];
    }

    if (currentGateway) {
      gwIpPort.textContent = `${currentGateway.ip}:${currentGateway.port}`;

      // Auto-fill remembered accounts
      if (currentGateway.savedAccounts && currentGateway.savedAccounts.length > 0) {
        const lastUser = currentGateway.lastUserName || currentGateway.savedAccounts[0].username;
        const acc = currentGateway.savedAccounts.find(a => a.username === lastUser) || currentGateway.savedAccounts[0];
        usernameInput.value = acc.username || '';
        passwordInput.value = acc.password || '';
        rememberPwdCheckbox.checked = acc.remember !== false;
        autoLoginCheckbox.checked = acc.auto === true;
      } else {
        usernameInput.value = '';
        passwordInput.value = '';
      }
    }
  }

  gatewaySelect.addEventListener('change', onGatewayChanged);

  // Reload gateway configuration and re-render without resetting active modal or window size
  async function reloadGatewaysData() {
    try {
      config = await api.getConfig();
      populateGateways(config.gateways, config.lastUseGateway);
      renderGatewayManagerTable();
    } catch (err) {
      console.error('Failed to reload gateways:', err);
    }
  }

  // Render Gateways Table in Settings Modal
  function renderGatewayManagerTable() {
    if (!config || !config.gateways) return;
    gatewaysTbody.innerHTML = '';
    const own = config.gateways.filter(isUniVPNGateway);
    if (own.length === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td colspan="5" class="empty-state" style="padding:24px; text-align:center; color:var(--text-dim);">暂无 UniVPN 网关配置，请在下方添加</td>`;
      gatewaysTbody.appendChild(tr);
      return;
    }
    own.forEach(gw => {
      const tr = document.createElement('tr');
      const users = (gw.savedAccounts || []).map(a => a.username).join(', ') || '-';
      const isSelected = currentGateway && (currentGateway.id === gw.id || currentGateway.name === gw.name);

      tr.className = isSelected ? 'gw-row is-selected-row' : 'gw-row';
      tr.innerHTML = `
        <td title="${escapeHtml(gw.name)}">
          <div class="gw-name-cell">
            <span class="gw-dot ${isSelected ? 'dot-active' : ''}"></span>
            <strong class="gw-name-text">${escapeHtml(gw.name)}</strong>
          </div>
        </td>
        <td class="gw-ip-cell" title="${escapeHtml(gw.ip)}:${gw.port}">
          <code class="gw-code">${escapeHtml(gw.ip)}:${gw.port}</code>
        </td>
        <td><span class="algo-pill proto-univpn">UniVPN</span></td>
        <td class="gw-users-cell" title="${escapeHtml(users)}">${escapeHtml(users)}</td>
        <td>
          <div class="action-btn-cell">
            ${isSelected
              ? '<span class="badge-current-gw">✓ 当前选中</span>'
              : `<button class="btn btn-select btn-sm select-gw-btn" data-id="${gw.id || gw.name}">切换</button>`}
            <button class="btn btn-delete btn-sm delete-gw-btn" data-id="${gw.id || gw.name}" title="删除此网关配置">删除</button>
          </div>
        </td>
      `;
      gatewaysTbody.appendChild(tr);
    });

    // Select Gateway
    gatewaysTbody.querySelectorAll('.select-gw-btn').forEach(b => {
      b.addEventListener('click', (e) => {
        const id = e.target.dataset.id;
        gatewaySelect.value = id;
        onGatewayChanged();
        closeSettingsModal();
      });
    });

    // Delete Gateway
    gatewaysTbody.querySelectorAll('.delete-gw-btn').forEach(b => {
      b.addEventListener('click', async (e) => {
        const id = e.target.dataset.id;
        if (confirm(`确定删除网关 ${id} 吗？`)) {
          await api.deleteGateway(id);
          await reloadGatewaysData();
        }
      });
    });
  }

  // Add Gateway
  //
  // 只加 UniVPN 网关：协议由所在界面决定，表单里没有协议下拉，
  // 也没有加密算法——UniVPN 的门户固定走 https 表单登录。
  addGwBtn.addEventListener('click', async () => {
    const name = document.getElementById('new-gw-name').value.trim();
    const ip = document.getElementById('new-gw-ip').value.trim();
    const port = parseInt(document.getElementById('new-gw-port').value, 10) || 443;

    if (!name || !ip) {
      alert('请填写网关名称和 IP 地址');
      return;
    }
    if (name.length > 20) {
      alert('网关名称过长，请控制在 20 个字符以内');
      return;
    }

    await api.saveGateway({ name, ip, port, protocol: 'univpn' });
    document.getElementById('new-gw-name').value = '';
    document.getElementById('new-gw-ip').value = '';
    await reloadGatewaysData();
  });

  // ==================== 登录流程 ====================
  //
  // 账密登录的应答有三种非错误形态：
  //   Connected      → 已连接视图
  //   SMSPending     → 验码表单（挑战会话在后端）
  //   PasswordExpired→ 改密表单（过期会话在后端）
  async function handleLogin() {
    const gwId = gatewaySelect.value;
    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    const remember = rememberPwdCheckbox.checked;
    const auto = autoLoginCheckbox.checked;

    if (!gwId || !username || !password) {
      showLoginAlert('请输入网关、用户名和登录密码', 'error');
      return;
    }

    hideLoginAlert();
    setConnectingState(true);

    try {
      const res = await api.login(gwId, username, password, remember, auto);
      handleLoginResult(res);
    } catch (err) {
      showLoginAlert(friendlyLoginError(err), 'error');
      setConnectingState(false);
    }
  }

  function handleLoginResult(res) {
    const status = res && res.status;
    if (status === 'SMSPending') {
      setLoginStage('sms');
      smsCodeInput.value = '';
      smsCodeInput.focus();
      setConnectingState(false);
      setSmsSubmitting(false);
      return;
    }
    if (status === 'PasswordExpired') {
      setLoginStage('password');
      pwdOldInput.value = passwordInput.value;
      pwdNewInput.value = '';
      pwdConfirmInput.value = '';
      pwdNewInput.focus();
      setConnectingState(false);
      setPwdSubmitting(false);
      return;
    }
    showConnectedView(res);
  }

  loginForm.addEventListener('submit', (e) => {
    e.preventDefault();
    handleLogin();
  });

  connectBtn.addEventListener('click', (e) => {
    e.preventDefault();
    handleLogin();
  });

  function setConnectingState(connecting) {
    if (connecting) {
      connectBtn.disabled = true;
      connectSpinner.style.display = 'inline-block';
      connectBtnText.textContent = '正在连接网关...';
    } else {
      connectBtn.disabled = false;
      connectSpinner.style.display = 'none';
      connectBtnText.textContent = '立即连接';
    }
  }

  // ---- 短信验码提交 ----
  async function handleSmsSubmit() {
    const code = smsCodeInput.value.trim();
    if (!code) {
      showLoginAlert('请输入短信动态验证码', 'error');
      return;
    }

    hideLoginAlert();
    setSmsSubmitting(true);

    try {
      const res = await api.smsLogin(code);
      showConnectedView(res);
    } catch (err) {
      // 验码错误（409 + sms_code_bad）保留挑战视图供重试；
      // 其它错误由后端清掉挂起态，这里退回账密登录页。
      showLoginAlert(friendlyLoginError(err), 'error');
      if (!(err && err.code === 'sms_code_bad')) {
        setLoginStage('login');
      }
      setSmsSubmitting(false);
    }
  }

  smsForm.addEventListener('submit', (e) => {
    e.preventDefault();
    handleSmsSubmit();
  });

  smsSubmitBtn.addEventListener('click', (e) => {
    e.preventDefault();
    handleSmsSubmit();
  });

  smsCancelBtn.addEventListener('click', async () => {
    // 放弃挑战 = 放弃网关侧会话，走正式登出清理。
    try {
      await api.logout();
    } catch (_) {}
    setLoginStage('login');
  });

  function setSmsSubmitting(submitting) {
    if (submitting) {
      smsSubmitBtn.disabled = true;
      smsSpinner.style.display = 'inline-block';
      smsSubmitBtnText.textContent = '正在验证...';
    } else {
      smsSubmitBtn.disabled = false;
      smsSpinner.style.display = 'none';
      smsSubmitBtnText.textContent = '提交验证码';
    }
  }

  // ---- 改密提交 ----
  async function handlePwdSubmit() {
    const oldPwd = pwdOldInput.value;
    const newPwd = pwdNewInput.value;
    const confirmPwd = pwdConfirmInput.value;

    if (!oldPwd || !newPwd) {
      showLoginAlert('请填写当前密码与新密码', 'error');
      return;
    }
    if (newPwd !== confirmPwd) {
      showLoginAlert('两次输入的新密码不一致', 'error');
      return;
    }
    if (newPwd.length < 6 || newPwd.length > 20) {
      showLoginAlert('新密码长度需在 6–20 位之间', 'error');
      return;
    }
    if (newPwd === usernameInput.value.trim()) {
      showLoginAlert('新密码不能与用户名相同', 'error');
      return;
    }

    hideLoginAlert();
    setPwdSubmitting(true);

    try {
      // 成功的应答与登录成功同形（后端已自动用新口令重登）。
      const res = await api.changePassword(oldPwd, newPwd);
      showConnectedView(res);
    } catch (err) {
      showLoginAlert(friendlyLoginError(err), 'error');
      setPwdSubmitting(false);
    }
  }

  pwdForm.addEventListener('submit', (e) => {
    e.preventDefault();
    handlePwdSubmit();
  });

  pwdSubmitBtn.addEventListener('click', (e) => {
    e.preventDefault();
    handlePwdSubmit();
  });

  pwdCancelBtn.addEventListener('click', async () => {
    try {
      await api.logout();
    } catch (_) {}
    setLoginStage('login');
  });

  function setPwdSubmitting(submitting) {
    if (submitting) {
      pwdSubmitBtn.disabled = true;
      pwdSpinner.style.display = 'inline-block';
      pwdSubmitBtnText.textContent = '正在修改密码...';
    } else {
      pwdSubmitBtn.disabled = false;
      pwdSpinner.style.display = 'none';
      pwdSubmitBtnText.textContent = '修改密码并登录';
    }
  }

  // friendlyLoginError 只映射 UniVPN 后端会给出的码。
  function friendlyLoginError(err) {
    if (!err) return '未知错误';
    switch (err.code) {
      case 'wrong_backend':
      case 'not_univpn_gateway':
        return '该网关不是 UniVPN 网关，请到对应协议的界面登录。';
      case 'sms_code_bad':
        return '动态验证码错误，请核对后重试。';
      case 'bad_password':
        return '用户名或密码错误。';
      case 'user_locked':
        return '认证失败次数过多，账号可能已被锁定，请稍后重试或联系管理员。';
      case 'user_over_top':
        return '该用户的连接数已达上限，请稍后重试。';
      default:
        return err.message || '未知错误';
    }
  }

  function showLoginAlert(msg, type) {
    loginAlert.textContent = msg;
    loginAlert.className = `alert-box alert-${type}`;
    loginAlert.style.display = 'block';
  }

  function hideLoginAlert() {
    loginAlert.style.display = 'none';
  }

  // Switch to Connected View
  function showConnectedView(info) {
    isConnected = true;
    setLoginStage('login');
    viewLogin.style.display = 'none';
    viewConnected.style.display = 'flex';
    api.setWindowSize('connected');

    if (currentGateway) {
      connectedGwName.textContent = `${currentGateway.name} (${currentGateway.ip}:${currentGateway.port})`;
    }
    sessionUserVal.textContent = (info && info.username) || usernameInput.value.trim() || '-';
    if (info) {
      sessionIdVal.textContent = info.sessionId || '-';
      sessionIpVal.textContent = (currentGateway ? `${currentGateway.ip}:${currentGateway.port}` : '-');
    }
    startStatusPolling();
  }

  // Switch to Login View
  function showLoginView() {
    isConnected = false;
    stopStatusPolling();
    viewConnected.style.display = 'none';
    viewLogin.style.display = 'flex';
    setLoginStage('login');
    setConnectingState(false);
    api.setWindowSize('login');
  }

  // Status polling: watch for backend-side disconnect (tray logout etc.),
  // and restore the pending challenge view if the page reloads mid-challenge.
  let statusPollTimer = null;

  function startStatusPolling() {
    stopStatusPolling();
    let disconnectedCount = 0;
    statusPollTimer = setInterval(async () => {
      if (!isConnected) {
        stopStatusPolling();
        return;
      }
      try {
        const st = await api.getStatus();
        if (st && st.status === 'Disconnected') {
          disconnectedCount++;
          if (disconnectedCount >= 2) {
            showLoginView();
          }
        } else {
          disconnectedCount = 0;
        }
      } catch (_) {}
    }, 1500);
  }

  function stopStatusPolling() {
    if (statusPollTimer) {
      clearInterval(statusPollTimer);
      statusPollTimer = null;
    }
  }

  // Reactive push hook called from Go runtime (e.g. system tray "Disconnect" click)
  window.onVPNDisconnected = function() {
    if (isConnected) {
      showLoginView();
    }
  };

  // Disconnect Handler
  disconnectBtn.addEventListener('click', async () => {
    try {
      await api.logout();
    } finally {
      showLoginView();
    }
  });

  // Live Logs Poller
  async function pollLogs() {
    try {
      const logs = await api.getLogs();
      if (logs && logs.length > 0) {
        logConsole.innerHTML = '';
        logs.forEach(line => {
          const div = document.createElement('div');
          div.className = 'log-line';
          if (line.includes('[SUCCESS]')) div.className += ' log-success';
          else if (line.includes('[WARN]')) div.className += ' log-warn';
          else if (line.includes('[ERROR]')) div.className += ' log-error';
          else if (line.includes('[DEBUG]')) div.className += ' log-debug';
          else div.className += ' log-info';
          div.textContent = line;
          logConsole.appendChild(div);
        });
        logConsole.scrollTop = logConsole.scrollHeight;
      }
    } catch (_) {}
  }

  // App Initialization
  async function loadAppConfig() {
    try {
      config = await api.getConfig();
      applyTheme(config.theme || 'dark');
      populateGateways(config.gateways, config.lastUseGateway);
      rememberPwdCheckbox.checked = config.remember !== false;
      if (config.appVersion) {
        document.querySelectorAll('.version-badge').forEach(el => {
          el.textContent = config.appVersion;
        });
        document.querySelectorAll('.app-version-text').forEach(el => {
          el.textContent = config.appVersion;
        });
      }

      // 恢复状态：已连接 → 已连接视图；挂起挑战 → 对应的挑战表单。
      // 注意挑战期间 status 是 "Connecting"，具体阶段看 pendingAction。
      const st = await api.getStatus();
      if (st && st.status === 'Connected') {
        showConnectedView(st);
      } else if (st && st.pendingAction === 'sms') {
        setLoginStage('sms');
      } else if (st && st.pendingAction === 'password') {
        setLoginStage('password');
      } else if (settingsModal.style.display !== 'flex') {
        showLoginView();
      }
    } catch (err) {
      console.error('Failed to load app config:', err);
      if (settingsModal.style.display !== 'flex') {
        showLoginView();
      }
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Boot
  loadAppConfig().then(() => {
    logPollTimer = setInterval(pollLogs, 1500);
    pollLogs();
  });
})();
