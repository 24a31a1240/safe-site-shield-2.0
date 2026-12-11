// Safe Site Shield Pro - Popup Controller

class PopupController {
  constructor() {
    this.isActive = true;
    this.init();
  }

  init() {
    this.setupEventListeners();
    this.updateStatus();
    this.loadStats();
  }

  setupEventListeners() {
    const toggleBtn = document.getElementById('toggleProtection');
    const logsBtn = document.getElementById('viewLogs');
    const clearBtn = document.getElementById('clearLogsBtn');

    if (toggleBtn) toggleBtn.addEventListener('click', () => this.toggleProtection());
    if (logsBtn) logsBtn.addEventListener('click', () => this.toggleLogs());
    if (clearBtn) clearBtn.addEventListener('click', () => this.clearLogs());
  }

  toggleProtection() {
    const targetStatus = !this.isActive;
    chrome.runtime.sendMessage({ action: 'toggleProtection', status: targetStatus }, (response) => {
      if (response) {
        this.isActive = response.active;
        this.renderStatus();
      }
    });
  }

  renderStatus() {
    const button = document.getElementById('toggleProtection');
    const statusDot = document.getElementById('statusDot');
    const statusText = document.getElementById('statusText');

    if (this.isActive) {
      if (button) button.textContent = 'Disable Protection';
      if (statusDot) statusDot.className = 'active';
      if (statusText) statusText.textContent = 'Active';
    } else {
      if (button) button.textContent = 'Enable Protection';
      if (statusDot) statusDot.className = 'inactive';
      if (statusText) statusText.textContent = 'Inactive';
    }

    const statuses = document.querySelectorAll('.protection-status');
    statuses.forEach(el => {
      if (this.isActive) {
        el.className = 'protection-status active';
        el.textContent = '✓';
      } else {
        el.className = 'protection-status inactive';
        el.textContent = '✗';
      }
    });
  }

  toggleLogs() {
    const logsContainer = document.getElementById('logsContainer');
    if (logsContainer) {
      if (logsContainer.style.display === 'none') {
        logsContainer.style.display = 'block';
        this.loadLogs();
      } else {
        logsContainer.style.display = 'none';
      }
    }
  }

  updateStatus() {
    chrome.runtime.sendMessage({ action: 'getStatus' }, (response) => {
      if (response && typeof response.active === 'boolean') {
        this.isActive = response.active;
        this.renderStatus();
      }
    });
  }

  loadStats() {
    chrome.runtime.sendMessage({ action: 'getStats' }, (response) => {
      if (response) {
        const threatsEl = document.getElementById('threatsBlocked');
        const requestsEl = document.getElementById('requestsBlocked');
        const sitesEl = document.getElementById('activeSites');

        if (threatsEl) threatsEl.textContent = response.threatsBlocked || 0;
        if (requestsEl) requestsEl.textContent = response.requestsBlocked || 0;
        if (sitesEl) sitesEl.textContent = response.activeSites || 0;
      }
    });
  }

  loadLogs() {
    chrome.runtime.sendMessage({ action: 'getLogs' }, (response) => {
      const logsList = document.getElementById('logsList');
      if (!logsList) return;

      if (response && response.logs && response.logs.length > 0) {
        logsList.innerHTML = response.logs.map(log => this.formatLogEntry(log)).join('');
      } else {
        logsList.innerHTML = '<div class="empty-logs">No threats detected yet. Stay safe!</div>';
      }
    });
  }

  formatLogEntry(log) {
    if (typeof log === 'string') {
      return `<div class="log-entry">${log}</div>`;
    }

    const dateStr = log.timestamp ? new Date(log.timestamp).toLocaleTimeString() : '';
    const typeLabel = this.formatTypeLabel(log.type);
    const urlStr = log.url ? this.formatUrl(log.url) : 'System';
    const detailStr = log.details && typeof log.details === 'object' 
      ? (log.details.description || log.details.reason || log.details.type || JSON.stringify(log.details)) 
      : String(log.details || '');

    return `
      <div class="log-entry">
        <div class="log-top">
          <span class="log-badge">${typeLabel}</span>
          <span class="log-time">${dateStr}</span>
        </div>
        <div class="log-url">${urlStr}</div>
        <div class="log-details">${detailStr}</div>
      </div>
    `;
  }

  formatTypeLabel(type) {
    const labels = {
      'clipboardExfiltration': '📋 Clipboard Threat',
      'screenshotExfiltration': '📸 Screenshot Threat',
      'multiHostBurst': '🌐 Multi-Host Burst',
      'rapidRequestFlood': '💥 Request Flood',
      'autoDownload': '📥 Auto Download',
      'hiddenDataExfiltration': '🔍 Hidden Data Leak',
      'videoPlayerAttack': '🎬 Video Attack',
      'phishingAttack': '🎣 Phishing Form',
      'stealthScriptAttack': '🤖 Stealth Script',
      'dataExfiltration': '📤 Data Exfiltration'
    };
    return labels[type] || '🚨 Threat Blocked';
  }

  formatUrl(url) {
    try {
      const parsed = new URL(url);
      return parsed.hostname + (parsed.pathname.length > 15 ? parsed.pathname.substring(0, 15) + '...' : parsed.pathname);
    } catch(e) {
      return url.length > 30 ? url.substring(0, 30) + '...' : url;
    }
  }

  clearLogs() {
    chrome.runtime.sendMessage({ action: 'clearLogs' }, () => {
      this.loadLogs();
      this.loadStats();
    });
  }
}

// Initialize popup logic
document.addEventListener('DOMContentLoaded', () => {
  new PopupController();
});