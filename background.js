// Safe Site Shield Pro - Background Service Worker (Manifest V3 Compatible)

class SecurityShield {
  constructor() {
    this.requestCounts = new Map();
    this.hostRequestCounts = new Map();
    this.isActive = true;
    this.attackLogs = [];
    this.blockedSites = new Set();
    this.downloadHistory = new Map();
    
    this.threats = {
      clipboardExfiltration: true,
      screenshotExfiltration: true,
      multiHostBurst: true,
      rapidRequestFlood: true,
      autoDownload: true,
      hiddenDataExfiltration: true,
      videoPlayerAttack: true,
      phishingAttack: true,
      stealthScriptAttack: true
    };

    this.thresholds = {
      requestLimit: 50,
      hostBurstLimit: 30,
      downloadLimit: 5
    };
    
    this.init();
  }

  init() {
    this.setupMessageListeners();
    this.setupWebRequestListeners();
    this.setupDownloadListeners();
    this.setupTabListeners();
    this.setupAlarmListeners();
    this.loadSavedData();
    console.log('🔒 Safe Site Shield Pro: Service Worker Initialized');
  }

  // Load saved state from chrome.storage.local
  loadSavedData() {
    chrome.storage.local.get(['attackLogs', 'blockedSites', 'isActive'], (result) => {
      if (result.attackLogs && Array.isArray(result.attackLogs)) {
        this.attackLogs = result.attackLogs;
      }
      if (result.blockedSites && Array.isArray(result.blockedSites)) {
        this.blockedSites = new Set(result.blockedSites);
        this.syncDeclarativeRules();
      }
      if (typeof result.isActive === 'boolean') {
        this.isActive = result.isActive;
      }
    });
  }

  saveData() {
    chrome.storage.local.set({
      attackLogs: this.attackLogs,
      blockedSites: Array.from(this.blockedSites),
      isActive: this.isActive
    });
  }

  // Update DeclarativeNetRequest rules for MV3 Network Blocking
  syncDeclarativeRules() {
    if (!chrome.declarativeNetRequest) return;
    try {
      const removeIds = Array.from({ length: 200 }, (_, i) => i + 1);
      const addRules = Array.from(this.blockedSites).slice(0, 100).map((hostname, index) => ({
        id: index + 1,
        priority: 1,
        action: { type: 'block' },
        condition: {
          urlFilter: `*://${hostname}/*`,
          resourceTypes: ['main_frame', 'sub_frame', 'script', 'xmlhttprequest']
        }
      }));

      chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: removeIds,
        addRules: addRules
      }).catch(err => console.warn('Safe Site Shield: declarativeNetRequest update warning', err));
    } catch (e) {
      console.warn('Safe Site Shield: Error syncing dynamic rules', e);
    }
  }

  // Check if domain is in blocked list
  isSiteBlocked(url) {
    try {
      if (!url || url.startsWith('chrome://') || url.startsWith('about:')) return false;
      const hostname = new URL(url).hostname;
      return this.blockedSites.has(hostname);
    } catch (e) {
      return false;
    }
  }

  // Show desktop notification with valid root icon path
  showBlockedNotification(title, message) {
    try {
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icon48.png',
        title: title || '🚨 Malicious Threat Blocked',
        message: message || 'Safe Site Shield prevented access to a harmful resource.',
        priority: 2
      });
    } catch(e) {}
  }

  // Tab navigation listeners for blocking malicious sites
  setupTabListeners() {
    chrome.tabs.onCreated.addListener((tab) => {
      if (this.isActive && tab.pendingUrl && this.isSiteBlocked(tab.pendingUrl)) {
        if (tab.id) chrome.tabs.remove(tab.id);
        this.showBlockedNotification('🚨 Malicious Site Blocked', `Blocked access to ${tab.pendingUrl}`);
      }
    });

    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (this.isActive && changeInfo.url && this.isSiteBlocked(changeInfo.url)) {
        chrome.tabs.update(tabId, { url: 'about:blank' });
        this.showBlockedNotification('🚨 Malicious Site Blocked', `Blocked navigation to ${changeInfo.url}`);
      }
    });

    if (chrome.webNavigation) {
      chrome.webNavigation.onBeforeNavigate.addListener((details) => {
        if (this.isActive && details.frameId === 0 && details.url && this.isSiteBlocked(details.url)) {
          chrome.tabs.update(details.tabId, { url: 'about:blank' });
          this.showBlockedNotification('🚨 Malicious Site Blocked', `Blocked navigation to ${details.url}`);
        }
      });
    }
  }

  // Non-blocking WebRequest Listener for Network & Multi-Host Monitoring
  setupWebRequestListeners() {
    chrome.webRequest.onBeforeRequest.addListener(
      (details) => {
        if (!this.isActive) return;
        
        try {
          const url = details.url;
          if (this.isSiteBlocked(url)) return;

          const host = new URL(url).hostname;
          const timestamp = Date.now();
          const windowKey = Math.floor(timestamp / 1000);

          // Multi-host burst tracking
          if (!this.hostRequestCounts.has(host)) {
            this.hostRequestCounts.set(host, new Map());
          }
          
          const hostWindow = this.hostRequestCounts.get(host);
          const currentCount = (hostWindow.get(windowKey) || 0) + 1;
          hostWindow.set(windowKey, currentCount);

          if (currentCount > this.thresholds.hostBurstLimit) {
            console.warn(`⚠️ Multi-host burst limit exceeded by ${host}`);
            this.handleAttackDetection({
              type: 'multiHostBurst',
              url: details.url,
              details: { host: host, count: currentCount, limit: this.thresholds.hostBurstLimit }
            });
          }
        } catch (e) {}
      },
      { urls: ["<all_urls>"] }
    );
  }

  // Auto-Download Attack Monitoring
  setupDownloadListeners() {
    chrome.downloads.onCreated.addListener((downloadItem) => {
      if (!this.isActive) return;

      const timestamp = Date.now();
      const windowKey = Math.floor(timestamp / 60000);
      
      if (!this.downloadHistory.has(windowKey)) {
        this.downloadHistory.set(windowKey, []);
      }
      
      const list = this.downloadHistory.get(windowKey);
      list.push(downloadItem);
      
      if (list.length > this.thresholds.downloadLimit) {
        console.warn('⚠️ Auto-download attack detected');
        chrome.downloads.cancel(downloadItem.id);
        this.handleAttackDetection({
          type: 'autoDownload',
          url: downloadItem.url,
          details: { filename: downloadItem.filename, count: list.length }
        });
        this.showBlockedNotification('📥 Auto-Download Attack Blocked', 'Blocked automated multi-file download burst.');
      }
      
      const suspiciousExtensions = ['.exe', '.bat', '.cmd', '.sh', '.js', '.vbs', '.scr', '.com', '.pif'];
      const fileName = (downloadItem.filename || '').toLowerCase();
      if (suspiciousExtensions.some(ext => fileName.endsWith(ext))) {
        console.warn(`⚠️ Suspicious executable download blocked: ${downloadItem.filename}`);
        chrome.downloads.cancel(downloadItem.id);
        this.handleAttackDetection({
          type: 'autoDownload',
          url: downloadItem.url,
          details: { filename: downloadItem.filename, reason: 'Executable extension blocked' }
        });
        this.showBlockedNotification('⚠️ Malicious Download Blocked', `Blocked download of dangerous file: ${downloadItem.filename}`);
      }
    });

    chrome.downloads.onDeterminingFilename.addListener((downloadItem, suggest) => {
      const maliciousPatterns = [/virus/i, /malware/i, /trojan/i, /keylogger/i, /ransomware/i, /exploit/i];
      if (maliciousPatterns.some(p => p.test(downloadItem.filename))) {
        chrome.downloads.cancel(downloadItem.id);
        this.handleAttackDetection({
          type: 'autoDownload',
          url: downloadItem.url,
          details: { filename: downloadItem.filename, reason: 'Malicious file signature' }
        });
        suggest({});
        return;
      }
      suggest();
    });
  }

  // Centralized Attack Detection Handler
  handleAttackDetection(data) {
    const { type, url, details } = data;
    
    const logEntry = {
      timestamp: new Date().toISOString(),
      type: type || 'securityThreat',
      url: url || 'Unknown URL',
      details: details || {},
      blocked: true
    };
    
    this.attackLogs.unshift(logEntry);
    if (this.attackLogs.length > 100) {
      this.attackLogs.pop();
    }

    if (url && !url.startsWith('chrome://') && !url.startsWith('about:')) {
      try {
        const hostname = new URL(url).hostname;
        if (hostname) {
          this.blockedSites.add(hostname);
          this.syncDeclarativeRules();
        }
      } catch (e) {}
    }

    this.saveData();
    console.warn('⚠️ Attack Logged:', logEntry);
  }

  // Periodic Cleanup Alarms
  setupAlarmListeners() {
    chrome.alarms.create('cleanup', { periodInMinutes: 5 });
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === 'cleanup') {
        this.cleanupOldRecords();
      }
    });
  }

  cleanupOldRecords() {
    const currentMinute = Math.floor(Date.now() / 60000);
    const currentSecond = Math.floor(Date.now() / 1000);
    
    for (const [key] of this.downloadHistory) {
      if (key < currentMinute - 1) this.downloadHistory.delete(key);
    }
    
    for (const [host, hostMap] of this.hostRequestCounts) {
      for (const [key] of hostMap) {
        if (key < currentSecond - 5) hostMap.delete(key);
      }
      if (hostMap.size === 0) this.hostRequestCounts.delete(host);
    }
  }

  // Single Consolidated Message Dispatcher
  setupMessageListeners() {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      try {
        switch (request.action) {
          case 'attackDetected':
          case 'clipboardAttack':
          case 'screenshotAttack':
          case 'requestFlood':
          case 'dataExfiltration':
            this.handleAttackDetection({
              type: request.type || request.action,
              url: request.url || (sender && sender.url) || 'Unknown Page',
              details: request.details || {}
            });
            sendResponse({ blocked: true, success: true });
            break;

          case 'toggleProtection':
            this.isActive = request.status !== undefined ? request.status : !this.isActive;
            this.saveData();
            sendResponse({ status: this.isActive ? 'active' : 'inactive', active: this.isActive, success: true });
            break;

          case 'getStatus':
            sendResponse({
              active: this.isActive,
              threats: this.threats,
              stats: {
                requests: this.hostRequestCounts.size,
                blockedSites: this.blockedSites.size,
                attackLogs: this.attackLogs.length
              }
            });
            break;

          case 'getLogs':
            sendResponse({ logs: this.attackLogs });
            break;

          case 'getStats':
            sendResponse({
              threatsBlocked: this.attackLogs.length,
              requestsBlocked: this.hostRequestCounts.size,
              activeSites: this.blockedSites.size,
              recentAttacks: this.attackLogs.slice(0, 10)
            });
            break;

          case 'clearLogs':
            this.attackLogs = [];
            this.saveData();
            sendResponse({ success: true });
            break;

          case 'unblockSite':
            try {
              if (request.url) {
                const hostname = new URL(request.url).hostname;
                this.blockedSites.delete(hostname);
                this.syncDeclarativeRules();
                this.saveData();
                sendResponse({ success: true, message: `Unblocked ${hostname}` });
              } else {
                sendResponse({ success: false, error: 'Missing URL' });
              }
            } catch (e) {
              sendResponse({ success: false, error: 'Invalid URL' });
            }
            break;

          case 'userProceeded':
            console.log(`👤 User proceeded despite threat on ${request.url}`);
            try {
              if (request.url) {
                const hostname = new URL(request.url).hostname;
                this.blockedSites.delete(hostname);
                this.syncDeclarativeRules();
                this.saveData();
              }
            } catch (e) {}
            sendResponse({ success: true });
            break;

          case 'contentScriptReady':
            sendResponse({ status: 'acknowledged' });
            break;

          default:
            sendResponse({ success: false, error: 'Unknown action' });
        }
      } catch (error) {
        console.error('Safe Site Shield: Error handling runtime message:', error);
        sendResponse({ success: false, error: error.message });
      }
      return true; // Keep message channel open for async response
    });
  }
}

// Instantiate Background Worker
const securityShield = new SecurityShield();