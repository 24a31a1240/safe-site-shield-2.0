// Safe Site Shield Pro - Main World Interceptor Script
(function() {
    'use me strict';

    // Prevent double initialization
    if (window.__SAFE_SITE_SHIELD_INJECTED__) return;
    window.__SAFE_SITE_SHIELD_INJECTED__ = true;

    let isActive = true;
    let requestTimestamps = [];
    const REQUEST_LIMIT = 20;
    const TIME_WINDOW = 1000; // 1 second

    // Dispatch threat report to content script (Isolated World)
    function reportThreat(attackType, details) {
        try {
            window.postMessage({
                source: 'SAFE_SITE_SHIELD_MAIN',
                action: 'attackDetected',
                type: attackType,
                details: details,
                url: window.location.href,
                timestamp: new Date().toISOString()
            }, '*');
        } catch (e) {
            console.error('Safe Site Shield: Error sending threat report', e);
        }
    }

    // Exfiltration pattern matcher
    function isExfiltrationAttempt(url, body) {
        const urlStr = String(url || '').toLowerCase();
        const exfilPatterns = [
            '/api/collect', '/log', '/track', '/analytics', '/telemetry',
            '/collect', '/record', '/save', '/store', '/capture',
            '/exfil', '/steal', '/harvest', '/grab', '/scrape'
        ];

        for (let i = 0; i < exfilPatterns.length; i++) {
            if (urlStr.includes(exfilPatterns[i])) {
                return true;
            }
        }

        if (body && typeof body === 'string') {
            const sensitivePatterns = [
                'token', 'auth', 'password', 'secret', 'key',
                'credit', 'card', 'ssn', 'social', 'bank',
                'cookie', 'session', 'login', 'email', 'phone'
            ];
            const lowerBody = body.toLowerCase();
            for (let j = 0; j < sensitivePatterns.length; j++) {
                if (lowerBody.includes(sensitivePatterns[j])) {
                    return true;
                }
            }
        }
        return false;
    }

    // Rate limiting check
    function checkRequestRate() {
        const now = Date.now();
        requestTimestamps = requestTimestamps.filter(t => now - t < TIME_WINDOW);
        requestTimestamps.push(now);

        if (requestTimestamps.length > REQUEST_LIMIT) {
            reportThreat('rapidRequestFlood', {
                type: 'Rapid Request Flood',
                count: requestTimestamps.length,
                limit: REQUEST_LIMIT,
                description: 'Excessive network requests within a short timeframe'
            });
            throw new Error('Request rate limit exceeded - Safe Site Shield');
        }
    }

    // ================= 1. FETCH INTERCEPTION =================
    const originalFetch = window.fetch;
    window.fetch = async function(resource, config = {}) {
        if (isActive) {
            const urlStr = typeof resource === 'string' ? resource : (resource && resource.url ? resource.url : '');
            checkRequestRate();
            if (isExfiltrationAttempt(urlStr, config ? config.body : null)) {
                console.warn('🛡️ Safe Site Shield: Data exfiltration blocked via Fetch');
                reportThreat('dataExfiltration', {
                    type: 'Fetch Request',
                    url: urlStr,
                    description: 'Suspicious fetch request detected with potential data exfiltration'
                });
                throw new Error('Request blocked by Safe Site Shield');
            }
        }
        return originalFetch.apply(this, arguments);
    };

    // ================= 2. XHR INTERCEPTION =================
    const originalXHROpen = XMLHttpRequest.prototype.open;
    const originalXHRSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function(method, url, ...args) {
        this._url = url;
        this._method = method;
        return originalXHROpen.apply(this, [method, url, ...args]);
    };

    XMLHttpRequest.prototype.send = function(body) {
        if (isActive) {
            checkRequestRate();
            if (this._url && isExfiltrationAttempt(this._url, body)) {
                console.warn('🛡️ Safe Site Shield: Data exfiltration blocked via XHR');
                reportThreat('dataExfiltration', {
                    type: 'XHR Request',
                    url: this._url,
                    description: 'Suspicious XHR request detected with potential data exfiltration'
                });
                throw new Error('Request blocked by Safe Site Shield');
            }
        }
        return originalXHRSend.apply(this, arguments);
    };

    // ================= 3. CANVAS SCREENSHOT INTERCEPTION =================
    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function(type, ...args) {
        if (isActive && this.width > 100 && this.height > 100) {
            const stack = new Error().stack || '';
            const lowerStack = stack.toLowerCase();
            if (lowerStack.includes('screenshot') || lowerStack.includes('capture') || lowerStack.includes('exfil') || lowerStack.includes('grab') || lowerStack.includes('simulate') || lowerStack.includes('attack')) {
                console.warn('🛡️ Safe Site Shield: Screenshot exfiltration attempt blocked');
                reportThreat('screenshotExfiltration', {
                    type: 'Canvas toDataURL',
                    element: 'Canvas',
                    description: 'Automated screenshot capture attempt detected'
                });
                throw new Error('Screenshot capture blocked by Safe Site Shield');
            }
        }
        return originalToDataURL.apply(this, [type, ...args]);
    };

    // ================= 4. CLIPBOARD INTERCEPTION =================
    if (navigator.clipboard) {
        const originalClipboardRead = navigator.clipboard.read;
        const originalClipboardReadText = navigator.clipboard.readText;

        if (originalClipboardRead) {
            navigator.clipboard.read = async function() {
                if (isActive) {
                    console.warn('🛡️ Safe Site Shield: Unauthorized clipboard access blocked');
                    reportThreat('clipboardExfiltration', {
                        type: 'Clipboard Read',
                        description: 'Suspicious background clipboard read operation'
                    });
                    throw new Error('Clipboard access blocked by Safe Site Shield');
                }
                return originalClipboardRead.apply(this, arguments);
            };
        }

        if (originalClipboardReadText) {
            navigator.clipboard.readText = async function() {
                if (isActive) {
                    console.warn('🛡️ Safe Site Shield: Unauthorized clipboard text read blocked');
                    reportThreat('clipboardExfiltration', {
                        type: 'Clipboard ReadText',
                        description: 'Suspicious programmatic clipboard text access'
                    });
                    throw new Error('Clipboard access blocked by Safe Site Shield');
                }
                return originalClipboardReadText.apply(this, arguments);
            };
        }
    }

    // ================= 5. STORAGE INTERCEPTION =================
    const originalSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function(key, value) {
        if (isActive) {
            const sensitivePatterns = [
                'token', 'auth', 'password', 'secret', 'key',
                'credit', 'card', 'ssn', 'social', 'bank',
                'session', 'login', 'email'
            ];
            const lowerKey = String(key || '').toLowerCase();
            const lowerVal = String(value || '').toLowerCase();

            for (let i = 0; i < sensitivePatterns.length; i++) {
                if (lowerKey.includes(sensitivePatterns[i]) || lowerVal.includes(sensitivePatterns[i])) {
                    console.warn('🛡️ Safe Site Shield: Suspicious storage operation flagged:', key);
                    reportThreat('hiddenDataExfiltration', {
                        type: 'localStorage Write',
                        key: key,
                        description: 'Attempt to store sensitive credentials in localStorage'
                    });
                    break;
                }
            }
        }
        return originalSetItem.apply(this, arguments);
    };

    // ================= 6. WEBSOCKET INTERCEPTION =================
    const OriginalWebSocket = window.WebSocket;
    window.WebSocket = function(url, protocols) {
        if (isActive) {
            const urlStr = String(url || '').toLowerCase();
            const suspiciousPatterns = ['exfil', 'steal', 'collect', 'track', 'log', 'capture'];
            for (let i = 0; i < suspiciousPatterns.length; i++) {
                if (urlStr.includes(suspiciousPatterns[i])) {
                    console.warn('🛡️ Safe Site Shield: Suspicious WebSocket connection blocked:', url);
                    reportThreat('dataExfiltration', {
                        type: 'WebSocket Connection',
                        url: url,
                        description: 'Suspicious WebSocket connection attempt'
                    });
                    throw new Error('WebSocket connection blocked by Safe Site Shield');
                }
            }
        }
        return new OriginalWebSocket(url, protocols);
    };
    window.WebSocket.prototype = OriginalWebSocket.prototype;

    // Listen for state toggles from content script
    window.addEventListener('message', function(event) {
        if (event.data && event.data.source === 'SAFE_SITE_SHIELD_ISOLATED') {
            if (event.data.action === 'toggleProtection') {
                isActive = !!event.data.status;
            }
        }
    });

    console.log('🛡️ Safe Site Shield: Main-World Security Interceptor Initialized');
})();
