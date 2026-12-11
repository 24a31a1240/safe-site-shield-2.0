// Safe Site Shield Pro - Client Side Protection Script (Isolated World)

class ClientSideProtection {
    constructor() {
        this.isActive = true;
        this.blockedElements = new Set();
        this.attackDetected = false;
        this.attackType = null;
        this.attackDetails = {};
        this.videoCheckInterval = null;

        this.init();
    }

    init() {
        this.setupMainWorldBridge();
        this.setupDOMProtection();
        this.setupHiddenElementDetection();
        this.setupVideoPlayerDetection();
        this.setupPhishingDetection();
        this.setupStealthScriptDetection();
        this.setupKeyboardProtection();
        this.setupFormProtection();
        this.setupIframeProtection();

        console.log('🛡️ Safe Site Shield: Client-side DOM protection active');
        this.notifyReady();
    }

    notifyReady() {
        try {
            chrome.runtime.sendMessage({
                action: 'contentScriptReady',
                url: window.location.href,
                timestamp: new Date().toISOString()
            });
        } catch (e) {}
    }

    // Bridge messages received from injected.js (Main World)
    setupMainWorldBridge() {
        window.addEventListener('message', (event) => {
            if (!event.data || event.data.source !== 'SAFE_SITE_SHIELD_MAIN') return;

            if (event.data.action === 'attackDetected') {
                this.detectAttack(event.data.type, event.data.details);
            }
        });
    }

    // ================= VIDEO PLAYER DETECTION =================
    setupVideoPlayerDetection() {
        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === 1) {
                        if (node.tagName === 'VIDEO' || node.querySelector('video')) {
                            this.checkVideoPlayer(node);
                        }
                    }
                });
            });
        });

        if (document.body) {
            observer.observe(document.body, { childList: true, subtree: true });
        } else {
            document.addEventListener('DOMContentLoaded', () => {
                if (document.body) observer.observe(document.body, { childList: true, subtree: true });
            });
        }

        document.addEventListener('play', (e) => {
            if (e.target && e.target.tagName === 'VIDEO') {
                this.checkVideoPlayerBehavior(e.target);
            }
        }, true);

        const videos = document.querySelectorAll('video');
        videos.forEach(v => this.checkVideoPlayer(v));
    }

    checkVideoPlayer(videoElement) {
        const video = videoElement.tagName === 'VIDEO' ? videoElement : videoElement.querySelector('video');
        if (!video) return;

        const suspiciousPatterns = {
            'hiddenAutoplay': video.autoplay && video.style.display === 'none',
            'externalSources': video.src && !video.src.includes(window.location.hostname),
            'dataCollection': video.hasAttribute('data-collect') || video.hasAttribute('data-track'),
            'suspiciousControls': video.controls === false && video.autoplay === true,
            'zeroSize': (video.offsetWidth === 0 && video.offsetHeight === 0)
        };

        const detectedAttacks = [];
        for (const key in suspiciousPatterns) {
            if (suspiciousPatterns[key]) {
                detectedAttacks.push(key);
            }
        }
        
        if (detectedAttacks.length >= 2) {
            console.warn('⚠️ Suspicious video player detected:', detectedAttacks);
            this.detectAttack('videoPlayerAttack', {
                type: 'Suspicious Video Player',
                patterns: detectedAttacks,
                description: 'Video player with suspicious exfiltration attributes detected'
            });
            
            try {
                video.pause();
                video.currentTime = 0;
            } catch(e) {}
        }
    }

    checkVideoPlayerBehavior(video) {
        if (this.videoCheckInterval) {
            clearInterval(this.videoCheckInterval);
        }

        this.videoCheckInterval = setInterval(() => {
            if (this.attackDetected) {
                clearInterval(this.videoCheckInterval);
                return;
            }

            const hiddenDataElements = document.querySelectorAll('[style*="display: none"], [style*="opacity: 0"], [style*="visibility: hidden"]');
            hiddenDataElements.forEach((el) => {
                if (el.tagName === 'IFRAME' || el.tagName === 'FORM' || el.hasAttribute('data-collect')) {
                    this.detectAttack('hiddenDataExfiltration', {
                        type: 'Hidden Data Collection',
                        description: 'Data collection elements found hidden behind active media player'
                    });
                }
            });
        }, 2000);

        setTimeout(() => {
            if (this.videoCheckInterval) {
                clearInterval(this.videoCheckInterval);
                this.videoCheckInterval = null;
            }
        }, 30000);
    }

    // ================= PHISHING DETECTION =================
    setupPhishingDetection() {
        const checkPhishingElements = () => {
            if (this.attackDetected) return;

            const forms = document.querySelectorAll('form');
            forms.forEach((form) => {
                const inputs = form.querySelectorAll('input[type="password"], input[type="email"]');
                const submitButtons = form.querySelectorAll('input[type="submit"], button[type="submit"]');
                
                if (inputs.length > 0) {
                    let style = {};
                    try { style = window.getComputedStyle(form); } catch(e) {}
                    const isHidden = style.display === 'none' || style.opacity === '0' || style.visibility === 'hidden';
                    const inIframe = window !== window.top;
                    const action = form.getAttribute('action') || '';
                    const isExternal = action && !action.startsWith('/') && !action.includes(window.location.hostname);
                    
                    if (isHidden || (inIframe && isExternal)) {
                        this.detectAttack('phishingAttack', {
                            type: 'Phishing Form Detected',
                            description: 'Hidden or unverified login form detected - likely credential theft attempt',
                            hidden: isHidden,
                            inIframe: inIframe,
                            isExternal: isExternal
                        });
                    }
                }
            });
        };

        setInterval(checkPhishingElements, 5000);
        checkPhishingElements();
    }

    // ================= STEALTH SCRIPT DETECTION =================
    setupStealthScriptDetection() {
        const analyzeScript = (script) => {
            if (this.attackDetected) return;

            const src = script.src || '';
            const content = script.textContent || '';
            
            const suspiciousPatterns = [
                { pattern: /document\.cookie/i, name: 'Cookie Theft' },
                { pattern: /localStorage\.getItem/i, name: 'LocalStorage Access' },
                { pattern: /navigator\.clipboard/i, name: 'Clipboard Access' },
                { pattern: /canvas\.toDataURL/i, name: 'Screenshot Attempt' },
                { pattern: /eval\s*\(/i, name: 'Dynamic Code Injection' },
                { pattern: /atob\s*\(/i, name: 'Obfuscated Payload' }
            ];

            const detectedPatterns = [];
            for (let i = 0; i < suspiciousPatterns.length; i++) {
                if (suspiciousPatterns[i].pattern.test(content) || suspiciousPatterns[i].pattern.test(src)) {
                    detectedPatterns.push(suspiciousPatterns[i].name);
                }
            }

            if (detectedPatterns.length >= 3) {
                const isThirdParty = src && !src.includes(window.location.hostname);
                const isObfuscated = content.length > 1000 && content.split('\n').length < 10;
                
                if (isThirdParty || isObfuscated) {
                    this.detectAttack('stealthScriptAttack', {
                        type: 'Stealth Script Detected',
                        patterns: detectedPatterns,
                        isThirdParty: isThirdParty,
                        isObfuscated: isObfuscated,
                        description: 'Suspicious script executing malicious data collection routines'
                    });
                }
            }
        };

        const scripts = document.querySelectorAll('script');
        scripts.forEach(s => analyzeScript(s));

        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === 1 && node.tagName === 'SCRIPT') {
                        analyzeScript(node);
                    }
                });
            });
        });

        if (document.documentElement) {
            observer.observe(document.documentElement, { childList: true, subtree: true });
        }
    }

    // ================= DOM PROTECTION =================
    setupDOMProtection() {
        const originalAppendChild = Node.prototype.appendChild;
        const self = this;
        
        Node.prototype.appendChild = function(child) {
            if (this.nodeType === 1 && self.isActive) {
                let parent = this;
                let hiddenDepth = 0;
                while (parent && hiddenDepth < 10) {
                    try {
                        const style = window.getComputedStyle(parent);
                        if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
                            hiddenDepth++;
                            if (hiddenDepth > 3) {
                                console.warn('⚠️ DOM manipulation in deeply hidden container blocked');
                                self.detectAttack('hiddenDataExfiltration', {
                                    type: 'DOM Manipulation',
                                    description: 'Unauthorized DOM element injection inside deeply hidden container'
                                });
                                throw new Error('DOM manipulation blocked by Safe Site Shield');
                            }
                        }
                    } catch(e) {}
                    parent = parent.parentElement;
                }
            }
            return originalAppendChild.call(this, child);
        };
    }

    // ================= HIDDEN ELEMENT DETECTION =================
    setupHiddenElementDetection() {
        const checkElement = (element) => {
            if (this.attackDetected) return;

            try {
                const style = window.getComputedStyle(element);
                const isHidden = style.display === 'none' || style.opacity === '0' || style.visibility === 'hidden';
                
                if (isHidden) {
                    if (element.tagName === 'IFRAME') {
                        const src = element.src || '';
                        if (src && !src.includes(window.location.hostname)) {
                            console.warn('⚠️ Hidden external iframe detected');
                            this.detectAttack('hiddenDataExfiltration', {
                                type: 'Hidden iframe',
                                description: 'Hidden cross-origin iframe detected - potential silent exfiltration'
                            });
                            element.remove();
                            this.blockedElements.add(element);
                        }
                    }

                    if (element.tagName === 'INPUT' && element.type === 'hidden') {
                        if (element.value && element.value.length > 200) {
                            console.warn('⚠️ Hidden input with excessive payload');
                            this.detectAttack('hiddenDataExfiltration', {
                                type: 'Hidden Input',
                                description: 'Hidden input element containing suspicious data payload'
                            });
                            element.value = '';
                        }
                    }
                }
            } catch(e) {}
        };

        const allElements = document.querySelectorAll('iframe, input[type="hidden"]');
        allElements.forEach(el => checkElement(el));
    }

    // ================= KEYBOARD PROTECTION =================
    setupKeyboardProtection() {
        document.addEventListener('keydown', (e) => {
            if (this.attackDetected) return;

            const target = e.target;
            if (target && target.tagName === 'INPUT' && target.type === 'password') {
                let parent = target.parentElement;
                let hiddenFound = false;
                while (parent) {
                    try {
                        const style = window.getComputedStyle(parent);
                        if (style.display === 'none' || style.opacity === '0' || style.visibility === 'hidden') {
                            hiddenFound = true;
                            break;
                        }
                    } catch(err) {}
                    parent = parent.parentElement;
                }
                if (hiddenFound) {
                    console.warn('⚠️ Password input inside hidden container');
                    this.detectAttack('hiddenDataExfiltration', {
                        type: 'Password Input in Hidden Container',
                        description: 'Password input field detected inside hidden container'
                    });
                    e.preventDefault();
                    e.stopPropagation();
                }
            }
        }, true);
    }

    // ================= FORM PROTECTION =================
    setupFormProtection() {
        document.addEventListener('submit', (e) => {
            if (this.attackDetected) return;

            const form = e.target;
            if (form && form.tagName === 'FORM') {
                const action = form.getAttribute('action') || '';
                
                if (action && !action.startsWith('/') && !action.startsWith('#') && !action.includes(window.location.hostname)) {
                    console.warn('⚠️ Form submission to third-party endpoint detected');
                    this.detectAttack('dataExfiltration', {
                        type: 'Form Submission',
                        action: action,
                        description: 'Form submitting sensitive data directly to third-party server'
                    });
                    e.preventDefault();
                    e.stopPropagation();
                }
            }
        }, true);
    }

    // ================= IFRAME PROTECTION =================
    setupIframeProtection() {
        const iframes = document.querySelectorAll('iframe');
        iframes.forEach(iframe => this.checkIframe(iframe));

        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === 1 && node.tagName === 'IFRAME') {
                        this.checkIframe(node);
                    }
                });
            });
        });

        if (document.body) {
            observer.observe(document.body, { childList: true, subtree: true });
        }
    }

    checkIframe(iframe) {
        if (this.attackDetected) return;

        try {
            const src = iframe.src || '';
            const style = window.getComputedStyle(iframe);
            const isHidden = style.display === 'none' || style.opacity === '0' || style.visibility === 'hidden';
            const isExternal = src && !src.startsWith('about:') && !src.includes(window.location.hostname);

            if (isHidden && isExternal) {
                console.warn('⚠️ Hidden external iframe removed');
                this.detectAttack('hiddenDataExfiltration', {
                    type: 'Hidden External iframe',
                    src: src,
                    description: 'Hidden external iframe removed for security'
                });
                iframe.remove();
                this.blockedElements.add(iframe);
            }
        } catch(e) {}
    }

    // ================= ATTACK DETECTION SYSTEM =================
    detectAttack(attackType, details) {
        if (this.attackDetected) return;
        
        this.attackDetected = true;
        this.attackType = attackType;
        this.attackDetails = details;
        
        console.warn('⚠️ ATTACK DETECTED BY SAFE SITE SHIELD:', attackType, details);
        
        try {
            chrome.runtime.sendMessage({
                action: 'attackDetected',
                type: attackType,
                details: details,
                url: window.location.href,
                timestamp: new Date().toISOString()
            });
        } catch (e) {}

        this.showAttackWarning(attackType, details);
    }

    // ================= WARNING SYSTEM UI =================
    showAttackWarning(attackType, details) {
        if (document.getElementById('securityShieldWarning')) return;

        const attackInfo = this.getAttackInfo(attackType, details);

        const warningHTML = `
            <div id="securityShieldWarning" style="
                position: fixed;
                top: 0;
                left: 0;
                width: 100vw;
                height: 100vh;
                background: rgba(10, 10, 20, 0.95);
                backdrop-filter: blur(10px);
                z-index: 2147483647;
                display: flex;
                align-items: center;
                justify-content: center;
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            ">
                <div style="
                    background: #161626;
                    border-radius: 16px;
                    padding: 36px;
                    max-width: 580px;
                    width: 90%;
                    max-height: 90vh;
                    overflow-y: auto;
                    border: 1px solid #ff4757;
                    box-shadow: 0 20px 50px rgba(0,0,0,0.8), 0 0 30px rgba(255, 71, 87, 0.3);
                ">
                    <div style="
                        display: inline-block;
                        padding: 4px 12px;
                        border-radius: 20px;
                        font-size: 11px;
                        font-weight: 800;
                        text-transform: uppercase;
                        background: #ff4757;
                        color: #fff;
                        letter-spacing: 1px;
                        margin-bottom: 16px;
                    ">SECURITY ALERT</div>
                    
                    <h2 style="color: #ffffff; font-size: 22px; font-weight: 700; margin-bottom: 12px; line-height: 1.3;">
                        ${attackInfo.title}
                    </h2>
                    
                    <div style="color: #a4b0be; font-size: 12px; margin-bottom: 20px; word-break: break-all; padding: 10px; background: rgba(0,0,0,0.4); border-radius: 8px; font-family: monospace;">
                        🌐 Target: ${window.location.href}
                    </div>
                    
                    <div style="color: #dfe4ea; font-size: 15px; line-height: 1.6; margin-bottom: 20px;">
                        ${attackInfo.description}
                    </div>
                    
                    <div style="background: rgba(255, 165, 2, 0.1); border-radius: 10px; padding: 16px; margin-bottom: 20px; border-left: 4px solid #ffa502;">
                        <h4 style="color: #ffa502; font-size: 13px; font-weight: 700; margin-bottom: 6px; text-transform: uppercase;">📋 Attack Details</h4>
                        <p style="color: #ced6e0; font-size: 13px; line-height: 1.5; margin: 0;">${attackInfo.details}</p>
                    </div>
                    
                    <div style="background: rgba(255, 71, 87, 0.1); border-radius: 10px; padding: 16px; margin-bottom: 24px; border: 1px solid rgba(255, 71, 87, 0.2);">
                        <h4 style="color: #ff4757; font-size: 13px; font-weight: 700; margin-bottom: 6px; text-transform: uppercase;">🛡️ Security Recommendation</h4>
                        <p style="color: #dfe4ea; font-size: 13px; line-height: 1.5; margin: 0;">${attackInfo.recommendation}</p>
                    </div>
                    
                    <div style="display: flex; gap: 12px; flex-wrap: wrap;">
                        <button id="securityShieldBlockBtn" style="
                            flex: 1;
                            padding: 14px 20px;
                            border: none;
                            border-radius: 10px;
                            font-size: 14px;
                            font-weight: 700;
                            cursor: pointer;
                            background: linear-gradient(135deg, #ff4757 0%, #ff6b81 100%);
                            color: white;
                            text-transform: uppercase;
                            letter-spacing: 0.5px;
                            min-width: 130px;
                        ">🚫 Leave Site Immediately</button>
                        <button id="securityShieldProceedBtn" style="
                            flex: 1;
                            padding: 14px 20px;
                            border: 1px solid #2ed573;
                            border-radius: 10px;
                            font-size: 14px;
                            font-weight: 700;
                            cursor: pointer;
                            background: transparent;
                            color: #2ed573;
                            text-transform: uppercase;
                            letter-spacing: 0.5px;
                            min-width: 130px;
                        ">⚠️ Proceed Anyway</button>
                    </div>
                </div>
            </div>
        `;

        const container = document.createElement('div');
        container.innerHTML = warningHTML;
        document.body.appendChild(container.firstElementChild);

        document.getElementById('securityShieldBlockBtn').addEventListener('click', () => {
            this.goBack();
        });

        document.getElementById('securityShieldProceedBtn').addEventListener('click', () => {
            this.removeWarning();
            this.attackDetected = false;
            try {
                chrome.runtime.sendMessage({
                    action: 'userProceeded',
                    url: window.location.href,
                    attackType: attackType
                });
            } catch(e) {}
        });
    }

    getAttackInfo(attackType, details) {
        const detailStr = typeof details === 'object' ? (details.description || details.type || JSON.stringify(details)) : String(details);

        const info = {
            'videoPlayerAttack': {
                title: '🎬 Suspicious Media Player Blocked',
                description: 'This site is utilizing an unauthorized video element hiding data collection routines.',
                details: detailStr,
                recommendation: 'Exit this site immediately to protect your privacy and credentials.'
            },
            'phishingAttack': {
                title: '🎣 Phishing Attempt Detected',
                description: 'This page embeds hidden or deceptive login forms aimed at credential theft.',
                details: detailStr,
                recommendation: 'Do not enter passwords or sensitive identity details on this website.'
            },
            'stealthScriptAttack': {
                title: '🤖 Malicious Stealth Script Blocked',
                description: 'Hidden background scripts were detected attempting sensitive API accesses.',
                details: detailStr,
                recommendation: 'Leave this site. Stealth scripts may steal session cookies or credentials.'
            },
            'hiddenDataExfiltration': {
                title: '🔍 Hidden Data Collection Blocked',
                description: 'This site is using concealed elements to exfiltrate user data.',
                details: detailStr,
                recommendation: 'Personal data exfiltration attempt intercepted.'
            },
            'dataExfiltration': {
                title: '📤 Data Exfiltration Attempt Intercepted',
                description: 'Unauthorized fetch or background request targeting data harvesting servers was blocked.',
                details: detailStr,
                recommendation: 'Do not interact further with unverified forms on this site.'
            },
            'clipboardExfiltration': {
                title: '📋 Unauthorized Clipboard Access Blocked',
                description: 'A background script attempted to read your device clipboard data.',
                details: detailStr,
                recommendation: 'Clipboard access has been denied for your protection.'
            },
            'screenshotExfiltration': {
                title: '📸 Canvas Screenshot Exfiltration Blocked',
                description: 'An automated canvas extraction routine attempted screen capture.',
                details: detailStr,
                recommendation: 'Canvas capture attempt intercepted.'
            },
            'rapidRequestFlood': {
                title: '💥 Network Request Flood Throttled',
                description: 'Excessive background network request frequency was detected and blocked.',
                details: detailStr,
                recommendation: 'Network flood attempt halted.'
            }
        };

        return info[attackType] || {
            title: '🚨 Security Threat Intercepted',
            description: 'Safe Site Shield detected and blocked a security threat on this page.',
            details: detailStr,
            recommendation: 'Navigate away from this domain to ensure safety.'
        };
    }

    goBack() {
        this.removeWarning();
        try {
            if (window.history.length > 1) {
                window.history.back();
            } else {
                window.location.href = 'about:blank';
            }
        } catch(e) {
            window.location.href = 'about:blank';
        }
    }

    removeWarning() {
        const warning = document.getElementById('securityShieldWarning');
        if (warning) warning.remove();
    }
}

// Initialize client-side protection
const clientProtection = new ClientSideProtection();