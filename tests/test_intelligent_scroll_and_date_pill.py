"""Dedicated Stage 4D regression tests for UI-04F intelligent scrolling, Design A indicator, and floating date pill."""
import json
import os
import re
import shutil
import subprocess
import unittest


ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
STATIC_JS_DIR = os.path.join(STATIC_DIR, "js")


class TestIntelligentScrollAndDatePill(unittest.TestCase):
    """Test Stage 4C intelligent scrolling, Design A badge, floating date pill, anchor preservation, and reconnect."""

    @classmethod
    def setUpClass(cls):
        cls.node_available = shutil.which("node") is not None

    def setUp(self):
        if not self.node_available:
            self.skipTest("Node.js is not installed; skipping JS Stage 4D tests.")

    def _run_stage4_harness(
        self,
        js_code: str,
        *,
        mobile: bool = True,
        reduced_motion: bool = False,
        initial_now_ms: int | None = None,
        client_height: int = 400,
    ) -> dict:
        static_js_posix = STATIC_JS_DIR.replace("\\", "/")
        index_html_path = os.path.join(STATIC_DIR, "index.html").replace("\\", "/")
        mobile_js = "true" if mobile else "false"
        reduced_js = "true" if reduced_motion else "false"
        now_init_js = "null" if initial_now_ms is None else str(initial_now_ms)
        width_val = 375 if mobile else 1280

        wrapped = f"""
const fs = require('fs');
const vm = require('vm');

// Deterministic fake clock, timers, and rAF queue
const RealDate = Date;
let fakeNowMs = {now_init_js} !== null ? {now_init_js} : RealDate.now();
function FakeDate(...args) {{
    if (!(this instanceof FakeDate)) {{
        return new RealDate(fakeNowMs).toString();
    }}
    if (args.length === 0) return new RealDate(fakeNowMs);
    return new RealDate(...args);
}}
FakeDate.now = () => fakeNowMs;
FakeDate.parse = RealDate.parse;
FakeDate.UTC = RealDate.UTC;
FakeDate.prototype = RealDate.prototype;
global.Date = FakeDate;

let nextTimerId = 1;
const activeTimers = new Map();
let setIntervalCallCount = 0;

function fakeSetTimeout(fn, delay = 0) {{
    const id = nextTimerId++;
    activeTimers.set(id, {{ id, fn, delay: Number(delay) || 0, runAt: fakeNowMs + Math.max(0, Number(delay) || 0) }});
    return id;
}}
function fakeClearTimeout(id) {{
    activeTimers.delete(id);
}}
function fakeSetInterval() {{
    setIntervalCallCount += 1;
    return nextTimerId++;
}}
function fakeClearInterval() {{}}

let nextRafId = 1;
const pendingRafs = new Map();
function fakeRequestAnimationFrame(cb) {{
    const id = nextRafId++;
    pendingRafs.set(id, cb);
    return id;
}}
function fakeCancelAnimationFrame(id) {{
    pendingRafs.delete(id);
}}
function flushNextRaf() {{
    const entries = Array.from(pendingRafs.entries());
    if (entries.length === 0) return false;
    const [id, cb] = entries[0];
    pendingRafs.delete(id);
    cb();
    return true;
}}
function flushAllRafs() {{
    let count = 0;
    while (pendingRafs.size > 0 && count < 50) {{
        flushNextRaf();
        count += 1;
    }}
    return count;
}}
function advanceTimersBy(ms) {{
    const targetTime = fakeNowMs + ms;
    while (true) {{
        let earliest = null;
        for (const t of activeTimers.values()) {{
            if (t.runAt <= targetTime && (!earliest || t.runAt < earliest.runAt)) {{
                earliest = t;
            }}
        }}
        if (!earliest) break;
        activeTimers.delete(earliest.id);
        fakeNowMs = earliest.runAt;
        earliest.fn();
    }}
    fakeNowMs = targetTime;
    flushAllRafs();
}}

global.setTimeout = fakeSetTimeout;
global.clearTimeout = fakeClearTimeout;
global.setInterval = fakeSetInterval;
global.clearInterval = fakeClearInterval;

let resizeObserverCalls = 0;
global.ResizeObserver = class {{
    observe() {{ resizeObserverCalls += 1; }}
    unobserve() {{}}
    disconnect() {{}}
}};
global.__ioInstances = [];
global.IntersectionObserver = class {{
    constructor(cb) {{
        this.cb = cb;
        global.__ioInstances.push(this);
    }}
    observe(target) {{ this.target = target; }}
    unobserve() {{}}
    disconnect() {{}}
    trigger(isIntersecting = true) {{
        if (this.cb && this.target) this.cb([{{ target: this.target, isIntersecting }}]);
    }}
}};

class MockElement {{
    constructor(tagName) {{
        this.tagName = (tagName || '').toUpperCase();
        this.children = [];
        this._textContent = '';
        this._innerHTML = '';
        this.value = '';
        this.disabled = false;
        this.hidden = false;
        this.placeholder = '';
        this.title = '';
        this.src = '';
        this.complete = false;
        this.naturalWidth = 0;
        this.readyState = 0;
        this.isContentEditable = false;
        this.selectionStart = 0;
        this.selectionEnd = 0;
        this.scrollTop = 0;
        this.clientHeight = {client_height};
        this._scrollHeightOverride = null;
        this._offsetTopOverride = null;
        this._offsetHeightOverride = null;
        this._offsetParentOverride = undefined;
        this.parentNode = null;
        this.dataset = {{}};
        this.attributes = {{}};
        this.listeners = {{}};
        this.onscrollend = null;
        this._rect = {{ top: 0, bottom: {client_height}, left: 0, right: {width_val}, width: {width_val}, height: 0 }};
        this.style = {{
            _props: {{}},
            setProperty: (k, v) => {{ this.style[k] = v; this.style._props[k] = v; }},
            getPropertyValue: (k) => this.style._props[k] || '',
            removeProperty: (k) => {{ delete this.style[k]; delete this.style._props[k]; }}
        }};
        this.classList = {{
            _classes: new Set(),
            add: (...cs) => cs.forEach(c => this.classList._classes.add(c)),
            remove: (...cs) => cs.forEach(c => this.classList._classes.delete(c)),
            contains: (c) => this.classList._classes.has(c),
            toggle: (c, v) => {{
                if (v === undefined) {{
                    if (this.classList.contains(c)) this.classList.remove(c);
                    else this.classList.add(c);
                }} else if (v) {{
                    this.classList.add(c);
                }} else {{
                    this.classList.remove(c);
                }}
            }}
        }};
    }}
    get scrollHeight() {{
        if (typeof this._scrollHeightOverride === 'number') return this._scrollHeightOverride;
        return this.children.reduce((acc, c) => acc + (c.offsetHeight || 0), 0);
    }}
    set scrollHeight(v) {{ this._scrollHeightOverride = v; }}
    get offsetTop() {{
        if (typeof this._offsetTopOverride === 'number') return this._offsetTopOverride;
        if (!this.parentNode) return 0;
        let top = 0;
        for (const sibling of this.parentNode.children) {{
            if (sibling === this) break;
            top += sibling.offsetHeight || 0;
        }}
        return top;
    }}
    set offsetTop(v) {{ this._offsetTopOverride = v; }}
    get offsetHeight() {{
        if (typeof this._offsetHeightOverride === 'number') return this._offsetHeightOverride;
        if (this.classList.contains('chat-date-separator')) return 28;
        if (this.classList.contains('msg')) {{
            let h = 44;
            if (this.querySelector('.msg-reactions')) h += 24;
            if (this.querySelector('.msg-youtube-card')) h += 160;
            const img = this.querySelector('img');
            if (img) h += img.classList.contains('loading') ? 150 : (img._loadedHeight || 290);
            const vid = this.querySelector('video');
            if (vid) h += vid.classList.contains('loading') ? 150 : (vid._loadedHeight || 270);
            if (this.dataset.isDeleted === 'true') h = 38;
            return h;
        }}
        return 0;
    }}
    set offsetHeight(v) {{ this._offsetHeightOverride = v; }}
    get offsetParent() {{
        if (this._offsetParentOverride !== undefined) return this._offsetParentOverride;
        return this.parentNode;
    }}
    set offsetParent(v) {{ this._offsetParentOverride = v; }}
    set textContent(val) {{ this._textContent = String(val == null ? '' : val); this.children = []; }}
    get textContent() {{ return this.children.length ? this.children.map(c => c.textContent).join('') : this._textContent; }}
    set innerText(val) {{ this.textContent = val; }}
    get innerText() {{ return this.textContent; }}
    set innerHTML(val) {{ this._innerHTML = String(val == null ? '' : val); this.children = []; this._textContent = ''; }}
    get innerHTML() {{ return this._innerHTML; }}
    set className(val) {{
        this._className = val;
        this.classList._classes = new Set((val || '').split(/\\s+/).filter(Boolean));
    }}
    get className() {{ return Array.from(this.classList._classes).join(' '); }}
    setAttribute(k, v) {{ this.attributes[k] = String(v); }}
    getAttribute(k) {{ return this.attributes[k] !== undefined ? this.attributes[k] : null; }}
    removeAttribute(k) {{ delete this.attributes[k]; }}
    appendChild(child) {{
        if (!child) return null;
        this.children.push(child);
        child.parentNode = this;
        return child;
    }}
    insertBefore(newNode, refNode) {{
        if (!newNode) return null;
        if (!refNode) return this.appendChild(newNode);
        const idx = this.children.indexOf(refNode);
        if (idx === -1) return this.appendChild(newNode);
        this.children.splice(idx, 0, newNode);
        newNode.parentNode = this;
        return newNode;
    }}
    insertAdjacentElement(pos, el) {{
        if (pos === 'afterend' && this.parentNode) {{
            const idx = this.parentNode.children.indexOf(this);
            this.parentNode.children.splice(idx + 1, 0, el);
            el.parentNode = this.parentNode;
        }}
    }}
    replaceWith(el) {{
        if (!this.parentNode) return;
        const idx = this.parentNode.children.indexOf(this);
        if (idx !== -1) {{
            this.parentNode.children.splice(idx, 1, el);
            el.parentNode = this.parentNode;
            this.parentNode = null;
        }}
    }}
    remove() {{
        if (this.parentNode && Array.isArray(this.parentNode.children)) {{
            this.parentNode.children = this.parentNode.children.filter(c => c !== this);
        }}
        this.parentNode = null;
    }}
    contains(node) {{
        let cur = node;
        while (cur) {{
            if (cur === this) return true;
            cur = cur.parentNode;
        }}
        return false;
    }}
    closest(sel) {{
        if (sel.startsWith('.') && this.classList.contains(sel.slice(1))) return this;
        return this.parentNode ? this.parentNode.closest(sel) : null;
    }}
    addEventListener(e, fn) {{
        this.listeners[e] = this.listeners[e] || [];
        this.listeners[e].push(fn);
    }}
    dispatch(e, payload = {{}}) {{
        const ev = Object.assign({{
            type: e,
            target: this,
            preventDefault: () => {{ ev.defaultPrevented = true; }},
            stopPropagation: () => {{ ev.propagationStopped = true; }}
        }}, payload);
        (this.listeners[e] || []).forEach(fn => fn(ev));
        return ev;
    }}
    focus() {{
        globalDocument.activeElement = this;
        this.dispatch('focus');
    }}
    blur() {{
        if (globalDocument.activeElement === this) globalDocument.activeElement = null;
        this.dispatch('blur');
    }}
    pause() {{}}
    setSelectionRange(start, end) {{
        this.selectionStart = start;
        this.selectionEnd = end;
    }}
    scrollTo(optsOrX, y) {{
        global.__scrollToCalls.push(optsOrX);
        if (typeof optsOrX === 'object' && optsOrX !== null) {{
            if (typeof optsOrX.top === 'number') this.scrollTop = optsOrX.top;
        }} else if (typeof y === 'number') {{
            this.scrollTop = y;
        }}
    }}
    scrollIntoView(opts) {{
        global.__scrollIntoViewCalls.push({{ el: this, opts }});
        if (this.parentNode === messagesEl) {{
            messagesEl.scrollTop = Math.max(0, this.offsetTop - Math.floor(messagesEl.clientHeight / 2));
        }}
    }}
    getBoundingClientRect() {{
        if (this.parentNode === messagesEl) {{
            return {{
                top: this.offsetTop - messagesEl.scrollTop,
                bottom: (this.offsetTop + this.offsetHeight) - messagesEl.scrollTop,
                height: this.offsetHeight,
                left: 0,
                right: {width_val},
                width: {width_val}
            }};
        }}
        return this._rect;
    }}
    _matches(selector) {{
        const attrMatch = selector.match(/^(\\.[a-zA-Z0-9_-]+)?\\[data-message-id="([^"]+)"\\]$/);
        if (attrMatch) {{
            const clsOk = !attrMatch[1] || this.classList.contains(attrMatch[1].slice(1));
            return clsOk && String(this.dataset.messageId || '') === attrMatch[2];
        }}
        const dateAttrMatch = selector.match(/^(\\.[a-zA-Z0-9_-]+)?\\[data-date-key="([^"]+)"\\]$/);
        if (dateAttrMatch) {{
            const clsOk = !dateAttrMatch[1] || this.classList.contains(dateAttrMatch[1].slice(1));
            return clsOk && String(this.dataset.dateKey || '') === dateAttrMatch[2];
        }}
        if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
        return this.tagName === selector.toUpperCase();
    }}
    querySelectorAll(selector) {{
        const results = [];
        const walk = (el) => {{
            if (el._matches(selector)) results.push(el);
            for (const c of el.children) walk(c);
        }};
        for (const c of this.children) walk(c);
        return results;
    }}
    getElementsByClassName(cls) {{
        return this.querySelectorAll('.' + cls);
    }}
    querySelector(selector) {{
        return this.querySelectorAll(selector)[0] || null;
    }}
}}

const elementsById = {{}};
const ensureEl = (id, tag = 'div') => {{
    if (!elementsById[id]) {{
        elementsById[id] = new MockElement(tag);
        elementsById[id].id = id;
    }}
    return elementsById[id];
}};

const chatAreaEl = new MockElement('div');
chatAreaEl.className = 'chat-area';
const headerEl = new MockElement('div');
headerEl.className = 'chat-header';
headerEl._rect = {{ top: 0, bottom: {90 if mobile else 60}, left: 0, right: {width_val}, width: {width_val}, height: {90 if mobile else 60} }};
const inputAreaEl = new MockElement('div');
inputAreaEl.className = 'input-area';
inputAreaEl._rect = {{ top: 664, bottom: 720, left: 0, right: {width_val}, width: {width_val}, height: 56 }};
const emojiHostEl = ensureEl('emoji-picker-host', 'div');
const messagesEl = ensureEl('messages', 'div');
messagesEl.className = 'messages';
const datePillEl = ensureEl('floating-date-pill', 'div');
datePillEl.className = 'floating-date-pill';
const datePillTextEl = ensureEl('floating-date-pill-text', 'span');
datePillEl.appendChild(datePillTextEl);
const newMsgBtnEl = ensureEl('new-messages-indicator', 'button');
newMsgBtnEl.className = 'new-messages-indicator';
newMsgBtnEl.hidden = true;
const newMsgBadgeEl = ensureEl('new-messages-badge', 'span');
newMsgBtnEl.appendChild(newMsgBadgeEl);

const docListeners = {{}};
const winListeners = {{}};
const vvListeners = {{}};

const globalDocument = {{
    readyState: 'complete',
    visibilityState: 'visible',
    activeElement: null,
    body: new MockElement('body'),
    documentElement: new MockElement('html'),
    createElement: (tag) => new MockElement(tag),
    getElementById: (id) => ensureEl(id, id === 'msg-input' ? 'textarea' : 'div'),
    querySelectorAll: (sel) => messagesEl.querySelectorAll(sel),
    querySelector: (sel) => {{
        if (sel === '.chat-area') return chatAreaEl;
        if (sel === '.input-area') return inputAreaEl;
        if (sel === '.chat-area .chat-header') return headerEl;
        if (sel.startsWith('.msg[data-message-id=')) return messagesEl.querySelector(sel);
        return null;
    }},
    addEventListener: (e, fn) => {{
        docListeners[e] = docListeners[e] || [];
        docListeners[e].push(fn);
    }}
}};

const visualViewportMock = {{
    height: 720,
    offsetTop: 0,
    pageTop: 0,
    addEventListener: (e, fn) => {{
        vvListeners[e] = vvListeners[e] || [];
        vvListeners[e].push(fn);
    }}
}};

global.__scrollToCalls = [];
global.__scrollIntoViewCalls = [];
global.__sentWsFrames = [];
global.__toasts = [];

global.window = {{
    innerWidth: {width_val},
    innerHeight: 720,
    scrollY: 0,
    scrollX: 0,
    location: {{ origin: 'http://localhost:8000', protocol: 'http:', host: 'localhost:8000' }},
    matchMedia: (q) => ({{
        matches: q === '(prefers-reduced-motion: reduce)'
            ? {reduced_js}
            : ((q === '(pointer: coarse)' || q === '(hover: none)') ? {mobile_js} : false)
    }}),
    getComputedStyle: () => ({{ maxHeight: '128px' }}),
    scrollTo: (x, y) => {{ global.window.scrollX = x; global.window.scrollY = y; }},
    addEventListener: (e, fn) => {{
        winListeners[e] = winListeners[e] || [];
        winListeners[e].push(fn);
    }},
    requestAnimationFrame: fakeRequestAnimationFrame,
    cancelAnimationFrame: fakeCancelAnimationFrame,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    visualViewport: visualViewportMock
}};
global.navigator = {{ maxTouchPoints: {5 if mobile else 0} }};
global.document = globalDocument;
global.WebSocket = class MockWebSocket {{
    constructor(url) {{
        this.url = url;
        this.readyState = 0;
        global.__lastWebSocket = this;
    }}
    send(raw) {{ global.__sentWsFrames.push(JSON.parse(raw)); }}
    close() {{ this.readyState = 3; }}
}};
global.WebSocket.OPEN = 1;
global.WebSocket.CONNECTING = 0;

global.FormData = class MockFormData {{
    constructor() {{ this._fields = []; }}
    append(k, v, n) {{ this._fields.push([k, v, n]); }}
}};
global.XMLHttpRequest = class MockXHR {{
    constructor() {{
        this.headers = {{}};
        this.upload = {{}};
        this.status = 200;
        this.responseText = JSON.stringify({{ url: '/uploads/mock.png', filename: 'mock.png' }});
        global.__lastXhr = this;
    }}
    open(method, url) {{ this.method = method; this.url = url; }}
    setRequestHeader(k, v) {{ this.headers[k] = v; }}
    send() {{}}
}};

global.token = 'test-token';
global.currentUser = 'alice';
global.currentFriend = null;
global.currentTab = 'chats';
global.currentSection = 'chats';
global.shouldReconnectWs = true;
global.reconnectTimer = null;
global.presenceRefreshTimer = null;
global.isRegisterMode = false;
global.ws = {{ readyState: 1, send: (raw) => global.__sentWsFrames.push(JSON.parse(raw)), close: () => {{}} }};
global.showToast = (msg, type) => global.__toasts.push({{ msg, type }});
global.loadSidebar = () => {{}};
global.invalidateSessionGeneration = () => {{}};
global.resetPeopleWorkspaceState = () => {{}};
global.clearHomeWorkspace = () => {{}};
global.stopPresenceRefresh = () => {{}};
global.revokeSecureMediaCache = () => {{}};
global.seedSecureMediaCache = () => {{}};
global.cancelVoiceRecording = () => {{}};
global.cancelVoicePreview = () => {{}};
global.stopAllPlayingAudios = () => {{}};
global.navigateToSection = () => true;

ensureEl('msg-input', 'textarea').disabled = true;
ensureEl('send-btn', 'button').disabled = true;
ensureEl('emoji-btn', 'button');
ensureEl('voice-record-bar', 'div').style.display = 'none';
ensureEl('voice-preview-tray', 'div').style.display = 'none';
ensureEl('edit-mode-banner', 'div').style.display = 'none';
ensureEl('reply-mode-banner', 'div').style.display = 'none';
ensureEl('chat-search-overlay', 'div').style.display = 'none';
ensureEl('chat-header-menu-dropdown', 'div').style.display = 'none';
ensureEl('image-lightbox-modal', 'div').style.display = 'none';

vm.runInThisContext(fs.readFileSync('{static_js_posix}/utils.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/chat.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/websocket.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/upload.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/auth.js', 'utf8'));

// Load inline showChatView / showListView and emoji module helper from index.html
const htmlContent = fs.readFileSync('{index_html_path}', 'utf8');
const showListStart = htmlContent.indexOf('function showListView()');
const showListEnd = htmlContent.indexOf('// --- UTILS ---', showListStart);
if (showListStart === -1 || showListEnd === -1) throw new Error('Could not find showListView in index.html');
vm.runInThisContext(htmlContent.slice(showListStart, showListEnd));

// Helper for simulating user scroll on #messages
global.__simulateUserScroll = (nextTop, inputEvt = 'wheel') => {{
    messagesEl.dispatch(inputEvt);
    messagesEl.scrollTop = nextTop;
    messagesEl.dispatch('scroll');
    flushAllRafs();
}};

vm.runInThisContext({json.dumps(js_code)});
if (!global.__waitForAsync) process.exit(0);
"""
        proc = subprocess.run(
            ["node", "-e", wrapped],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Node execution failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
        return json.loads(lines[-1])

    def test_1_initial_and_reconnect_hydration(self):
        """Category 1: Initial hydration suppresses badge/coalesces bottom scroll; reconnect preserves DOM, scrollTop, and badge."""
        code = """
        // 1A. Empty conversation leaves floating date pill & new-message indicator hidden
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        flushAllRafs();
        const emptyInitialMode = messageScrollState.hydrationMode;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        const pillHiddenWhenEmpty = !datePillEl.classList.contains('is-visible') && datePillTextEl.textContent === '';
        const midnightTimerScheduled = activeTimers.has(messageScrollState.midnightRefreshTimer);
        const intervalCallsZero = setIntervalCallCount === 0;

        // 1B. Initial WS history burst (20 messages) during quiet period
        for (let i = 1; i <= 20; i++) {
            handleSocketMessage({ data: JSON.stringify({
                id: i, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
                text: 'Hist ' + i, timestamp: '2026-06-15T10:00:0' + (i % 9) + 'Z',
                status: 'read', is_deleted: false, reactions: []
            })});
        }
        const rafQueuedAfterBurst = pendingRafs.size; // coalesced to 1 rAF
        flushAllRafs();
        const scrolledBottomDuringHydration = messagesEl.scrollTop === messagesEl.scrollHeight;
        const unreadDuringHydration = messageScrollState.unreadNewCount;
        const badgeHiddenDuringHydration = newMsgBtnEl.hidden === true;

        // Quiet period expires cleanly
        advanceTimersBy(160);
        const settledMode = messageScrollState.hydrationMode;

        // 1C. User scrolls up to read older history, receives 1 live msg -> unreadCount = 1, scrollTop stays 120
        __simulateUserScroll(120, 'touchstart');
        handleSocketMessage({ data: JSON.stringify({
            id: 21, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live unread', timestamp: '2026-06-15T10:05:00Z',
            status: 'sent', is_deleted: false, reactions: []
        })});
        const countBeforeReconnect = messageScrollState.unreadNewCount;
        const topBeforeReconnect = messagesEl.scrollTop;

        // 1D. Simulate WS drop and reconnect -> ws.onopen triggers 'reconnect' hydration without clearing DOM or count
        ws = null;
        connectWebSocket();
        const sock = global.__lastWebSocket;
        sock.readyState = 1;
        ws = sock;
        sock.onopen();
        const reconnectMode = messageScrollState.hydrationMode;
        const preservedCountDuringReconnect = messagesEl.querySelectorAll('.msg').length;

        // Server replays IDs 1..21 plus new ID 22 missed offline
        for (let i = 1; i <= 21; i++) {
            handleSocketMessage({ data: JSON.stringify({
                id: i, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
                text: i === 21 ? 'Live unread' : 'Hist ' + i,
                timestamp: '2026-06-15T10:05:00Z', status: 'sent', is_deleted: false, reactions: []
            })});
        }
        handleSocketMessage({ data: JSON.stringify({
            id: 22, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Missed offline', timestamp: '2026-06-15T10:06:00Z',
            status: 'sent', is_deleted: false, reactions: []
        })});
        advanceTimersBy(160);

        const totalMsgsAfterReconnect = messagesEl.querySelectorAll('.msg').length;
        const topAfterReconnect = messagesEl.scrollTop;
        const countAfterReconnect = messageScrollState.unreadNewCount;

        console.log(JSON.stringify({
            emptyInitialMode, pillHiddenWhenEmpty, midnightTimerScheduled, intervalCallsZero,
            rafQueuedAfterBurst, scrolledBottomDuringHydration, unreadDuringHydration,
            badgeHiddenDuringHydration, settledMode, countBeforeReconnect, topBeforeReconnect,
            reconnectMode, preservedCountDuringReconnect, totalMsgsAfterReconnect,
            topAfterReconnect, countAfterReconnect
        }));
        """
        res = self._run_stage4_harness(code, initial_now_ms=1781520000000)
        self.assertEqual(res["emptyInitialMode"], "initial")
        self.assertTrue(res["pillHiddenWhenEmpty"])
        self.assertTrue(res["midnightTimerScheduled"])
        self.assertTrue(res["intervalCallsZero"])
        self.assertEqual(res["rafQueuedAfterBurst"], 1)
        self.assertTrue(res["scrolledBottomDuringHydration"])
        self.assertEqual(res["unreadDuringHydration"], 0)
        self.assertTrue(res["badgeHiddenDuringHydration"])
        self.assertEqual(res["settledMode"], "none")
        self.assertEqual(res["countBeforeReconnect"], 1)
        self.assertEqual(res["topBeforeReconnect"], 120)
        self.assertEqual(res["reconnectMode"], "reconnect")
        self.assertEqual(res["preservedCountDuringReconnect"], 21)
        self.assertEqual(res["totalMsgsAfterReconnect"], 22)
        self.assertEqual(res["topAfterReconnect"], 120)
        self.assertEqual(res["countAfterReconnect"], 2)

    def test_2_programmatic_scroll_lifecycle_and_user_cancellation(self):
        """Category 2: Programmatic scroll stays active past single rAF; user upward input across modalities cancels and wins."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 25; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);

        // User reads history and receives unread message
        __simulateUserScroll(100, 'wheel');
        addMessage('bob', 'Bob', 'New 26', null, '2026-06-15T10:01:00Z', '26', 'sent');
        const unreadBeforeJump = messageScrollState.unreadNewCount;

        // 2A. Programmatic smooth jump (jumpToMessageById) persists across multiple rAF + scroll ticks (>1 rAF)
        jumpToMessageById('10');
        flushAllRafs(); // 1 rAF passed -> programmaticScroll MUST still be active!
        const activeAfter1Raf = messageScrollState.programmaticScroll.active;
        const kindDuringJump = messageScrollState.programmaticScroll.kind;
        messagesEl.dispatch('scroll'); // smooth frame 1
        advanceTimersBy(50);
        messagesEl.dispatch('scroll'); // smooth frame 2 (idleTimer resets)
        const activeAt100ms = messageScrollState.programmaticScroll.active;
        advanceTimersBy(130); // idleTimer completes cleanly
        const activeAfterIdle = messageScrollState.programmaticScroll.active;
        const unreadAfterJump = messageScrollState.unreadNewCount;
        const pinnedAfterJumpToOld = messageScrollState.isUserPinnedBottom;

        // 2B. User cancels active smooth programmatic bottom-scroll via touch/wheel/pointer/keydown
        const cancelResults = [];
        for (const evt of ['touchstart', 'wheel', 'pointerdown', 'keydown']) {
            scrollMessagesToBottom({ smooth: true });
            const wasActiveBeforeCancel = messageScrollState.programmaticScroll.active;
            if (evt === 'keydown') {
                // While focused on #msg-input, ArrowUp must NOT cancel; when blurred/on messages, it DOES cancel
                const input = document.getElementById('msg-input');
                input.focus();
                docListeners['keydown'].forEach(fn => fn({ key: 'ArrowUp' }));
                const stillActiveWhenInputFocused = messageScrollState.programmaticScroll.active;
                input.blur();
                messagesEl.focus();
                messagesEl.dispatch('keydown', { key: 'ArrowUp' });
                cancelResults.push({ evt, wasActiveBeforeCancel, stillActiveWhenInputFocused, cancelledAfter: !messageScrollState.programmaticScroll.active });
            } else {
                messagesEl.dispatch(evt);
                cancelResults.push({ evt, wasActiveBeforeCancel, cancelledAfter: !messageScrollState.programmaticScroll.active });
            }
            messagesEl.scrollTop = 150;
            messagesEl.dispatch('scroll');
            flushAllRafs();
        }
        const pinnedAfterUserCancelAndScrollUp = messageScrollState.isUserPinnedBottom;

        // 2C. Hard maxTimer (800ms) safety guarantees termination even under continuous scroll events
        scrollMessagesToBottom({ smooth: true });
        for (let t = 0; t < 7; t++) {
            advanceTimersBy(100);
            messagesEl.dispatch('scroll');
        }
        const activeBeforeMax = messageScrollState.programmaticScroll.active;
        advanceTimersBy(120);
        const activeAfterMax = messageScrollState.programmaticScroll.active;

        console.log(JSON.stringify({
            unreadBeforeJump, activeAfter1Raf, kindDuringJump, activeAt100ms,
            activeAfterIdle, unreadAfterJump, pinnedAfterJumpToOld,
            cancelResults, pinnedAfterUserCancelAndScrollUp,
            activeBeforeMax, activeAfterMax
        }));
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["unreadBeforeJump"], 1)
        self.assertTrue(res["activeAfter1Raf"])
        self.assertEqual(res["kindDuringJump"], "jump-target")
        self.assertTrue(res["activeAt100ms"])
        self.assertFalse(res["activeAfterIdle"])
        self.assertEqual(res["unreadAfterJump"], 1)
        self.assertFalse(res["pinnedAfterJumpToOld"])
        for cr in res["cancelResults"]:
            self.assertTrue(cr["wasActiveBeforeCancel"], f"Expected active before {cr['evt']}")
            self.assertTrue(cr["cancelledAfter"], f"Expected cancel on {cr['evt']}")
            if cr["evt"] == "keydown":
                self.assertTrue(cr["stillActiveWhenInputFocused"])
        self.assertFalse(res["pinnedAfterUserCancelAndScrollUp"])
        self.assertTrue(res["activeBeforeMax"])
        self.assertFalse(res["activeAfterMax"])

    def test_3_explicit_outgoing_sends_and_delayed_echo(self):
        """Category 3: Accepted text/upload/voice sends clear unread and pin; failed WS sends do not; delayed own echo respects user scroll-up."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 25; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);

        // Scroll up and accumulate unread
        __simulateUserScroll(80, 'wheel');
        addMessage('bob', 'Bob', 'Unread 1', null, '2026-06-15T10:01:00Z', '26', 'sent');

        // 3A. Failed WS send() must NOT scroll or clear unread
        const origWs = ws;
        ws = { readyState: 3, send: () => {}, close: () => {} };
        const input = document.getElementById('msg-input');
        input.value = 'Unsent draft';
        send();
        const topAfterFailedSend = messagesEl.scrollTop;
        const unreadAfterFailedSend = messageScrollState.unreadNewCount;
        const pinnedAfterFailedSend = messageScrollState.isUserPinnedBottom;

        // 3B. Accepted explicit send() -> clears unread & immediately scrolls bottom (note: queued to open WS, not yet server-echoed)
        ws = origWs;
        send();
        const topAfterAcceptedSend = messagesEl.scrollTop;
        const maxScrollAfterSend = messagesEl.scrollHeight;
        const unreadAfterAcceptedSend = messageScrollState.unreadNewCount;
        const pinnedAfterAcceptedSend = messageScrollState.isUserPinnedBottom;

        // 3C. User immediately scrolls UP before server echo returns -> delayed echo must NOT pull them back down!
        __simulateUserScroll(100, 'touchstart');
        handleSocketMessage({ data: JSON.stringify({
            id: 27, type: 'chat', sender: 'alice', sender_display_name: 'Alice',
            text: 'Unsent draft', timestamp: '2026-06-15T10:02:00Z',
            status: 'sent', is_deleted: false, reactions: []
        })});
        flushAllRafs();
        const topAfterDelayedEchoWhileReadingHistory = messagesEl.scrollTop;
        const pinnedAfterDelayedEchoWhileReadingHistory = messageScrollState.isUserPinnedBottom;

        // 3D. Upload send (startUpload) & Voice send (startVoiceUpload) accepted vs failed WS paths
        currentUploadFile = { name: 'pic.png', size: 1024, type: 'image/png' };
        currentUploadState = 'previewing';
        // Read unread while scrolled up, send upload with open WS -> clears unread & pins bottom
        addMessage('bob', 'Bob', 'Unread 2', null, '2026-06-15T10:03:00Z', '28', 'sent');
        const unreadBeforeUpload = messageScrollState.unreadNewCount;
        startUpload();
        global.__lastXhr.status = 200;
        global.__lastXhr.responseText = JSON.stringify({ url: '/uploads/pic.png', filename: 'pic.png' });
        global.__lastXhr.onload();
        const unreadAfterUpload = messageScrollState.unreadNewCount;
        const topAfterUpload = messagesEl.scrollTop;
        const maxAfterUpload = messagesEl.scrollHeight;

        // Spy on explicit send hook while preserving real behavior
        let acceptHookCalls = 0;
        const origAcceptFn = onExplicitMessageSendAccepted;
        onExplicitMessageSendAccepted = () => {
            acceptHookCalls += 1;
            return origAcceptFn();
        };

        // Scroll up again, accumulate unread, then voice send when WS closed -> preserves unread & scrollTop
        __simulateUserScroll(90, 'wheel');
        addMessage('bob', 'Bob', 'Unread 3', null, '2026-06-15T10:04:00Z', '29', 'sent');
        const unreadBeforeFailedVoice = messageScrollState.unreadNewCount;
        const acceptCallsBeforeFailedVoice = acceptHookCalls;
        ws = { readyState: 3, send: () => {}, close: () => {} };
        voiceRecordedBlob = { size: 512, type: 'audio/webm' };
        voiceUploadState = 'previewing';
        document.getElementById('voice-preview-tray').style.display = 'flex';
        startVoiceUpload();
        global.__lastXhr.status = 200;
        global.__lastXhr.responseText = JSON.stringify({ url: '/uploads/v_fail.webm' });
        global.__lastXhr.onload();
        const unreadAfterFailedVoiceSend = messageScrollState.unreadNewCount;
        const topAfterFailedVoiceSend = messagesEl.scrollTop;
        const pinnedAfterFailedVoiceSend = messageScrollState.isUserPinnedBottom;
        const acceptCallsAfterFailedVoice = acceptHookCalls;

        // Successful voice send (open WS -> sendSocketPayload returns true): invokes onExplicitMessageSendAccepted(), clears unread, hides indicator, pins bottom, cleans preview tray
        ws = origWs;
        __simulateUserScroll(85, 'touchstart');
        addMessage('bob', 'Bob', 'Unread 4', null, '2026-06-15T10:05:00Z', '30', 'sent');
        const unreadBeforeSuccessVoice = messageScrollState.unreadNewCount;
        const indicatorVisibleBeforeSuccessVoice = !newMsgBtnEl.hidden && newMsgBtnEl.classList.contains('is-visible');
        voiceRecordedBlob = { size: 768, type: 'audio/webm' };
        voiceUploadState = 'previewing';
        document.getElementById('voice-preview-tray').style.display = 'flex';
        startVoiceUpload();
        global.__lastXhr.status = 200;
        global.__lastXhr.responseText = JSON.stringify({ url: '/uploads/v_ok.webm' });
        global.__lastXhr.onload();
        const acceptCallsAfterSuccessVoice = acceptHookCalls;
        const unreadAfterSuccessVoiceSend = messageScrollState.unreadNewCount;
        const indicatorHiddenAfterSuccessVoice = newMsgBtnEl.hidden === true && !newMsgBtnEl.classList.contains('is-visible');
        const pinnedAfterSuccessVoiceSend = messageScrollState.isUserPinnedBottom;
        const topAfterSuccessVoiceSend = messagesEl.scrollTop;
        const maxAfterSuccessVoiceSend = messagesEl.scrollHeight;
        const voiceStateAfterSuccessSend = voiceUploadState;
        const voiceBlobClearedAfterSend = voiceRecordedBlob === null;
        const voiceTrayHiddenAfterSend = document.getElementById('voice-preview-tray').style.display === 'none';

        console.log(JSON.stringify({
            topAfterFailedSend, unreadAfterFailedSend, pinnedAfterFailedSend,
            topAfterAcceptedSend, maxScrollAfterSend,
            unreadAfterAcceptedSend, pinnedAfterAcceptedSend,
            topAfterDelayedEchoWhileReadingHistory, pinnedAfterDelayedEchoWhileReadingHistory,
            unreadBeforeUpload, unreadAfterUpload, topAfterUpload, maxAfterUpload,
            unreadBeforeFailedVoice, unreadAfterFailedVoiceSend, topAfterFailedVoiceSend,
            pinnedAfterFailedVoiceSend, acceptCallsBeforeFailedVoice, acceptCallsAfterFailedVoice,
            unreadBeforeSuccessVoice, indicatorVisibleBeforeSuccessVoice,
            acceptCallsAfterSuccessVoice, unreadAfterSuccessVoiceSend,
            indicatorHiddenAfterSuccessVoice, pinnedAfterSuccessVoiceSend,
            topAfterSuccessVoiceSend, maxAfterSuccessVoiceSend,
            voiceStateAfterSuccessSend, voiceBlobClearedAfterSend, voiceTrayHiddenAfterSend
        }));
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["topAfterFailedSend"], 80)
        self.assertEqual(res["unreadAfterFailedSend"], 1)
        self.assertFalse(res["pinnedAfterFailedSend"])
        self.assertEqual(res["topAfterAcceptedSend"], res["maxScrollAfterSend"])
        self.assertEqual(res["unreadAfterAcceptedSend"], 0)
        self.assertTrue(res["pinnedAfterAcceptedSend"])
        self.assertEqual(res["topAfterDelayedEchoWhileReadingHistory"], 100)
        self.assertFalse(res["pinnedAfterDelayedEchoWhileReadingHistory"])
        self.assertEqual(res["unreadBeforeUpload"], 1)
        self.assertEqual(res["unreadAfterUpload"], 0)
        self.assertEqual(res["topAfterUpload"], res["maxAfterUpload"])
        self.assertEqual(res["unreadBeforeFailedVoice"], 1)
        self.assertEqual(res["unreadAfterFailedVoiceSend"], 1)
        self.assertEqual(res["topAfterFailedVoiceSend"], 90)
        self.assertFalse(res["pinnedAfterFailedVoiceSend"])
        self.assertEqual(res["acceptCallsAfterFailedVoice"], res["acceptCallsBeforeFailedVoice"])
        self.assertEqual(res["unreadBeforeSuccessVoice"], 2)
        self.assertTrue(res["indicatorVisibleBeforeSuccessVoice"])
        self.assertEqual(res["acceptCallsAfterSuccessVoice"], res["acceptCallsBeforeFailedVoice"] + 1)
        self.assertEqual(res["unreadAfterSuccessVoiceSend"], 0)
        self.assertTrue(res["indicatorHiddenAfterSuccessVoice"])
        self.assertTrue(res["pinnedAfterSuccessVoiceSend"])
        self.assertEqual(res["topAfterSuccessVoiceSend"], res["maxAfterSuccessVoiceSend"])
        self.assertEqual(res["voiceStateAfterSuccessSend"], "idle")
        self.assertTrue(res["voiceBlobClearedAfterSend"])
        self.assertTrue(res["voiceTrayHiddenAfterSend"])

    def test_4_incoming_unread_badge_formatting_and_clearing(self):
        """Category 4: Live incoming pinned vs history unread counts (1..99, 99+), aria-label, and all clear triggers."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 25; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);

        // Live incoming while pinned bottom -> auto-pins, badge stays hidden
        addMessage('bob', 'Bob', 'At bottom', null, '2026-06-15T10:01:00Z', '26', 'sent');
        flushAllRafs();
        const pinnedCount = messageScrollState.unreadNewCount;
        const pinnedTopMatchesBottom = messagesEl.scrollTop === messagesEl.scrollHeight;

        // Scroll up -> accumulate 1, 99, 100 messages -> verify badge formatting & aria-label
        __simulateUserScroll(100, 'wheel');
        addMessage('bob', 'Bob', 'U1', null, '2026-06-15T10:02:00Z', '27', 'sent');
        const badge1 = newMsgBadgeEl.textContent;
        const label1 = newMsgBtnEl.getAttribute('aria-label');
        const visible1 = newMsgBtnEl.classList.contains('is-visible') && !newMsgBtnEl.hidden;

        for (let k = 2; k <= 99; k++) {
            addMessage('bob', 'Bob', 'U' + k, null, '2026-06-15T10:02:00Z', String(26 + k), 'sent');
        }
        const badge99 = newMsgBadgeEl.textContent;
        addMessage('bob', 'Bob', 'U100', null, '2026-06-15T10:02:00Z', '126', 'sent');
        const badge100 = newMsgBadgeEl.textContent;
        const label100 = newMsgBtnEl.getAttribute('aria-label');

        // 4A. Clear by clicking #new-messages-indicator
        newMsgBtnEl.dispatch('click');
        const unreadAfterClick = messageScrollState.unreadNewCount;
        const hiddenAfterClick = newMsgBtnEl.hidden === true;
        const pinnedAfterClick = messageScrollState.isUserPinnedBottom;

        // 4B. Clear by manually scrolling back within <= 80px threshold
        __simulateUserScroll(100, 'wheel');
        addMessage('bob', 'Bob', 'U101', null, '2026-06-15T10:03:00Z', '127', 'sent');
        const nearBottomTarget = messagesEl.scrollHeight - messagesEl.clientHeight - 40;
        __simulateUserScroll(nearBottomTarget, 'touchstart');
        const unreadAfterManualScrollBottom = messageScrollState.unreadNewCount;

        // 4C. Clear by showListView() and logout()
        __simulateUserScroll(100, 'wheel');
        addMessage('bob', 'Bob', 'U102', null, '2026-06-15T10:04:00Z', '128', 'sent');
        showListView();
        const unreadAfterListView = messageScrollState.unreadNewCount;

        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 25; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', 'r' + i, 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);
        __simulateUserScroll(100, 'wheel');
        addMessage('bob', 'Bob', 'BeforeLogout', null, '2026-06-15T10:05:00Z', 'r99', 'sent');
        logout();
        const unreadAfterLogout = messageScrollState.unreadNewCount;
        const hiddenAfterLogout = newMsgBtnEl.hidden === true;

        console.log(JSON.stringify({
            pinnedCount, pinnedTopMatchesBottom,
            badge1, label1, visible1, badge99, badge100, label100,
            unreadAfterClick, hiddenAfterClick, pinnedAfterClick,
            unreadAfterManualScrollBottom, unreadAfterListView,
            unreadAfterLogout, hiddenAfterLogout
        }));
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["pinnedCount"], 0)
        self.assertTrue(res["pinnedTopMatchesBottom"])
        self.assertEqual(res["badge1"], "1")
        self.assertEqual(res["label1"], "Jump to latest messages, 1 new message")
        self.assertTrue(res["visible1"])
        self.assertEqual(res["badge99"], "99")
        self.assertEqual(res["badge100"], "99+")
        self.assertEqual(res["label100"], "Jump to latest messages, 99+ new messages")
        self.assertEqual(res["unreadAfterClick"], 0)
        self.assertTrue(res["hiddenAfterClick"])
        self.assertTrue(res["pinnedAfterClick"])
        self.assertEqual(res["unreadAfterManualScrollBottom"], 0)
        self.assertEqual(res["unreadAfterListView"], 0)
        self.assertEqual(res["unreadAfterLogout"], 0)
        self.assertTrue(res["hiddenAfterLogout"])

    def test_5_anchor_preservation_during_dynamic_height_changes(self):
        """Category 5: Media load, video metadata, reactions, edits, deletes compensate anchor while scrolled up; bottom-pinned re-pins without ResizeObserver."""
        code = """
        global.__waitForAsync = true;
        (async () => {
        global.fetchSecureMediaBlobUrl = () => Promise.resolve('blob:mock');
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });

        // Render 30 messages including image (#2, #4) and video (#3) well above anchor (#10)
        for (let i = 1; i <= 30; i++) {
            const img = (i === 2 || i === 4) ? `/uploads/photo_${i}.png` : null;
            const vid = i === 3 ? '/uploads/clip.mp4' : null;
            addMessage('bob', 'Bob', 'Text ' + i, img, '2026-06-15T10:00:00Z', String(i), 'read', null, '', false, '', null, null, vid);
        }
        // Trigger IntersectionObserver for video #3 and flush promise microtasks for fetchSecureMediaBlobUrl
        global.__ioInstances.forEach(io => io.trigger(true));
        await Promise.resolve();
        await Promise.resolve();
        flushAllRafs();
        advanceTimersBy(160);

        // Image #2 onload while bottom-pinned -> stays pinned at bottom
        const imgMsgPinned = messagesEl.querySelector('.msg[data-message-id="2"]');
        const imgPinned = imgMsgPinned.querySelector('img');
        imgPinned._loadedHeight = 300;
        imgPinned.dispatch('load');
        flushAllRafs();
        const stillPinnedAfterMediaLoad = messagesEl.scrollTop === messagesEl.scrollHeight;

        // Scroll up well into history so message #10 is top anchor (!isUserPinnedBottom)
        const anchorMsg = messagesEl.querySelector('.msg[data-message-id="10"]');
        const desiredViewportOffset = 18;
        __simulateUserScroll(anchorMsg.offsetTop - desiredViewportOffset, 'wheel');
        const initialAnchorScreenTop = anchorMsg.offsetTop - messagesEl.scrollTop;
        const isUnpinnedAtAnchor = !messageScrollState.isUserPinnedBottom;

        // 5A. Image #4 and video #3 finish loading ABOVE anchor -> anchor stays at +18px from viewport top!
        const imgAbove = messagesEl.querySelector('.msg[data-message-id="4"]').querySelector('img');
        imgAbove._loadedHeight = 280;
        imgAbove.dispatch('load');
        const screenTopAfterImageLoad = anchorMsg.offsetTop - messagesEl.scrollTop;

        const vidMsg = messagesEl.querySelector('.msg[data-message-id="3"]');
        const vidEl = vidMsg.querySelector('video');
        vidEl._loadedHeight = 290;
        vidEl.dispatch('loadedmetadata');
        const screenTopAfterVideoLoad = anchorMsg.offsetTop - messagesEl.scrollTop;

        // 5B. Reaction update ABOVE anchor (#5) -> compensates anchor
        updateMessageReactions('5', [{ emoji: '🔥', count: 2, usernames: ['bob', 'alice'] }]);
        const screenTopAfterReaction = anchorMsg.offsetTop - messagesEl.scrollTop;

        // 5C. Edit expanding message ABOVE anchor (#6 with YouTube card) -> compensates anchor
        updateMessageContent('6', 'Check https://youtu.be/dQw4w9WgXcQ', '2026-06-15T10:05:00Z');
        const screenTopAfterEdit = anchorMsg.offsetTop - messagesEl.scrollTop;

        // 5D. Soft delete shrinking video message ABOVE anchor (#3) -> compensates downward cleanly
        updateDeletedMessage('3', 'This message was deleted', '2026-06-15T10:06:00Z');
        const screenTopAfterDelete = anchorMsg.offsetTop - messagesEl.scrollTop;

        console.log(JSON.stringify({
            resizeObserverCalls,
            stillPinnedAfterMediaLoad,
            isUnpinnedAtAnchor,
            initialAnchorScreenTop,
            screenTopAfterImageLoad,
            screenTopAfterVideoLoad,
            screenTopAfterReaction,
            screenTopAfterEdit,
            screenTopAfterDelete
        }));
        })().then(() => process.exit(0)).catch(err => { console.error(err); process.exit(1); });
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["resizeObserverCalls"], 0)
        self.assertTrue(res["stillPinnedAfterMediaLoad"])
        self.assertTrue(res["isUnpinnedAtAnchor"])
        self.assertEqual(res["initialAnchorScreenTop"], 18)
        self.assertEqual(res["screenTopAfterImageLoad"], 18)
        self.assertEqual(res["screenTopAfterVideoLoad"], 18)
        self.assertEqual(res["screenTopAfterReaction"], 18)
        self.assertEqual(res["screenTopAfterEdit"], 18)
        self.assertEqual(res["screenTopAfterDelete"], 18)

    def test_6_viewport_keyboard_and_option_c_resize_behaviour(self):
        """Category 6: Viewport/keyboard/Option C shrink preserves bottom when pinned and reading position when scrolled up."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 25; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);

        // 6A. While bottom-pinned: simulate keyboard opening + Option C emoji picker shrinking #messages.clientHeight (400 -> 180)
        messagesEl.clientHeight = 180;
        visualViewportMock.height = 440;
        vvListeners['resize'].forEach(fn => fn());
        setEmojiPickerOpenState(true);
        flushAllRafs();
        const pinnedAfterShrink = messageScrollState.isUserPinnedBottom;
        const unreadAfterShrink = messageScrollState.unreadNewCount;
        const topAfterShrinkMatchesBottom = messagesEl.scrollTop === messagesEl.scrollHeight;

        // Incoming message still auto-pins and does NOT trigger unread badge
        addMessage('bob', 'Bob', 'After shrink', null, '2026-06-15T10:02:00Z', '26', 'sent');
        flushAllRafs();
        const unreadIncomingWhileShrunk = messageScrollState.unreadNewCount;

        // 6B. While reading older history: resize/emoji toggle MUST preserve scrollTop & NOT pull to bottom
        messagesEl.clientHeight = 400;
        setEmojiPickerOpenState(false);
        __simulateUserScroll(110, 'wheel');
        messagesEl.clientHeight = 180;
        visualViewportMock.height = 440;
        vvListeners['resize'].forEach(fn => fn());
        setEmojiPickerOpenState(true);
        flushAllRafs();
        const topPreservedWhileReadingHistory = messagesEl.scrollTop;
        const stillUnpinnedAfterShrink = !messageScrollState.isUserPinnedBottom;

        console.log(JSON.stringify({
            pinnedAfterShrink, unreadAfterShrink, topAfterShrinkMatchesBottom,
            unreadIncomingWhileShrunk, topPreservedWhileReadingHistory, stillUnpinnedAfterShrink
        }));
        """
        res = self._run_stage4_harness(code, mobile=True)
        self.assertTrue(res["pinnedAfterShrink"])
        self.assertEqual(res["unreadAfterShrink"], 0)
        self.assertTrue(res["topAfterShrinkMatchesBottom"])
        self.assertEqual(res["unreadIncomingWhileShrunk"], 0)
        self.assertEqual(res["topPreservedWhileReadingHistory"], 110)
        self.assertTrue(res["stillUnpinnedAfterShrink"])

    def test_7_floating_date_pill_and_mandatory_midnight_refresh(self):
        """Category 7: Binary-search date pill shows/fades/resumes; midnight one-shot timer and visibilitychange refresh BOTH static separators and floating pill without rebuilding DOM."""
        # Local time: 2026-06-15 23:59:50 in UTC (handled consistently using local Date construction)
        code = """
        // Start explicitly at local 2026-06-15 23:59:50
        const startLocal = new Date(2026, 5, 15, 23, 59, 50, 0);
        fakeNowMs = startLocal.getTime();
        const isoAt = (y, m, d, h) => new Date(y, m - 1, d, h, 15, 0, 0).toISOString();

        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 6; i++) {
            addMessage('bob', 'Bob', 'Old ' + i, null, isoAt(2026, 6, 13, 10 + i), 'o' + i, 'read');
        }
        for (let i = 1; i <= 6; i++) {
            addMessage('bob', 'Bob', 'Yest ' + i, null, isoAt(2026, 6, 14, 10 + i), 'y' + i, 'read');
        }
        for (let i = 1; i <= 6; i++) {
            addMessage('bob', 'Bob', 'Tod ' + i, null, isoAt(2026, 6, 15, 10 + i), 't' + i, 'read');
        }
        flushAllRafs();
        advanceTimersBy(1000); // still before midnight (23:59:51)? Wait: 23:59:51 -> not yet midnight

        // Scroll to Old day -> pill shows '13 June 2026', fades after 1100ms, resumes on next scroll
        const oldMsg = messagesEl.querySelector('.msg[data-message-id="o2"]');
        __simulateUserScroll(oldMsg.offsetTop, 'wheel');
        const labelOld = datePillTextEl.textContent;
        const visibleAfterScroll = datePillEl.classList.contains('is-visible');
        advanceTimersBy(1150);
        const fadedAfter1100 = !datePillEl.classList.contains('is-visible');

        // Scroll to Yesterday -> shows 'Yesterday', scroll to Today -> shows 'Today'
        const yestMsg = messagesEl.querySelector('.msg[data-message-id="y2"]');
        __simulateUserScroll(yestMsg.offsetTop, 'wheel');
        const labelYesterdayBeforeMidnight = datePillTextEl.textContent;

        const todMsg = messagesEl.querySelector('.msg[data-message-id="t2"]');
        __simulateUserScroll(todMsg.offsetTop, 'wheel');
        const labelTodayBeforeMidnight = datePillTextEl.textContent;
        const topBeforeMidnight = messagesEl.scrollTop;

        // Capture existing separator DOM node references to prove ZERO DOM rebuild!
        const sepsBefore = messagesEl.querySelectorAll('.chat-date-separator');
        const sepRef0 = sepsBefore[0];
        const sepRef1 = sepsBefore[1];
        const sepRef2 = sepsBefore[2];
        const sepTextsBefore = sepsBefore.map(s => s.querySelector('span').textContent);

        // Advance across local midnight (remaining ~9.05s from 23:59:51.150 -> past 00:00:00.050)
        advanceTimersBy(12000);

        const sepsAfterMidnight = messagesEl.querySelectorAll('.chat-date-separator');
        const domNodesPreservedMidnight = (sepsAfterMidnight[0] === sepRef0 && sepsAfterMidnight[1] === sepRef1 && sepsAfterMidnight[2] === sepRef2);
        const sepTextsAfterMidnight = sepsAfterMidnight.map(s => s.querySelector('span').textContent);
        const floatingLabelAfterMidnight = datePillTextEl.textContent;
        const scrollTopPreservedMidnight = messagesEl.scrollTop === topBeforeMidnight;
        const nextMidnightScheduled = activeTimers.has(messageScrollState.midnightRefreshTimer);

        // Simulate device sleep past another midnight -> visibilitychange -> 'visible' refreshes both!
        fakeNowMs = new Date(2026, 5, 17, 9, 0, 0, 0).getTime();
        globalDocument.visibilityState = 'visible';
        docListeners['visibilitychange'].forEach(fn => fn());

        const sepTextsAfterVisibility = messagesEl.querySelectorAll('.chat-date-separator').map(s => s.querySelector('span').textContent);
        const floatingLabelAfterVisibility = datePillTextEl.textContent;
        const setIntervalUnused = setIntervalCallCount === 0;

        console.log(JSON.stringify({
            labelOld, visibleAfterScroll, fadedAfter1100,
            labelYesterdayBeforeMidnight, labelTodayBeforeMidnight,
            sepTextsBefore, domNodesPreservedMidnight, sepTextsAfterMidnight,
            floatingLabelAfterMidnight, scrollTopPreservedMidnight, nextMidnightScheduled,
            sepTextsAfterVisibility, floatingLabelAfterVisibility, setIntervalUnused
        }));
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["labelOld"], "13 June 2026")
        self.assertTrue(res["visibleAfterScroll"])
        self.assertTrue(res["fadedAfter1100"])
        self.assertEqual(res["labelYesterdayBeforeMidnight"], "Yesterday")
        self.assertEqual(res["labelTodayBeforeMidnight"], "Today")
        self.assertEqual(res["sepTextsBefore"], ["13 June 2026", "Yesterday", "Today"])
        self.assertTrue(res["domNodesPreservedMidnight"])
        self.assertEqual(res["sepTextsAfterMidnight"], ["13 June 2026", "14 June 2026", "Yesterday"])
        self.assertEqual(res["floatingLabelAfterMidnight"], "Yesterday")
        self.assertTrue(res["scrollTopPreservedMidnight"])
        self.assertTrue(res["nextMidnightScheduled"])
        self.assertEqual(res["sepTextsAfterVisibility"], ["13 June 2026", "14 June 2026", "15 June 2026"])
        self.assertEqual(res["floatingLabelAfterVisibility"], "15 June 2026")
        self.assertTrue(res["setIntervalUnused"])

        # Deterministic local-midnight December 1 -> December 2 -> December 3 transition check
        dec_code = """
        // Start on local 2026-12-02 23:59:50
        fakeNowMs = new Date(2026, 11, 2, 23, 59, 50, 0).getTime();
        const localIso = (y, m, d, h) => new Date(y, m - 1, d, h, 10, 0, 0).toISOString();

        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        for (let i = 1; i <= 8; i++) {
            addMessage('carol', 'Carol', 'Dec1 #' + i, null, localIso(2026, 12, 1, 9 + i), 'd1_' + i, 'read');
        }
        for (let i = 1; i <= 8; i++) {
            addMessage('carol', 'Carol', 'Dec2 #' + i, null, localIso(2026, 12, 2, 9 + i), 'd2_' + i, 'read');
        }
        flushAllRafs();
        advanceTimersBy(200);

        // Before midnight on Dec 2: scroll to Dec 2 message while inspecting static separators
        const dec2Msg = messagesEl.querySelector('.msg[data-message-id="d2_2"]');
        __simulateUserScroll(dec2Msg.offsetTop, 'wheel');
        const pillBeforeMidnight = datePillTextEl.textContent;
        const decSepsBefore = messagesEl.querySelectorAll('.chat-date-separator');
        const decSepRef0 = decSepsBefore[0];
        const decSepRef1 = decSepsBefore[1];
        const decMsgsCountBefore = messagesEl.querySelectorAll('.msg').length;
        const decSepLabelsBefore = decSepsBefore.map(s => s.querySelector('span').textContent);
        const topBeforeDecMidnight = messagesEl.scrollTop;

        // 1) Fire scheduled one-shot midnight timer across Dec 2 -> Dec 3
        advanceTimersBy(11000);
        const decSepsAfterTimer = messagesEl.querySelectorAll('.chat-date-separator');
        const decNodesRetainedTimer = (decSepsAfterTimer[0] === decSepRef0 && decSepsAfterTimer[1] === decSepRef1);
        const decMsgsCountAfterTimer = messagesEl.querySelectorAll('.msg').length;
        const decSepLabelsAfterTimer = decSepsAfterTimer.map(s => s.querySelector('span').textContent);
        const pillAfterDec3Timer = datePillTextEl.textContent;
        const topUnchangedTimer = messagesEl.scrollTop === topBeforeDecMidnight;
        const nextMidnightTimerActive = activeTimers.has(messageScrollState.midnightRefreshTimer);

        // 2) Background/sleep across another midnight (to Dec 4) while viewing Dec 1 message -> visibilitychange refreshes
        const dec1Msg = messagesEl.querySelector('.msg[data-message-id="d1_2"]');
        __simulateUserScroll(dec1Msg.offsetTop, 'touchstart');
        const pillDec1BeforeWake = datePillTextEl.textContent;
        const topBeforeWake = messagesEl.scrollTop;
        fakeNowMs = new Date(2026, 11, 4, 8, 15, 0, 0).getTime();
        globalDocument.visibilityState = 'visible';
        docListeners['visibilitychange'].forEach(fn => fn());

        const decSepsAfterWake = messagesEl.querySelectorAll('.chat-date-separator');
        const decNodesRetainedWake = (decSepsAfterWake[0] === decSepRef0 && decSepsAfterWake[1] === decSepRef1);
        const decSepLabelsAfterWake = decSepsAfterWake.map(s => s.querySelector('span').textContent);
        const pillAfterWake = datePillTextEl.textContent;
        const topUnchangedWake = messagesEl.scrollTop === topBeforeWake;
        const nextMidnightTimerActiveAfterWake = activeTimers.has(messageScrollState.midnightRefreshTimer);
        const expectedDec1Formatted = formatDateSeparator(new Date(2026, 11, 1, 12, 0, 0));
        const expectedDec2Formatted = formatDateSeparator(new Date(2026, 11, 2, 12, 0, 0));

        console.log(JSON.stringify({
            pillBeforeMidnight, decSepLabelsBefore, decMsgsCountBefore,
            decNodesRetainedTimer, decMsgsCountAfterTimer, decSepLabelsAfterTimer,
            pillAfterDec3Timer, topUnchangedTimer, nextMidnightTimerActive,
            pillDec1BeforeWake, decNodesRetainedWake, decSepLabelsAfterWake,
            pillAfterWake, topUnchangedWake, nextMidnightTimerActiveAfterWake,
            expectedDec1Formatted, expectedDec2Formatted
        }));
        """
        dec_res = self._run_stage4_harness(dec_code)
        self.assertEqual(dec_res["decSepLabelsBefore"], ["Yesterday", "Today"])
        self.assertEqual(dec_res["pillBeforeMidnight"], "Today")
        self.assertTrue(dec_res["decNodesRetainedTimer"])
        self.assertEqual(dec_res["decMsgsCountAfterTimer"], dec_res["decMsgsCountBefore"])
        self.assertEqual(dec_res["decSepLabelsAfterTimer"], [dec_res["expectedDec1Formatted"], "Yesterday"])
        self.assertEqual(dec_res["expectedDec1Formatted"], "01 December 2026")
        self.assertEqual(dec_res["pillAfterDec3Timer"], "Yesterday")
        self.assertTrue(dec_res["topUnchangedTimer"])
        self.assertTrue(dec_res["nextMidnightTimerActive"])
        self.assertEqual(dec_res["pillDec1BeforeWake"], "01 December 2026")
        self.assertTrue(dec_res["decNodesRetainedWake"])
        self.assertEqual(dec_res["decSepLabelsAfterWake"], [dec_res["expectedDec1Formatted"], dec_res["expectedDec2Formatted"]])
        self.assertEqual(dec_res["expectedDec2Formatted"], "02 December 2026")
        self.assertEqual(dec_res["pillAfterWake"], "01 December 2026")
        self.assertTrue(dec_res["topUnchangedWake"])
        self.assertTrue(dec_res["nextMidnightTimerActiveAfterWake"])

    def test_8_duplicate_replay_reconciliation_and_monotonic_status(self):
        """Category 8: Reconnect replay skips duplicate bubbles, preserves 'delivered' against 'sent', upgrades to 'read', reconciles edits/deletes/reactions."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        addMessage('alice', 'Alice', 'My msg 1', null, '2026-06-15T10:00:00Z', '101', 'sent');
        addMessage('bob', 'Bob', 'Friend msg 2', null, '2026-06-15T10:01:00Z', '102', 'read', null, '', false, '', [{ emoji: '👍', count: 1, usernames: ['alice'] }]);
        addMessage('bob', 'Bob', 'Friend msg 3', null, '2026-06-15T10:02:00Z', '103', 'read');
        flushAllRafs();
        advanceTimersBy(160);

        // Live status upgrade to delivered on #101
        updateMessageStatus('101', 'delivered', null);
        const statusBeforeReplay = messagesEl.querySelector('.msg[data-message-id="101"]').dataset.status;

        // User reads history
        __simulateUserScroll(40, 'wheel');

        // Replay with 'sent' (DB only persists is_read) -> MUST NOT downgrade 'delivered' to 'sent'!
        addMessage('alice', 'Alice', 'My msg 1 edited', null, '2026-06-15T10:00:00Z', '101', 'sent', null, '2026-06-15T10:03:00Z', false, '', null);
        const msg101 = messagesEl.querySelector('.msg[data-message-id="101"]');
        const statusAfterSentReplay = msg101.dataset.status;
        const editedTextReconciled = msg101.querySelector('.msg-text').textContent;
        const editedBadgePresent = Boolean(msg101.querySelector('.msg-edited'));

        // Replay #101 again with 'read' -> upgrades cleanly to 'read'
        addMessage('alice', 'Alice', 'My msg 1 edited', null, '2026-06-15T10:00:00Z', '101', 'read', '2026-06-15T10:04:00Z', '2026-06-15T10:03:00Z');
        const statusAfterReadReplay = msg101.dataset.status;

        // Replay #102 with reactions: null preserves existing reactions; with array updates reactions
        addMessage('bob', 'Bob', 'Friend msg 2', null, '2026-06-15T10:01:00Z', '102', 'read', null, '', false, '', null);
        const msg102 = messagesEl.querySelector('.msg[data-message-id="102"]');
        const preservedReactionOnNull = msg102.querySelectorAll('.reaction-chip').length;
        addMessage('bob', 'Bob', 'Friend msg 2', null, '2026-06-15T10:01:00Z', '102', 'read', null, '', false, '', [{ emoji: '❤️', count: 2, usernames: ['alice', 'bob'] }]);
        const updatedReactionText = msg102.querySelector('.reaction-chip').textContent;

        // Replay #103 as soft-deleted -> reconciles deleted state without duplicating bubble
        addMessage('bob', 'Bob', 'This message was deleted', null, '2026-06-15T10:02:00Z', '103', 'read', null, '', true, '2026-06-15T10:05:00Z');
        const msg103 = messagesEl.querySelector('.msg[data-message-id="103"]');
        const isDeletedReconciled = msg103.dataset.isDeleted === 'true';
        const totalMsgCount = messagesEl.querySelectorAll('.msg').length;
        const scrollTopUnchanged = messagesEl.scrollTop === 40;

        console.log(JSON.stringify({
            statusBeforeReplay, statusAfterSentReplay, editedTextReconciled, editedBadgePresent,
            statusAfterReadReplay, preservedReactionOnNull, updatedReactionText,
            isDeletedReconciled, totalMsgCount, scrollTopUnchanged
        }));
        """
        res = self._run_stage4_harness(code)
        self.assertEqual(res["statusBeforeReplay"], "delivered")
        self.assertEqual(res["statusAfterSentReplay"], "delivered")
        self.assertEqual(res["editedTextReconciled"], "My msg 1 edited")
        self.assertTrue(res["editedBadgePresent"])
        self.assertEqual(res["statusAfterReadReplay"], "read")
        self.assertEqual(res["preservedReactionOnNull"], 1)
        self.assertEqual(res["updatedReactionText"], "❤️ 2")
        self.assertTrue(res["isDeletedReconciled"])
        self.assertEqual(res["totalMsgCount"], 3)
        self.assertTrue(res["scrollTopUnchanged"])

    def test_9_search_reply_listener_idempotency_reduced_motion_and_contracts(self):
        """Category 9: Search/reply jump preserves unread, updates pill; repeated switches keep 1 listener & clean timers; reduced motion respected; CSS/HTML contracts."""
        normal_code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 20; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-14T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);

        __simulateUserScroll(150, 'wheel');
        addMessage('bob', 'Bob', 'Unread Today', null, '2026-06-15T10:00:00Z', '21', 'sent');

        // Open search, cancel -> searchPreOpenScrollTop restored, unread preserved
        openConversationSearchOverlay();
        messagesEl.scrollTop = 20;
        closeConversationSearchOverlay(false);
        const restoredTop = messagesEl.scrollTop;
        const unreadAfterSearchClose = messageScrollState.unreadNewCount;

        // Jump to message #5 -> smooth scrollIntoView, unread preserved, pill updates to target date
        jumpToMessageById('5');
        messagesEl.dispatch('scroll');
        flushAllRafs();
        advanceTimersBy(130);
        const jumpBehaviorNormal = global.__scrollIntoViewCalls[0].opts.behavior;
        const pillDateAfterJump = datePillTextEl.textContent;
        const unreadAfterJump = messageScrollState.unreadNewCount;

        // Repeated startChat() / initMessageScrollListeners() binds single scroll listener & cleans timers
        for (let c = 0; c < 4; c++) {
            initMessageScrollListeners();
            startChat({ username: c % 2 === 0 ? 'carol' : 'bob', display_name: 'Friend', is_online: true });
        }
        const scrollListenersCount = (messagesEl.listeners['scroll'] || []).length;
        const visibilityListenersCount = (docListeners['visibilitychange'] || []).length;
        const clickListenersCount = (newMsgBtnEl.listeners['click'] || []).length;
        // Wait out hydration settle (150ms) + final coalesced pin-bottom (800ms) -> only 1 midnight timer remains!
        advanceTimersBy(1600);
        advanceTimersBy(900);
        const activeTimersDuringChat = activeTimers.size;
        // Start a fresh hydration & scroll right before logout to ensure logout cancels active timers + rAFs
        startChat({ username: 'dave', display_name: 'Dave', is_online: true });
        scheduleBottomPin();
        logout();
        const activeTimersAfterLogout = activeTimers.size;
        const pendingRafsAfterLogout = pendingRafs.size;
        const allScrollTimersCleared = (
            messageScrollState.hydrationSettleTimer === null &&
            messageScrollState.dateFadeTimer === null &&
            messageScrollState.midnightRefreshTimer === null &&
            messageScrollState.scrollRafId === null &&
            messageScrollState.bottomPinRafId === null &&
            messageScrollState.programmaticScroll.idleTimer === null &&
            messageScrollState.programmaticScroll.maxTimer === null
        );

        console.log(JSON.stringify({
            restoredTop, unreadAfterSearchClose, jumpBehaviorNormal, pillDateAfterJump,
            unreadAfterJump, scrollListenersCount, visibilityListenersCount,
            clickListenersCount, activeTimersDuringChat, activeTimersAfterLogout,
            pendingRafsAfterLogout, allScrollTimersCleared
        }));
        """
        res = self._run_stage4_harness(
            normal_code,
            reduced_motion=False,
            initial_now_ms=1781520000000,
        )
        self.assertEqual(res["restoredTop"], 150)
        self.assertEqual(res["unreadAfterSearchClose"], 1)
        self.assertEqual(res["jumpBehaviorNormal"], "smooth")
        self.assertEqual(res["pillDateAfterJump"], "Yesterday")
        self.assertEqual(res["unreadAfterJump"], 1)
        self.assertEqual(res["scrollListenersCount"], 1)
        self.assertEqual(res["visibilityListenersCount"], 1)
        self.assertEqual(res["clickListenersCount"], 1)
        self.assertEqual(res["activeTimersDuringChat"], 1)
        self.assertEqual(res["activeTimersAfterLogout"], 0)
        self.assertEqual(res["pendingRafsAfterLogout"], 0)
        self.assertTrue(res["allScrollTimersCleared"])

        reduced_code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        for (let i = 1; i <= 20; i++) {
            addMessage('bob', 'Bob', 'Msg ' + i, null, '2026-06-15T10:00:00Z', String(i), 'read');
        }
        flushAllRafs();
        advanceTimersBy(160);
        __simulateUserScroll(50, 'wheel');
        addMessage('bob', 'Bob', 'Unread', null, '2026-06-15T10:01:00Z', '21', 'sent');

        newMsgBtnEl.dispatch('click');
        jumpToMessageById('5');
        const scrollToCountInReduced = global.__scrollToCalls.length;
        const jumpBehaviorReduced = global.__scrollIntoViewCalls[0].opts.behavior;
        console.log(JSON.stringify({ scrollToCountInReduced, jumpBehaviorReduced }));
        """
        r_res = self._run_stage4_harness(reduced_code, reduced_motion=True)
        self.assertEqual(r_res["scrollToCountInReduced"], 0)
        self.assertEqual(r_res["jumpBehaviorReduced"], "auto")

        # Verify structural HTML and CSS contracts
        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(STATIC_DIR, "css", "components.css"), "r", encoding="utf-8") as f:
            css = f.read()

        self.assertIn('id="messages-stage"', html)
        self.assertIn('id="floating-date-pill"', html)
        self.assertIn('id="new-messages-indicator"', html)
        self.assertIn('id="new-messages-badge"', html)

        messages_rule = re.search(r"(?m)^\.messages\s*\{([^}]*)\}", css)
        self.assertIsNotNone(messages_rule)
        self.assertIn("position: relative;", messages_rule.group(1))
        self.assertIn(".floating-date-pill", css)
        self.assertIn(".new-messages-indicator", css)
        self.assertIn(".new-messages-badge", css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)

    def test_10_async_scrollend_initial_positioning_and_races(self):
        """Stage 4E Group 1: Native scrollend + async WS chunks, staggered images, deferred rAF, catch-up bounds, user cancel, jump-target, and reconnect."""
        async_harness_prelude = """
        // Upgrade harness to Chromium-like async rAF (16ms), clamped scrollTop, { once: true } listeners, and async scroll/scrollend
        global.window.requestAnimationFrame = (cb) => fakeSetTimeout(cb, 16);
        global.window.cancelAnimationFrame = (id) => fakeClearTimeout(id);
        delete messagesEl.onscrollend;
        messagesEl.onscrollend = null;

        messagesEl.addEventListener = function(e, fn, opts) {
            this.listeners[e] = this.listeners[e] || [];
            this.listeners[e].push({ fn, once: Boolean(opts && opts.once) });
        };
        messagesEl.dispatch = function(e, payload = {}) {
            const ev = Object.assign({
                type: e,
                target: this,
                preventDefault: () => { ev.defaultPrevented = true; },
                stopPropagation: () => { ev.propagationStopped = true; }
            }, payload);
            const list = (this.listeners[e] || []).slice();
            for (const entry of list) {
                const fn = typeof entry === 'function' ? entry : entry.fn;
                if (typeof entry === 'object' && entry.once) {
                    this.listeners[e] = (this.listeners[e] || []).filter(item => item !== entry);
                }
                fn(ev);
            }
            return ev;
        };

        let _rawScrollTop = 0;
        let _pendingScrollEndTimer = null;
        let _scrollEventDelayMs = 1;
        let _scrollendDelayMs = 25;
        let _freezeScrollTop = false;
        Object.defineProperty(messagesEl, 'scrollTop', {
            configurable: true,
            get() { return _rawScrollTop; },
            set(v) {
                if (_freezeScrollTop) return;
                const maxTop = Math.max(0, messagesEl.scrollHeight - messagesEl.clientHeight);
                const next = Math.max(0, Math.min(Number(v) || 0, maxTop));
                const changed = Math.abs(next - _rawScrollTop) >= 0.5;
                _rawScrollTop = next;
                if (changed) {
                    fakeSetTimeout(() => messagesEl.dispatch('scroll'), _scrollEventDelayMs);
                    if (_pendingScrollEndTimer) fakeClearTimeout(_pendingScrollEndTimer);
                    _pendingScrollEndTimer = fakeSetTimeout(() => {
                        _pendingScrollEndTimer = null;
                        messagesEl.dispatch('scrollend');
                    }, _scrollendDelayMs);
                }
            }
        });
        // Reset innerHTML setter to also clear _rawScrollTop when messages box is wiped
        const origDesc = Object.getOwnPropertyDescriptor(MockElement.prototype, 'innerHTML');
        Object.defineProperty(messagesEl, 'innerHTML', {
            configurable: true,
            get() { return origDesc.get.call(this); },
            set(v) {
                origDesc.set.call(this, v);
                if (v === '') _rawScrollTop = 0;
            }
        });

        function emitChunk(friend, startId, count, opts = {}) {
            for (let i = startId; i < startId + count; i++) {
                const isImg = opts.imageFrom && i >= opts.imageFrom;
                handleSocketMessage({ data: JSON.stringify({
                    id: i,
                    type: 'chat',
                    sender: opts.sender || friend,
                    sender_display_name: opts.senderDisplay || friend,
                    text: isImg ? '' : ('Msg ' + i),
                    image_url: isImg ? ('/uploads/img_' + i + '.png') : null,
                    media_type: isImg ? 'image' : 'text',
                    timestamp: '2026-06-15T10:' + String(Math.floor(i / 60)).padStart(2, '0') + ':' + String(i % 60).padStart(2, '0') + 'Z',
                    status: 'read',
                    is_deleted: false,
                    reactions: []
                })});
            }
        }
        """

        # 1-5: Native scrollend + chunked WS + async image expansion + deferred rAF after scrollend + bounded catch-up
        code_a = async_harness_prelude + """
        const hasNativeScrollendSupport = ('onscrollend' in messagesEl);

        // A. Multi-chunk WS history (60 messages in 4 chunks @ 20ms intervals while scrollend fires @ 25ms)
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        emitChunk('bob', 1, 15);
        fakeSetTimeout(() => emitChunk('bob', 16, 15), 20);
        fakeSetTimeout(() => emitChunk('bob', 31, 15), 40);
        fakeSetTimeout(() => emitChunk('bob', 46, 15), 60);
        advanceTimersBy(600);
        const chunkedExpectedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;
        const chunkedTop = messagesEl.scrollTop;
        const chunkedPinned = messageScrollState.isUserPinnedBottom;
        const chunkedUnread = messageScrollState.unreadNewCount;

        // B. Switch conversation: single WS burst + 15 async images resizing 150px -> 290px staggered across scrollend
        fetchSecureMediaBlobUrl = (u) => ({
            then(cb) {
                fakeSetTimeout(() => cb('blob:' + u), 20);
                return { catch() { return this; } };
            }
        });
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        emitChunk('carol', 1001, 45);
        emitChunk('carol', 1046, 15, { imageFrom: 1046 });
        const imgEls = Array.from(messagesEl.querySelectorAll('.msg'))
            .map(m => m.querySelector('img'))
            .filter(Boolean);
        imgEls.forEach((imgEl, idx) => {
            fakeSetTimeout(() => {
                imgEl._loadedHeight = 290;
                imgEl.complete = true;
                imgEl.naturalWidth = 400;
                imgEl.dispatch('load');
            }, 35 + idx * 18);
        });
        advanceTimersBy(900);
        const imgExpectedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;
        const imgTop = messagesEl.scrollTop;
        const imgPinned = messageScrollState.isUserPinnedBottom;

        // C. Explicit race: scrollRafId queued during programmatic scroll, scrollend fires before rAF, content grows before rAF runs
        startChat({ username: 'dave', display_name: 'Dave', is_online: true });
        emitChunk('dave', 2001, 20);
        advanceTimersBy(300);
        _scrollEventDelayMs = 1;
        _scrollendDelayMs = 8;
        emitChunk('dave', 2021, 10); // rAF @16ms sets scrollTop -> scroll @17ms (scrollRaf @33ms), scrollend @24ms
        fakeSetTimeout(() => emitChunk('dave', 2031, 15), 27); // arrives AFTER scrollend(@24ms) & BEFORE scrollRaf(@33ms)!
        advanceTimersBy(500);
        const postScrollendRafExpectedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;
        const postScrollendRafTop = messagesEl.scrollTop;
        const postScrollendRafPinned = messageScrollState.isUserPinnedBottom;

        // D1. Repeated content growth during active bottom-pinning (10 additions every 30ms with scrollend @ 35ms)
        _scrollendDelayMs = 35;
        startChat({ username: 'erin', display_name: 'Erin', is_online: true });
        emitChunk('erin', 3001, 20);
        for (let k = 1; k <= 10; k++) {
            fakeSetTimeout(() => emitChunk('erin', 3020 + k, 2), k * 30);
        }
        advanceTimersBy(1200);
        const repeatedGrowthExpectedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;
        const repeatedGrowthTop = messagesEl.scrollTop;
        const repeatedGrowthPinned = messageScrollState.isUserPinnedBottom;

        // D2. Degenerate frozen scrollTop + forced scrollHeight growth stops cleanly without an endless loop
        _freezeScrollTop = true;
        messagesEl.scrollTop = 0; // stays 0 due to freeze
        let dynamicExtraHeight = 0;
        const baseScrollHeightGetter = Object.getOwnPropertyDescriptor(MockElement.prototype, 'scrollHeight').get;
        Object.defineProperty(messagesEl, 'scrollHeight', {
            configurable: true,
            get() { return baseScrollHeightGetter.call(this) + (dynamicExtraHeight += 20); }
        });
        const origScrollToBottom = scrollMessagesToBottom;
        let freezeScrollToBottomCalls = 0;
        scrollMessagesToBottom = function(opts) {
            freezeScrollToBottomCalls += 1;
            return origScrollToBottom(opts);
        };
        scrollMessagesToBottom({ smooth: true });
        const smoothCallActive = messageScrollState.programmaticScroll.active;
        advanceTimersBy(3000);
        scrollMessagesToBottom = origScrollToBottom;
        const psActiveAfterFreeze = messageScrollState.programmaticScroll.active;
        const bottomPinRafAfterFreeze = messageScrollState.bottomPinRafId;
        const onlyMidnightTimerRemaining = (
            activeTimers.size === 1 &&
            messageScrollState.midnightRefreshTimer !== null &&
            activeTimers.has(messageScrollState.midnightRefreshTimer)
        );
        delete messagesEl.scrollHeight;
        _freezeScrollTop = false;

        console.log(JSON.stringify({
            hasNativeScrollendSupport,
            chunkedExpectedBottom, chunkedTop, chunkedPinned, chunkedUnread,
            imgExpectedBottom, imgTop, imgPinned,
            postScrollendRafExpectedBottom, postScrollendRafTop, postScrollendRafPinned,
            repeatedGrowthExpectedBottom, repeatedGrowthTop, repeatedGrowthPinned,
            smoothCallActive, freezeScrollToBottomCalls, psActiveAfterFreeze,
            bottomPinRafAfterFreeze, onlyMidnightTimerRemaining
        }));
        """
        res_a = self._run_stage4_harness(code_a)
        self.assertTrue(res_a["hasNativeScrollendSupport"])
        self.assertGreater(res_a["chunkedExpectedBottom"], 0)
        self.assertEqual(res_a["chunkedTop"], res_a["chunkedExpectedBottom"])
        self.assertTrue(res_a["chunkedPinned"])
        self.assertEqual(res_a["chunkedUnread"], 0)

        self.assertGreater(res_a["imgExpectedBottom"], 0)
        self.assertEqual(res_a["imgTop"], res_a["imgExpectedBottom"])
        self.assertTrue(res_a["imgPinned"])

        self.assertGreater(res_a["postScrollendRafExpectedBottom"], 0)
        self.assertEqual(res_a["postScrollendRafTop"], res_a["postScrollendRafExpectedBottom"])
        self.assertTrue(res_a["postScrollendRafPinned"])

        self.assertGreater(res_a["repeatedGrowthExpectedBottom"], 0)
        self.assertEqual(res_a["repeatedGrowthTop"], res_a["repeatedGrowthExpectedBottom"])
        self.assertTrue(res_a["repeatedGrowthPinned"])

        self.assertTrue(res_a["smoothCallActive"])
        self.assertEqual(res_a["freezeScrollToBottomCalls"], 6)  # 1 initial + 5 bounded catch-ups
        self.assertFalse(res_a["psActiveAfterFreeze"])
        self.assertIsNone(res_a["bottomPinRafAfterFreeze"])
        self.assertTrue(res_a["onlyMidnightTimerRemaining"])

        # 6-9: User cancellation (touch/wheel/pointer/key + ordinary typing), jumpToMessageById, reconnect pinned & unpinned
        code_b = async_harness_prelude + """
        // 6A. Deliberate upward scroll via touch/wheel/pointer during chunked initial hydration cancels pin and wins
        const cancelCases = [];
        for (const evt of ['touchstart', 'wheel', 'pointerdown']) {
            startChat({ username: 'bob', display_name: 'Bob', is_online: true });
            emitChunk('bob', 1, 20);
            advanceTimersBy(30); // scrolled to Chunk 1 bottom; hydration still active
            // Ordinary text typing in #msg-input MUST NOT cancel active bottom pin
            const inputEl = document.getElementById('msg-input');
            inputEl.focus();
            docListeners['keydown'].forEach(fn => fn({ key: 'ArrowUp' }));
            const stillPinnedDuringTyping = messageScrollState.isUserPinnedBottom;

            // User deliberately scrolls upward with pointer/touch/wheel
            inputEl.blur();
            messagesEl.dispatch(evt);
            messagesEl.scrollTop = 120;
            advanceTimersBy(40);
            // Subsequent incoming history chunk MUST NOT drag user back to bottom
            emitChunk('bob', 21, 20);
            advanceTimersBy(300);
            cancelCases.push({
                evt,
                stillPinnedDuringTyping,
                pinnedAfterUserScrollAndChunk: messageScrollState.isUserPinnedBottom,
                topAfterChunk: messagesEl.scrollTop
            });
        }

        // 7. Search / reply jumpToMessageById to older message stays unpinned after scrollend
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        emitChunk('carol', 100, 40);
        advanceTimersBy(300);
        jumpToMessageById('105');
        advanceTimersBy(300);
        const jumpPinned = messageScrollState.isUserPinnedBottom;
        const jumpTop = messagesEl.scrollTop;
        const jumpExpectedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;

        // 8. Reconnect while pinned at bottom stays pinned at bottom across chunked replay + missed msgs
        startChat({ username: 'dave', display_name: 'Dave', is_online: true });
        emitChunk('dave', 500, 30);
        advanceTimersBy(300);
        const pinnedBeforeReconnect = messageScrollState.isUserPinnedBottom;
        ws = null;
        connectWebSocket();
        const sockPinned = global.__lastWebSocket;
        sockPinned.readyState = 1;
        ws = sockPinned;
        sockPinned.onopen();
        emitChunk('dave', 500, 30);
        fakeSetTimeout(() => emitChunk('dave', 530, 15), 18);
        fakeSetTimeout(() => emitChunk('dave', 545, 15), 38);
        advanceTimersBy(500);
        const reconnectPinnedBottom = messagesEl.scrollHeight - messagesEl.clientHeight;
        const reconnectPinnedTop = messagesEl.scrollTop;
        const reconnectPinnedFlag = messageScrollState.isUserPinnedBottom;
        const reconnectPinnedUnread = messageScrollState.unreadNewCount;

        // 9. Reconnect while intentionally reading older messages preserves reading position and increments unread badge
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 100;
        advanceTimersBy(100);
        const pinnedBeforeUnpinnedReconnect = messageScrollState.isUserPinnedBottom;
        ws = null;
        connectWebSocket();
        const sockUnpinned = global.__lastWebSocket;
        sockUnpinned.readyState = 1;
        ws = sockUnpinned;
        sockUnpinned.onopen();
        emitChunk('dave', 500, 60);
        fakeSetTimeout(() => emitChunk('dave', 560, 3), 20);
        advanceTimersBy(500);
        const reconnectUnpinnedTop = messagesEl.scrollTop;
        const reconnectUnpinnedFlag = messageScrollState.isUserPinnedBottom;
        const reconnectUnpinnedUnread = messageScrollState.unreadNewCount;

        console.log(JSON.stringify({
            cancelCases,
            jumpPinned, jumpTop, jumpExpectedBottom,
            pinnedBeforeReconnect, reconnectPinnedBottom, reconnectPinnedTop, reconnectPinnedFlag, reconnectPinnedUnread,
            pinnedBeforeUnpinnedReconnect, reconnectUnpinnedTop, reconnectUnpinnedFlag, reconnectUnpinnedUnread
        }));
        """
        res_b = self._run_stage4_harness(code_b)
        for cc in res_b["cancelCases"]:
            self.assertTrue(cc["stillPinnedDuringTyping"], f"Typing cancelled pin in {cc['evt']}")
            self.assertFalse(cc["pinnedAfterUserScrollAndChunk"], f"Chunk re-pinned after {cc['evt']}")
            self.assertEqual(cc["topAfterChunk"], 120)

        self.assertFalse(res_b["jumpPinned"])
        self.assertLess(res_b["jumpTop"], res_b["jumpExpectedBottom"] - 80)

        self.assertTrue(res_b["pinnedBeforeReconnect"])
        self.assertEqual(res_b["reconnectPinnedTop"], res_b["reconnectPinnedBottom"])
        self.assertTrue(res_b["reconnectPinnedFlag"])
        self.assertEqual(res_b["reconnectPinnedUnread"], 0)

        self.assertFalse(res_b["pinnedBeforeUnpinnedReconnect"])
        self.assertEqual(res_b["reconnectUnpinnedTop"], 100)
        self.assertFalse(res_b["reconnectUnpinnedFlag"])
        self.assertEqual(res_b["reconnectUnpinnedUnread"], 3)


if __name__ == "__main__":
    unittest.main()
