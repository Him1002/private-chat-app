import json
import os
import shutil
import subprocess
import unittest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_JS = os.path.join(REPO_ROOT, "static", "js")
INDEX_HTML = os.path.join(REPO_ROOT, "static", "index.html")


class TestChatPaginationUI07E(unittest.TestCase):
    """UI-07E frontend integration tests: REST/WS coord, catch-up, deep navigation, detached window, and races."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("Node.js runtime not available for frontend VM harness")

    def _run_ui07e_harness(self, js_code: str, client_height: int = 400):
        static_js_posix = STATIC_JS.replace("\\", "/")
        index_html_posix = INDEX_HTML.replace("\\", "/")

        harness = f"""
const fs = require('fs');
const vm = require('vm');

let nowMs = new Date('2026-06-15T12:00:00.000Z').getTime();
let nextTimerId = 1;
const activeTimers = new Map();
let nextRafId = 1;
const pendingRafs = new Map();

global.Date = class MockDate extends Date {{
    constructor(...args) {{
        if (args.length === 0) super(nowMs);
        else super(...args);
    }}
    static now() {{ return nowMs; }}
}};

function fakeSetTimeout(fn, ms = 0) {{
    const id = nextTimerId++;
    activeTimers.set(id, {{ id, fn, runAt: nowMs + Math.max(0, Number(ms) || 0) }});
    return id;
}}
function fakeClearTimeout(id) {{ activeTimers.delete(id); }}
function fakeRequestAnimationFrame(fn) {{
    const id = nextRafId++;
    pendingRafs.set(id, fn);
    return id;
}}
function fakeCancelAnimationFrame(id) {{ pendingRafs.delete(id); }}

global.setTimeout = fakeSetTimeout;
global.clearTimeout = fakeClearTimeout;
global.setInterval = () => 99999;
global.clearInterval = () => {{}};
global.requestAnimationFrame = fakeRequestAnimationFrame;
global.cancelAnimationFrame = fakeCancelAnimationFrame;

global.advanceTimersBy = (ms) => {{
    const target = nowMs + ms;
    while (true) {{
        let next = null;
        for (const t of activeTimers.values()) {{
            if (t.runAt <= target && (!next || t.runAt < next.runAt || (t.runAt === next.runAt && t.id < next.id))) {{
                next = t;
            }}
        }}
        if (!next) break;
        nowMs = next.runAt;
        activeTimers.delete(next.id);
        next.fn();
    }}
    nowMs = target;
}};
global.flushAllRafs = () => {{
    let guard = 0;
    while (pendingRafs.size > 0 && guard++ < 30) {{
        const batch = Array.from(pendingRafs.entries());
        pendingRafs.clear();
        for (const [, fn] of batch) fn(nowMs);
    }}
}};
global.flushMicrotasks = async (ticks = 12) => {{
    for (let i = 0; i < ticks; i++) {{
        await Promise.resolve();
    }}
}};

class MockAbortError extends Error {{
    constructor() {{
        super('The operation was aborted');
        this.name = 'AbortError';
    }}
}}
global.AbortController = class MockAbortController {{
    constructor() {{
        this.signal = {{ aborted: false, listeners: [], addEventListener: (ev, fn) => {{ if (ev === 'abort') this.signal.listeners.push(fn); }} }};
    }}
    abort() {{
        if (this.signal.aborted) return;
        this.signal.aborted = true;
        for (const fn of this.signal.listeners) fn();
    }}
}};

global.__fetchCalls = [];
global.__pendingFetches = [];
global.__fetchImpl = null;

function mockFetch(url, opts = {{}}) {{
    const callRecord = {{ url: String(url), opts, settled: false, aborted: false }};
    global.__fetchCalls.push(callRecord);
    if (typeof global.__fetchImpl === 'function') {{
        return global.__fetchImpl(callRecord.url, opts, callRecord);
    }}
    return new Promise((resolve, reject) => {{
        callRecord.resolveJson = (data, status = 200) => {{
            if (callRecord.settled) return;
            callRecord.settled = true;
            resolve({{
                ok: status >= 200 && status < 300,
                status,
                json: async () => data
            }});
        }};
        callRecord.rejectWith = (err) => {{
            if (callRecord.settled) return;
            callRecord.settled = true;
            reject(err);
        }};
        if (opts && opts.signal) {{
            if (opts.signal.aborted) {{
                callRecord.aborted = true;
                callRecord.rejectWith(new MockAbortError());
                return;
            }}
            opts.signal.addEventListener('abort', () => {{
                callRecord.aborted = true;
                callRecord.rejectWith(new MockAbortError());
            }});
        }}
        global.__pendingFetches.push(callRecord);
    }});
}}

const allElementsById = new Map();

function createStyleObj() {{
    const backing = {{ display: '', visibility: '', color: '' }};
    return new Proxy(backing, {{
        set(target, prop, value) {{ target[prop] = value; return true; }}
    }});
}}

function computeElementHeight(el) {{
    if (!el || el.nodeType === 11) return 0;
    if (el.hidden || el.style.display === 'none') return 0;
    if (el.classList.contains('chat-history-top-bar') || el.classList.contains('chat-history-bottom-bar')) {{
        return el.children.length > 0 ? 36 : 0;
    }}
    if (el.classList.contains('chat-history-initial-state')) return 44;
    if (el.classList.contains('chat-date-separator')) return 28;
    if (el.classList.contains('msg')) return 48;
    let total = 0;
    for (const c of el.children || []) total += computeElementHeight(c);
    return total || 20;
}}

function computeOffsetTopWithin(target, container) {{
    if (!target || !container) return 0;
    let y = 0;
    for (const child of container.children) {{
        if (child === target) return y;
        y += computeElementHeight(child);
    }}
    return y;
}}

class MockClassList {{
    constructor(el) {{ this.el = el; this.set = new Set(); }}
    _syncFromClassName(str) {{ this.set = new Set((str || '').split(/\\s+/).filter(Boolean)); }}
    _syncToClassName() {{ this.el._className = Array.from(this.set).join(' '); }}
    add(...cls) {{ cls.filter(Boolean).forEach(c => this.set.add(c)); this._syncToClassName(); }}
    remove(...cls) {{ cls.forEach(c => this.set.delete(c)); this._syncToClassName(); }}
    toggle(c, force) {{
        if (force === undefined) {{ if (this.set.has(c)) this.set.delete(c); else this.set.add(c); }}
        else if (force) this.set.add(c); else this.set.delete(c);
        this._syncToClassName();
    }}
    contains(c) {{ return this.set.has(c); }}
}}

class MockDocumentFragment {{
    constructor() {{ this.nodeType = 11; this.children = []; }}
    removeChild(child) {{
        const idx = this.children.indexOf(child);
        if (idx !== -1) {{ this.children.splice(idx, 1); child.parentNode = null; }}
        return child;
    }}
    appendChild(child) {{
        if (!child) return child;
        if (child.nodeType === 11) {{
            const moved = child.children.slice();
            child.children = [];
            for (const item of moved) this.appendChild(item);
            return child;
        }}
        if (child.parentNode && child.parentNode !== this && child.parentNode.removeChild) {{
            child.parentNode.removeChild(child);
        }}
        child.parentNode = this;
        this.children.push(child);
        return child;
    }}
}}

class MockElement {{
    constructor(tagName = 'div', id = '') {{
        this.nodeType = 1;
        this.tagName = tagName.toUpperCase();
        this._id = id;
        this.classList = new MockClassList(this);
        this._className = '';
        this.dataset = {{}};
        this.style = createStyleObj();
        this.children = [];
        this.parentNode = null;
        this.listeners = {{}};
        this.attributes = {{}};
        this.hidden = false;
        this.disabled = false;
        this.scrollTop = 0;
        this._clientHeight = {client_height};
        this._innerHTML = '';
        this._textContent = '';
        this.value = '';
        if (id) allElementsById.set(id, this);
    }}
    get id() {{ return this._id; }}
    set id(v) {{
        if (this._id && allElementsById.get(this._id) === this) allElementsById.delete(this._id);
        this._id = v;
        if (v) allElementsById.set(v, this);
    }}
    get className() {{ return this._className; }}
    set className(v) {{ this._className = String(v || ''); this.classList._syncFromClassName(this._className); }}
    get textContent() {{ return this._textContent || this.children.map(c => c.textContent).join(''); }}
    set textContent(v) {{ this._textContent = v == null ? '' : String(v); this.children = []; }}
    get innerText() {{ return this.textContent; }}
    set innerText(v) {{ this.textContent = v; }}
    get innerHTML() {{ return this._innerHTML; }}
    set innerHTML(v) {{
        this._innerHTML = String(v || '');
        if (this._innerHTML === '') {{ this.children = []; this._textContent = ''; }}
    }}
    get clientHeight() {{ return this._clientHeight; }}
    set clientHeight(v) {{ this._clientHeight = v; }}
    get scrollHeight() {{
        let total = 0;
        for (const c of this.children) total += computeElementHeight(c);
        return total;
    }}
    get offsetTop() {{
        if (this.parentNode && this.parentNode.id === 'messages') {{
            return computeOffsetTopWithin(this, this.parentNode);
        }}
        return 0;
    }}
    get firstChild() {{ return this.children[0] || null; }}
    appendChild(child) {{
        if (!child) return child;
        if (child.nodeType === 11) {{
            const moved = child.children.slice();
            child.children = [];
            for (const item of moved) this.appendChild(item);
            return child;
        }}
        if (child.parentNode && child.parentNode.removeChild) child.parentNode.removeChild(child);
        child.parentNode = this;
        this.children.push(child);
        return child;
    }}
    insertBefore(newNode, refNode) {{
        if (!refNode) return this.appendChild(newNode);
        if (newNode && newNode.nodeType === 11) {{
            const moved = newNode.children.slice();
            newNode.children = [];
            for (const item of moved) this.insertBefore(item, refNode);
            return newNode;
        }}
        if (newNode.parentNode && newNode.parentNode.removeChild) newNode.parentNode.removeChild(newNode);
        const idx = this.children.indexOf(refNode);
        if (idx === -1) return this.appendChild(newNode);
        newNode.parentNode = this;
        this.children.splice(idx, 0, newNode);
        return newNode;
    }}
    removeChild(child) {{
        const idx = this.children.indexOf(child);
        if (idx !== -1) {{ this.children.splice(idx, 1); child.parentNode = null; }}
        return child;
    }}
    remove() {{ if (this.parentNode && this.parentNode.removeChild) this.parentNode.removeChild(this); }}
    contains(node) {{
        if (node === this) return true;
        for (const c of this.children) {{ if (c.contains && c.contains(node)) return true; }}
        return false;
    }}
    setAttribute(k, v) {{ this.attributes[k] = String(v); }}
    getAttribute(k) {{
        if (k === 'data-message-id') return this.dataset.messageId ?? null;
        if (k === 'data-date-key') return this.dataset.dateKey ?? null;
        return this.attributes[k] ?? null;
    }}
    removeAttribute(k) {{ delete this.attributes[k]; }}
    addEventListener(type, fn) {{
        this.listeners[type] = this.listeners[type] || [];
        if (!this.listeners[type].includes(fn)) this.listeners[type].push(fn);
    }}
    removeEventListener(type, fn) {{
        if (!this.listeners[type]) return;
        this.listeners[type] = this.listeners[type].filter(f => f !== fn);
    }}
    dispatch(type, eventObj = {{}}) {{
        const evt = Object.assign({{
            type, target: this, currentTarget: this,
            defaultPrevented: false,
            preventDefault() {{ this.defaultPrevented = true; }},
            stopPropagation() {{}}
        }}, eventObj);
        for (const fn of (this.listeners[type] || []).slice()) fn(evt);
        return evt;
    }}
    click() {{ return this.dispatch('click'); }}
    scrollTo(opts) {{
        if (opts && typeof opts === 'object' && typeof opts.top === 'number') this.scrollTop = opts.top;
        else if (typeof opts === 'number') this.scrollTop = opts;
    }}
    scrollIntoView(opts) {{
        const id = this.dataset ? this.dataset.messageId : null;
        global.__scrollIntoViewCalls.push(id);
        global.__scrollIntoViewDetails.push({{ id, opts: opts || null }});
        if (typeof global.__onMockScrollIntoView === 'function') {{
            global.__onMockScrollIntoView(this, opts || null);
        }}
    }}
    focus() {{ global.document.activeElement = this; }}
    blur() {{ if (global.document.activeElement === this) global.document.activeElement = null; }}
    getBoundingClientRect() {{
        if (this.id === 'messages') {{
            return {{ top: 100, bottom: 100 + this.clientHeight, height: this.clientHeight, left: 0, right: 400, width: 400 }};
        }}
        const messagesBox = allElementsById.get('messages');
        if (messagesBox && messagesBox.contains(this) && this.parentNode === messagesBox) {{
            const ot = computeOffsetTopWithin(this, messagesBox);
            const h = computeElementHeight(this);
            const top = 100 + ot - messagesBox.scrollTop;
            return {{ top, bottom: top + h, height: h, left: 0, right: 380, width: 380 }};
        }}
        const h = computeElementHeight(this);
        return {{ top: 100, bottom: 100 + h, height: h, left: 0, right: 380, width: 380 }};
    }}
    _matchesSingle(selector) {{
        const trimmed = selector.trim();
        const attrMatch = trimmed.match(/^([.#]?[\\w-]+)?\\[data-message-id="([^"]+)"\\]$/);
        if (attrMatch) {{
            const base = attrMatch[1];
            if (base && !this._matchesSingle(base)) return false;
            return String(this.dataset.messageId) === attrMatch[2];
        }}
        const dateAttrMatch = trimmed.match(/^([.#]?[\\w-]+)?\\[data-date-key="([^"]+)"\\]$/);
        if (dateAttrMatch) {{
            const base = dateAttrMatch[1];
            if (base && !this._matchesSingle(base)) return false;
            return String(this.dataset.dateKey) === dateAttrMatch[2];
        }}
        if (trimmed.startsWith('.')) return this.classList.contains(trimmed.slice(1));
        if (trimmed.startsWith('#')) return this.id === trimmed.slice(1);
        return this.tagName === trimmed.toUpperCase();
    }}
    _matches(selector) {{
        const parts = selector.trim().split(/\\s+/).filter(Boolean);
        if (parts.length <= 1) return this._matchesSingle(selector);
        if (!this._matchesSingle(parts[parts.length - 1])) return false;
        let idx = parts.length - 2;
        let anc = this.parentNode;
        while (idx >= 0 && anc) {{
            if (anc._matchesSingle && anc._matchesSingle(parts[idx])) idx -= 1;
            anc = anc.parentNode;
        }}
        return idx < 0;
    }}
    querySelectorAll(selector) {{
        const parts = selector.split(',').map(s => s.trim()).filter(Boolean);
        const out = [];
        const walk = (node) => {{
            for (const c of node.children) {{
                if (parts.some(p => c._matches(p))) out.push(c);
                walk(c);
            }}
        }};
        walk(this);
        return out;
    }}
    querySelector(selector) {{ return this.querySelectorAll(selector)[0] || null; }}
    closest(selector) {{
        let cur = this;
        while (cur) {{
            if (cur._matches && cur._matches(selector)) return cur;
            cur = cur.parentNode;
        }}
        return null;
    }}
}}

function ensureEl(id, tag = 'div') {{
    return allElementsById.get(id) || new MockElement(tag, id);
}}

const bodyEl = new MockElement('body');
const messagesEl = ensureEl('messages', 'div');
const messagesStageEl = ensureEl('messages-stage', 'div');
messagesStageEl.appendChild(messagesEl);
bodyEl.appendChild(messagesStageEl);
const datePillEl = ensureEl('floating-date-pill', 'div');
const datePillTextEl = ensureEl('floating-date-pill-text', 'span');
datePillEl.appendChild(datePillTextEl);
messagesStageEl.appendChild(datePillEl);

const newMsgBtnEl = ensureEl('new-messages-indicator', 'button');
newMsgBtnEl.hidden = true;
messagesStageEl.appendChild(newMsgBtnEl);
ensureEl('new-messages-badge', 'span');
ensureEl('chat-title', 'div');
ensureEl('chat-status', 'div');
ensureEl('msg-input', 'textarea').disabled = true;
ensureEl('send-btn', 'button').disabled = true;
ensureEl('emoji-btn', 'button');
ensureEl('voice-record-bar', 'div').style.display = 'none';
ensureEl('voice-preview-tray', 'div').style.display = 'none';
ensureEl('edit-mode-banner', 'div').style.display = 'none';
ensureEl('reply-mode-banner', 'div').style.display = 'none';
ensureEl('chat-search-overlay', 'div').style.display = 'none';
ensureEl('chat-search-input', 'input');
ensureEl('chat-search-clear', 'button');
ensureEl('chat-search-results', 'div');
ensureEl('chat-header-menu-dropdown', 'div').style.display = 'none';
ensureEl('image-lightbox-modal', 'div').style.display = 'none';
ensureEl('list-area', 'div');
ensureEl('app-container', 'div');
ensureEl('login-screen', 'div');
ensureEl('username', 'input');
ensureEl('password', 'input');

const docListeners = {{}};
const winListeners = {{}};
const vvListeners = {{}};

global.document = {{
    body: bodyEl,
    activeElement: null,
    hidden: false,
    fullscreenElement: null,
    getElementById: (id) => allElementsById.get(id) || null,
    createElement: (tag) => new MockElement(tag),
    createDocumentFragment: () => new MockDocumentFragment(),
    querySelectorAll: (sel) => bodyEl.querySelectorAll(sel),
    querySelector: (sel) => bodyEl.querySelector(sel),
    addEventListener: (e, fn) => {{ docListeners[e] = docListeners[e] || []; docListeners[e].push(fn); }}
}};

let currentSessionGen = 1;
global.AppState = {{ token: 'test-token', currentUser: 'alice', currentFriend: null, currentSection: 'chats', sessionGeneration: 1 }};
global.getSessionGeneration = () => currentSessionGen;
global.isSessionValid = (gen, user) => gen === currentSessionGen && user === global.currentUser && Boolean(global.token);
global.invalidateSessionGeneration = () => {{ currentSessionGen += 1; global.AppState.sessionGeneration = currentSessionGen; }};

global.__scrollIntoViewCalls = [];
global.__scrollIntoViewDetails = [];
global.__onMockScrollIntoView = null;
global.__sentWsFrames = [];
global.__toasts = [];

global.window = {{
    innerWidth: 1024,
    innerHeight: 720,
    scrollY: 0,
    scrollX: 0,
    fetch: mockFetch,
    location: {{ origin: 'http://localhost:8000', protocol: 'http:', host: 'localhost:8000' }},
    matchMedia: () => ({{ matches: false }}),
    getComputedStyle: () => ({{ maxHeight: '128px' }}),
    scrollTo: () => {{}},
    addEventListener: (e, fn) => {{ winListeners[e] = winListeners[e] || []; winListeners[e].push(fn); }},
    visualViewport: {{
        height: 720,
        width: 1024,
        offsetTop: 0,
        addEventListener: (e, fn) => {{ vvListeners[e] = vvListeners[e] || []; vvListeners[e].push(fn); }}
    }},
    requestAnimationFrame: fakeRequestAnimationFrame,
    cancelAnimationFrame: fakeCancelAnimationFrame,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout
}};
global.fetch = mockFetch;
global.navigator = {{ maxTouchPoints: 0 }};
global.WebSocket = class MockWebSocket {{
    constructor(url) {{ this.url = url; this.readyState = 1; global.__lastWebSocket = this; }}
    send(raw) {{ global.__sentWsFrames.push(JSON.parse(raw)); }}
    close() {{ this.readyState = 3; if (this.onclose) this.onclose(); }}
}};
global.WebSocket.OPEN = 1;
global.WebSocket.CONNECTING = 0;

global.token = 'test-token';
global.currentUser = 'alice';
global.currentFriend = null;
global.currentTab = 'chats';
global.currentSection = 'chats';
global.shouldReconnectWs = true;
global.reconnectTimer = null;
global.presenceRefreshTimer = null;
global.ws = {{ readyState: 1, send: (raw) => global.__sentWsFrames.push(JSON.parse(raw)), close: () => {{}} }};
global.showToast = (msg, type) => global.__toasts.push({{ msg, type }});
global.loadSidebar = () => {{}};
global.resetPeopleWorkspaceState = () => {{}};
global.clearHomeWorkspace = () => {{}};
global.stopPresenceRefresh = () => {{}};
global.revokeSecureMediaCache = () => {{}};
global.seedSecureMediaCache = () => {{}};
global.fetchSecureMediaBlobUrl = (url) => Promise.resolve('blob:' + url);
global.cancelVoiceRecording = () => {{}};
global.cancelVoicePreview = () => {{}};
global.stopAllPlayingAudios = () => {{}};
global.navigateToSection = () => true;

vm.runInThisContext(fs.readFileSync('{static_js_posix}/utils.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/chat.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/websocket.js', 'utf8'));
vm.runInThisContext(fs.readFileSync('{static_js_posix}/auth.js', 'utf8'));

const htmlContent = fs.readFileSync('{index_html_posix}', 'utf8');
const showListStart = htmlContent.indexOf('function showListView()');
const showListEnd = htmlContent.indexOf('// --- UTILS ---', showListStart);
if (showListStart !== -1 && showListEnd !== -1) {{
    vm.runInThisContext(htmlContent.slice(showListStart, showListEnd));
}}
global.showToast = (msg, type) => global.__toasts.push({{ msg, type }});

global.makeMsg = (id, opts = {{}}) => ({{
    id,
    sender: opts.sender || (id % 2 === 0 ? 'alice' : 'bob'),
    sender_display_name: opts.sender_display_name || (id % 2 === 0 ? 'Alice' : 'Bob'),
    receiver: opts.receiver || (id % 2 === 0 ? 'bob' : 'alice'),
    content: opts.content !== undefined ? opts.content : ('Msg ' + id),
    timestamp: opts.timestamp || ('2026-06-15T10:' + String(Math.floor(id / 60)).padStart(2, '0') + ':' + String(id % 60).padStart(2, '0') + 'Z'),
    status: opts.status || 'read',
    is_read: opts.is_read !== undefined ? opts.is_read : true,
    read_at: opts.read_at || null,
    is_deleted: Boolean(opts.is_deleted),
    deleted_at: opts.deleted_at || null,
    edited_at: opts.edited_at || null,
    reactions: opts.reactions || [],
    reply_to: opts.reply_to || null
}});

global.ackCurrentJoin = (room) => {{
    const targetRoom = room || global.currentFriend;
    const joinFrame = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === targetRoom).pop();
    handleSocketMessage({{
        data: JSON.stringify({{
            type: 'room_joined',
            room: targetRoom,
            room_id: 'dm_' + ['alice', targetRoom].sort().join('_'),
            include_history: false,
            join_id: joinFrame ? joinFrame.join_id : undefined
        }})
    }});
}};

global.reconnectWithJoin = (room) => {{
    const targetRoom = room || global.currentFriend;
    sendSocketPayload(buildJoinRoomPayload(targetRoom));
}};

(async () => {{
    try {{
        const result = await (async () => {{
            {js_code}
        }})();
        process.stdout.write(JSON.stringify(result || {{}}) + '\\n');
        process.exit(0);
    }} catch (err) {{
        console.error(err && err.stack ? err.stack : String(err));
        process.exit(1);
    }}
}})();
"""
        proc = subprocess.run(["node", "-"], input=harness, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            raise RuntimeError(f"Node UI-07E harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
        return json.loads(lines[-1])

    def test_1_initial_rest_ws_coordination_races(self):
        """8-13. REST before ack, ack before REST, stale ack rejection, duplicate snapshot protection, live buffer flush."""
        res = self._run_ui07e_harness("""
        // 1A. REST completes BEFORE room_joined ack -> catch-up must wait until matching room_joined
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const joinSent = global.__sentWsFrames.filter(f => f.type === 'join').pop();
        const bobInit = global.__pendingFetches.shift();

        // Live frame arrives while both pending
        handleSocketMessage({ data: JSON.stringify({
            id: 52, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live 52', timestamp: '2026-06-15T10:05:00Z', status: 'sent'
        })});

        bobInit.resolveJson({
            messages: [makeMsg(49), makeMsg(50)],
            has_more: true, next_cursor: 'c-49',
            has_newer: false, newer_cursor: null,
            snapshot_since_id: 50, next_since_id: null
        });
        await flushMicrotasks();

        const fetchesAfterRestOnly = global.__pendingFetches.length; // Must be 0 (waiting for room_joined!)
        const coordAfterRestOnly = messagePaginationState.initialCoordComplete;

        // Stale ack from previous conversation 'carol' must be ignored
        handleSocketMessage({ data: JSON.stringify({ type: 'room_joined', room: 'carol', include_history: false, join_id: joinSent ? joinSent.join_id : 'x' })});
        const fetchesAfterStaleAck = global.__pendingFetches.length;

        // Matching ack for 'bob' triggers catch-up from snapshot_since_id=50
        ackCurrentJoin('bob');
        const catchupAfterBobAck = global.__pendingFetches.shift();

        // Recover missed 51 + overlapping 52
        catchupAfterBobAck.resolveJson({
            messages: [makeMsg(51, { sender: 'bob', timestamp: '2026-06-15T10:04:00Z' }), makeMsg(52, { sender: 'bob', timestamp: '2026-06-15T10:05:00Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 52
        });
        await flushMicrotasks();
        flushAllRafs();

        const bobIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        const coordAfterBobCatchup = messagePaginationState.initialCoordComplete;

        // 1B. Ack arrives BEFORE REST completes -> catch-up must wait until REST completes
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const carolInit = global.__pendingFetches.shift();
        ackCurrentJoin('carol');
        const fetchesAfterAckOnly = global.__pendingFetches.length; // Must be 0 (waiting for carolInit!)

        carolInit.resolveJson({
            messages: [makeMsg(200, { sender: 'carol' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: 200, next_since_id: null
        });
        await flushMicrotasks();
        const carolCatchup = global.__pendingFetches.shift();
        carolCatchup.resolveJson({
            messages: [makeMsg(201, { sender: 'carol' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 201
        });
        await flushMicrotasks();
        const carolIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));

        return {
            joinIncludeHistory: joinSent ? joinSent.include_history : null,
            fetchesAfterRestOnly,
            coordAfterRestOnly,
            fetchesAfterStaleAck,
            catchupUrlBob: catchupAfterBobAck.url,
            bobIds,
            coordAfterBobCatchup,
            fetchesAfterAckOnly,
            catchupUrlCarol: carolCatchup.url,
            carolIds
        };
        """)
        self.assertIs(res["joinIncludeHistory"], False)
        self.assertEqual(res["fetchesAfterRestOnly"], 0)
        self.assertFalse(res["coordAfterRestOnly"])
        self.assertEqual(res["fetchesAfterStaleAck"], 0)
        self.assertEqual(res["catchupUrlBob"], "/chat/history/bob/paginated?since_id=50&limit=50")
        self.assertEqual(res["bobIds"], [49, 50, 51, 52])
        self.assertTrue(res["coordAfterBobCatchup"])
        self.assertEqual(res["fetchesAfterAckOnly"], 0)
        self.assertEqual(res["catchupUrlCarol"], "/chat/history/carol/paginated?since_id=200&limit=50")
        self.assertEqual(res["carolIds"], [200, 201])

    def test_2_recovery_watermark_and_sequential_catchup(self):
        """14-24. catchupSinceId vs maxObservedId, multi-page >200 backlog, failed fetch & reconcile retry, empty page, coalesced reconnect."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(99), makeMsg(100)],
            has_more: true, next_cursor: 'c-99', has_newer: false, newer_cursor: null,
            snapshot_since_id: 100, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        const initialWatermark = messagePaginationState.catchupSinceId;

        // Live msg 105 arrives -> maxObservedId advances to 105, catchupSinceId MUST stay 100!
        handleSocketMessage({ data: JSON.stringify({
            id: 105, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Jump 105', timestamp: '2026-06-15T10:15:00Z', status: 'sent'
        })});
        const maxObservedAfter105 = messagePaginationState.maxObservedId;
        const watermarkAfter105 = messagePaginationState.catchupSinceId;

        // Reconnect: disconnect + repeated room_joined triggers coalesce into 1 active loop starting from since_id=100
        handleWebSocketDisconnected();
        reconnectWithJoin('bob');
        const jFrameA = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        handleRoomJoinedAck({ type: 'room_joined', room: 'bob', include_history: false, join_id: jFrameA.join_id });
        runCatchupRecovery({ convToken: messagePaginationState.conversationToken, isInitialCoordination: false });
        const reconnectFetchesCount = global.__pendingFetches.length; // 1 (coalesced!)

        const failFetch = global.__pendingFetches.shift();
        const reconnectFirstUrl = failFetch.url;
        // 19. Failed fetch -> watermark MUST remain 100 and show Retry sync
        failFetch.resolveJson({}, 503);
        await flushMicrotasks();
        const watermarkAfterFetchFail = messagePaginationState.catchupSinceId;
        const hasGapAfterFail = messagePaginationState.catchupHasKnownGap;

        // 20. Retry fetch succeeds, but reconciliation throws -> watermark MUST STILL remain 100!
        const origReconcile = window.reconcileCatchupPageMessages;
        window.reconcileCatchupPageMessages = () => { throw new Error('Reconcile boom'); };
        retryCatchupRecovery();
        const retryUrl = global.__pendingFetches[0].url;
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(101)],
            has_more: false, next_cursor: null, has_newer: true, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 101
        });
        await flushMicrotasks();
        window.reconcileCatchupPageMessages = origReconcile;
        const watermarkAfterReconcileFail = messagePaginationState.catchupSinceId;

        // 21-22. Retry again: recover >200 backlog across 5 sequential pages (101..350) without cap!
        retryCatchupRecovery();
        const pageUrls = [];
        for (let p = 0; p < 5; p++) {
            const c = global.__pendingFetches.shift();
            pageUrls.push(c.url);
            const startId = 101 + p * 50;
            const batch = Array.from({ length: 50 }, (_, idx) => makeMsg(startId + idx, {
                timestamp: '2026-06-15T11:' + String(Math.floor((startId + idx - 101) / 60)).padStart(2, '0') + ':' + String((startId + idx - 101) % 60).padStart(2, '0') + 'Z'
            }));
            c.resolveJson({
                messages: batch,
                has_more: false, next_cursor: null,
                has_newer: p < 4, newer_cursor: null,
                snapshot_since_id: null, next_since_id: startId + 49
            });
            await flushMicrotasks();
        }
        const watermarkAfterBacklog = messagePaginationState.catchupSinceId;

        // 23. Empty catch-up page later does NOT advance watermark from maxObservedId (e.g. if maxObservedId=999)
        handleSocketMessage({ data: JSON.stringify({
            id: 999, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Sparse 999', timestamp: '2026-06-15T11:59:00Z', status: 'sent'
        })});
        handleWebSocketDisconnected();
        reconnectWithJoin('bob');
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const watermarkAfterEmptyPage = messagePaginationState.catchupSinceId;

        return {
            initialWatermark,
            maxObservedAfter105,
            watermarkAfter105,
            reconnectFetchesCount,
            reconnectFirstUrl,
            watermarkAfterFetchFail,
            hasGapAfterFail,
            retryUrl,
            watermarkAfterReconcileFail,
            pageUrls,
            watermarkAfterBacklog,
            domTotalMsgs: messagesEl.querySelectorAll('.msg').length,
            watermarkAfterEmptyPage
        };
        """)
        self.assertEqual(res["initialWatermark"], 100)
        self.assertEqual(res["maxObservedAfter105"], 105)
        self.assertEqual(res["watermarkAfter105"], 100)
        self.assertEqual(res["reconnectFetchesCount"], 1)
        self.assertEqual(res["reconnectFirstUrl"], "/chat/history/bob/paginated?since_id=100&limit=50")
        self.assertEqual(res["watermarkAfterFetchFail"], 100)
        self.assertTrue(res["hasGapAfterFail"])
        self.assertEqual(res["retryUrl"], "/chat/history/bob/paginated?since_id=100&limit=50")
        self.assertEqual(res["watermarkAfterReconcileFail"], 100)
        self.assertEqual(len(res["pageUrls"]), 5)
        self.assertEqual(res["pageUrls"][0], "/chat/history/bob/paginated?since_id=100&limit=50")
        self.assertEqual(res["pageUrls"][1], "/chat/history/bob/paginated?since_id=150&limit=50")
        self.assertEqual(res["pageUrls"][4], "/chat/history/bob/paginated?since_id=300&limit=50")
        self.assertEqual(res["watermarkAfterBacklog"], 350)
        self.assertGreater(res["domTotalMsgs"], 250)
        self.assertEqual(res["watermarkAfterEmptyPage"], 350)

    def test_3_out_of_order_late_messages_and_pending_events(self):
        """25-30. Duplicate dedup, mid-window chronological insert, outside-window catch-up trigger, unloaded edit/delete/reaction buffer & cleanup."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [
                makeMsg(50, { timestamp: '2026-06-15T10:10:00Z' }),
                makeMsg(52, { timestamp: '2026-06-15T10:12:00Z' })
            ],
            has_more: true, next_cursor: 'c-50', has_newer: false, newer_cursor: null,
            snapshot_since_id: 52, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // 25. Duplicate live frame 52 -> renders once, updates content/status
        handleSocketMessage({ data: JSON.stringify({
            id: 52, type: 'chat', sender: 'alice', sender_display_name: 'Alice',
            text: 'Msg 52', timestamp: '2026-06-15T10:12:00Z', status: 'read'
        })});

        // 26. Late message 53 inside loaded window (timestamp 10:11 between 10:10 and 10:12!) -> inserts chronologically!
        handleSocketMessage({ data: JSON.stringify({
            id: 53, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Late inside 10:11', timestamp: '2026-06-15T10:11:00Z', status: 'sent'
        })});

        // 27. Late message 54 OUTSIDE loaded window (timestamp 09:00 < oldest 10:10, hasMore=true, id=54 > catchupSinceId=52)
        // Must trigger safe catch-up rather than corrupting DOM order or advancing catchupSinceId!
        handleSocketMessage({ data: JSON.stringify({
            id: 54, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Backdated outside 54', timestamp: '2026-06-15T09:00:00Z', status: 'sent'
        })});
        const triggeredCatchup = global.__pendingFetches.shift();
        const catchupBeforeTriggerUrl = triggeredCatchup ? triggeredCatchup.url : null;
        if (triggeredCatchup) {
            triggeredCatchup.resolveJson({
                messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
                snapshot_since_id: null, next_since_id: null
            });
            await flushMicrotasks();
        }

        // 28-29. Edits/deletes/reactions for unloaded older messages 10 & 11 retain and apply on before load
        handleSocketMessage({ data: JSON.stringify({
            type: 'message_updated', id: 10, text: 'Edited unloaded 10', edited_at: '2026-06-15T10:20:00Z'
        })});
        handleSocketMessage({ data: JSON.stringify({
            type: 'reaction_update', message_id: 10, reactions: [{ emoji: '❤️', count: 1, usernames: ['bob'] }]
        })});
        handleSocketMessage({ data: JSON.stringify({
            type: 'message_deleted', id: 11, text: 'This message was deleted', deleted_at: '2026-06-15T10:21:00Z'
        })});

        loadOlderMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [
                makeMsg(10, { sender: 'alice', content: 'Old 10', timestamp: '2026-06-15T09:10:00Z' }),
                makeMsg(11, { sender: 'bob', content: 'Old 11', timestamp: '2026-06-15T09:11:00Z' })
            ],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        const domIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        const el10Text = messagesEl.querySelector('.msg[data-message-id="10"]').dataset.text;
        const el10ReactCount = messagesEl.querySelectorAll('.msg[data-message-id="10"] .reaction-chip').length;
        const el11Deleted = messagesEl.querySelector('.msg[data-message-id="11"]').dataset.isDeleted;

        // 30. Conversation switch clears old pending buffers
        handleSocketMessage({ data: JSON.stringify({
            type: 'message_updated', id: 999, text: 'Unloaded 999', edited_at: '2026-06-15T10:25:00Z'
        })});
        const hadPending999BeforeSwitch = Boolean(window.pendingMessageEdits['999']);
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const hasPending999AfterSwitch = Boolean(window.pendingMessageEdits && window.pendingMessageEdits['999']);

        return {
            domIds,
            catchupBeforeTriggerUrl,
            el10Text,
            el10ReactCount,
            el11Deleted,
            hadPending999BeforeSwitch,
            hasPending999AfterSwitch
        };
        """)
        self.assertEqual(res["domIds"], [10, 11, 50, 53, 52])
        self.assertEqual(res["catchupBeforeTriggerUrl"], "/chat/history/bob/paginated?since_id=52&limit=50")
        self.assertEqual(res["el10Text"], "Edited unloaded 10")
        self.assertEqual(res["el10ReactCount"], 1)
        self.assertEqual(res["el11Deleted"], "true")
        self.assertTrue(res["hadPending999BeforeSwitch"])
        self.assertFalse(res["hasPending999AfterSwitch"])

    def test_4_search_and_reply_deep_navigation(self):
        """31-39. Loaded 0-call jump, nearby <=200 before-walk, deep around_id via search & reply, missing 404 safe, detached older/newer."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        // Latest 50: IDs 401..450 (msg 450 replies to deep unloaded msg 42)
        const initMsgs = Array.from({ length: 50 }, (_, idx) => makeMsg(401 + idx, idx === 49 ? {
            reply_to: { id: 42, sender: 'bob', sender_display_name: 'Bob', content: 'Deep target 42' }
        } : {}));
        global.__pendingFetches.shift().resolveJson({
            messages: initMsgs, has_more: true, next_cursor: 'c-401', has_newer: false, newer_cursor: null,
            snapshot_since_id: 450, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // 31. Loaded target 420 -> 0 API requests
        const callsBeforeLoadedJump = global.__fetchCalls.length;
        jumpToMessageById(420);
        const callsAfterLoadedJump = global.__fetchCalls.length;

        // 32. Nearby target 330 (401 - 330 = 71 <= 200) -> contiguous before pages
        jumpToMessageById(330);
        const beforePage1 = global.__pendingFetches.shift();
        beforePage1.resolveJson({
            messages: Array.from({ length: 50 }, (_, idx) => makeMsg(351 + idx)),
            has_more: true, next_cursor: 'c-351', has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const beforePage2 = global.__pendingFetches.shift();
        beforePage2.resolveJson({
            messages: Array.from({ length: 50 }, (_, idx) => makeMsg(301 + idx)),
            has_more: true, next_cursor: 'c-301', has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const nearbyDetached = messagePaginationState.isDetachedHistoryWindow;
        const msg230Loaded = Boolean(messagesEl.querySelector('.msg[data-message-id="330"]'));

        // 35. Missing / hard-deleted deep target (301 - 1 = 300 > 200 -> around_id 404) leaves existing timeline intact & shows toast
        jumpToMessageById(1);
        const missingAround = global.__pendingFetches.shift();
        missingAround.resolveJson({ detail: 'Message not found' }, 404);
        await flushMicrotasks();
        const stillHas230After404 = Boolean(messagesEl.querySelector('.msg[data-message-id="330"]'));
        const toastOn404 = global.__toasts[global.__toasts.length - 1].msg;

        // 33, 34, 36. Click reply preview on msg 450 -> jumps to unloaded original msg 42 via around_id!
        messagesEl.querySelector('.msg[data-message-id="450"] .msg-reply-preview').click();
        const aroundCall = global.__pendingFetches.shift();
        aroundCall.resolveJson({
            messages: [
                ...Array.from({ length: 10 }, (_, idx) => makeMsg(35 + idx, {
                    timestamp: '2026-06-14T10:' + String(idx).padStart(2, '0') + ':00Z'
                }))
            ],
            has_more: true, next_cursor: 'c-35',
            has_newer: true, newer_cursor: 'after-44',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const isDetachedAfterReply = messagePaginationState.isDetachedHistoryWindow;
        const detachedDomIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));

        // 37-39. Detached older + detached newer pagination (exclusive, overlap-safe)
        loadOlderMessages();
        const detachedOlderCall = global.__pendingFetches.shift();
        detachedOlderCall.resolveJson({
            messages: Array.from({ length: 5 }, (_, idx) => makeMsg(30 + idx, {
                timestamp: '2026-06-14T09:' + String(idx).padStart(2, '0') + ':00Z'
            })),
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        loadNewerMessages();
        const detachedNewerCall = global.__pendingFetches.shift();
        detachedNewerCall.resolveJson({
            messages: Array.from({ length: 5 }, (_, idx) => makeMsg(45 + idx, {
                timestamp: '2026-06-14T11:' + String(idx).padStart(2, '0') + ':00Z'
            })),
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'after-49',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const idsAfterDetachedPaging = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));

        return {
            callsBeforeLoadedJump,
            callsAfterLoadedJump,
            beforePage1Url: beforePage1.url,
            beforePage2Url: beforePage2.url,
            nearbyDetached,
            msg230Loaded,
            stillHas230After404,
            toastOn404,
            aroundUrl: aroundCall.url,
            isDetachedAfterReply,
            detachedDomIds,
            detachedOlderUrl: detachedOlderCall.url,
            detachedNewerUrl: detachedNewerCall.url,
            idsAfterDetachedPaging,
            stillDetachedBecauseHasNewer: messagePaginationState.isDetachedHistoryWindow
        };
        """)
        self.assertEqual(res["callsBeforeLoadedJump"], res["callsAfterLoadedJump"])
        self.assertEqual(res["beforePage1Url"], "/chat/history/bob/paginated?before=c-401&limit=50")
        self.assertEqual(res["beforePage2Url"], "/chat/history/bob/paginated?before=c-351&limit=50")
        self.assertFalse(res["nearbyDetached"])
        self.assertTrue(res["msg230Loaded"])
        self.assertTrue(res["stillHas230After404"])
        self.assertEqual(res["toastOn404"], "Message not available in this chat")
        self.assertEqual(res["aroundUrl"], "/chat/history/bob/paginated?around_id=42&limit=50")
        self.assertTrue(res["isDetachedAfterReply"])
        self.assertEqual(res["detachedDomIds"], list(range(35, 45)))
        self.assertEqual(res["detachedOlderUrl"], "/chat/history/bob/paginated?before=c-35&limit=50")
        self.assertEqual(res["detachedNewerUrl"], "/chat/history/bob/paginated?after=after-44&limit=50")
        self.assertEqual(res["idsAfterDetachedPaging"], list(range(30, 50)))
        self.assertTrue(res["stillDetachedBecauseHasNewer"])

    def test_5_detached_window_live_tail_and_cancellation(self):
        """40-51. Live & catchup stay out of detached DOM, update liveTailBoundary, gap blocks exit, full 5-cond transition, Jump to latest, switch race."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(499), makeMsg(500)],
            has_more: true, next_cursor: 'c-499', has_newer: false, newer_cursor: null,
            snapshot_since_id: 500, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        advanceTimersBy(200);

        // Enter detached window around msg 50 (499 - 50 > 200 -> direct around_id; returns 48..52)
        jumpToMessageById(50);
        global.__pendingFetches.shift().resolveJson({
            messages: [48, 49, 50, 51, 52].map(id => makeMsg(id, { timestamp: '2026-06-14T10:00:' + String(id).padStart(2, '0') + 'Z' })),
            has_more: true, next_cursor: 'c-48', has_newer: true, newer_cursor: 'after-52',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const detachedScrollBeforeLive = messagesEl.scrollTop;

        // 40-41. Live WS message 501 arrives while detached -> does NOT enter DOM, updates liveTailBoundary & pendingLiveMessages
        handleSocketMessage({ data: JSON.stringify({
            id: 501, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Detached live 501', timestamp: '2026-06-15T10:21:00Z', status: 'sent'
        })});
        const inDetachedDom201 = Boolean(messagesEl.querySelector('.msg[data-message-id="501"]'));
        const pendingLiveCountAfter201 = messagePaginationState.pendingLiveMessages.length;
        const liveTailAfter201 = messagePaginationState.liveTailBoundary.id;
        const detachedScrollAfterLive = messagesEl.scrollTop;

        // 42, 44, 45, 46. Disconnect & reconnect catch-up while detached: fail -> gap bar & preserves pending; retry -> recovers 502
        handleWebSocketDisconnected();
        reconnectWithJoin('bob');
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({}, 500);
        await flushMicrotasks();

        const hasGapWhileDetached = messagePaginationState.catchupHasKnownGap;
        const pendingPreservedAfterGap = messagePaginationState.pendingLiveMessages.length;
        const detachedBarVisibleOnGap = !document.getElementById('chat-history-detached-bar').hidden;

        retryCatchupRecovery();
        global.__pendingFetches.shift().resolveJson({
            messages: [
                makeMsg(501, { sender: 'bob', timestamp: '2026-06-15T10:21:00Z' }),
                makeMsg(502, { sender: 'bob', timestamp: '2026-06-15T10:22:00Z' })
            ],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 502
        });
        await flushMicrotasks();
        const liveTailAfterCatchup = messagePaginationState.liveTailBoundary.id;
        const inDetachedDom202 = Boolean(messagesEl.querySelector('.msg[data-message-id="502"]'));

        // 47. Scroll forward through detached newer pages until reaching 501 (has_newer: false) -> STILL behind liveTailBoundary (502), so MUST stay detached!
        loadNewerMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(498), makeMsg(499), makeMsg(500), makeMsg(501, { sender: 'bob', timestamp: '2026-06-15T10:21:00Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const stillDetachedBehindTail = messagePaginationState.isDetachedHistoryWindow;

        // 48-50. Jump to latest fetches fresh latest page, reconciles pending 502, clears detached & lands at bottom
        loadOlderMessages(); // start in-flight detached older request that Jump to latest must invalidate
        const abortedOlderByJump = global.__pendingFetches.shift();

        document.querySelector('.chat-history-jump-btn').click();
        const jumpLatestCall = global.__pendingFetches.shift();
        const oldDetachedAborted = abortedOlderByJump.aborted;
        jumpLatestCall.resolveJson({
            messages: [makeMsg(500), makeMsg(501, { sender: 'bob', timestamp: '2026-06-15T10:21:00Z' })],
            has_more: true, next_cursor: 'c-500', has_newer: false, newer_cursor: null,
            snapshot_since_id: 501, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        const detachedAfterJumpLatest = messagePaginationState.isDetachedHistoryWindow;
        const idsAfterJumpLatest = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        const bottomAfterJump = messagesEl.scrollTop === messagesEl.scrollHeight;

        // Also test Test 47 direct natural transition via after= when reaching liveTailBoundary 502 cleanly
        jumpToMessageById(10); // 500 - 10 > 200 -> direct around_id
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(10, { timestamp: '2026-06-14T10:00:00Z' })],
            has_more: false, next_cursor: null, has_newer: true, newer_cursor: 'after-10',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        loadNewerMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(502, { sender: 'bob', timestamp: '2026-06-15T10:22:00Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const naturalExitDetached = messagePaginationState.isDetachedHistoryWindow;

        // 51. Switching conversations during detached loading aborts/rejects stale around_id
        jumpToMessageById(15); // 502 - 15 > 200 -> direct around_id
        const bobAroundPending = global.__pendingFetches.shift();
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const bobAroundAborted = bobAroundPending.aborted;

        return {
            inDetachedDom201,
            pendingLiveCountAfter201,
            liveTailAfter201,
            scrollStable: detachedScrollBeforeLive === detachedScrollAfterLive,
            hasGapWhileDetached,
            pendingPreservedAfterGap,
            detachedBarVisibleOnGap,
            liveTailAfterCatchup,
            inDetachedDom202,
            stillDetachedBehindTail,
            oldDetachedAborted,
            jumpLatestUrl: jumpLatestCall.url,
            detachedAfterJumpLatest,
            idsAfterJumpLatest,
            bottomAfterJump,
            naturalExitDetached,
            bobAroundAborted,
            activeFriendFinal: currentFriend
        };
        """)
        self.assertFalse(res["inDetachedDom201"])
        self.assertEqual(res["pendingLiveCountAfter201"], 1)
        self.assertEqual(res["liveTailAfter201"], 501)
        self.assertTrue(res["scrollStable"])
        self.assertTrue(res["hasGapWhileDetached"])
        self.assertEqual(res["pendingPreservedAfterGap"], 1)
        self.assertTrue(res["detachedBarVisibleOnGap"])
        self.assertEqual(res["liveTailAfterCatchup"], 502)
        self.assertFalse(res["inDetachedDom202"])
        self.assertTrue(res["stillDetachedBehindTail"])
        self.assertTrue(res["oldDetachedAborted"])
        self.assertEqual(res["jumpLatestUrl"], "/chat/history/bob/paginated?limit=50")
        self.assertFalse(res["detachedAfterJumpLatest"])
        self.assertEqual(res["idsAfterJumpLatest"], [500, 501, 502])
        self.assertTrue(res["bottomAfterJump"])
        self.assertFalse(res["naturalExitDetached"])
        self.assertTrue(res["bobAroundAborted"])
        self.assertEqual(res["activeFriendFinal"], "carol")

    def test_6_defect_a_join_id_aba_switching(self):
        """Defect A: A->B->A switching rejects stale join_id acks and only accepts latest join_id."""
        res = self._run_ui07e_harness("""
        // 1. Open bob (#1) -> record join1
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const join1 = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        const bob1Init = global.__pendingFetches.shift();

        // 2. Switch to carol -> old bob1 ack must be rejected
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const carolInit = global.__pendingFetches.shift();
        carolInit.resolveJson({
            messages: [makeMsg(10, { sender: 'carol' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: 10, next_since_id: null
        });
        await flushMicrotasks();
        handleSocketMessage({ data: JSON.stringify({
            type: 'room_joined', room: 'bob', include_history: false, join_id: join1.join_id
        })});
        const carolTriggeredAfterOldBobAck = global.__pendingFetches.length;

        // 3. Switch back to bob (#2) BEFORE any bob ack resolves
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const join2 = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        const bob2Init = global.__pendingFetches.shift();
        bob2Init.resolveJson({
            messages: [makeMsg(50)],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: 50, next_since_id: null
        });
        await flushMicrotasks();

        // Old bob join1 ack arrives on bob #2 -> MUST NOT accept or trigger since_id catch-up!
        handleSocketMessage({ data: JSON.stringify({
            type: 'room_joined', room: 'bob', include_history: false, join_id: join1.join_id
        })});
        const fetchesAfterOldBobAckOnBob2 = global.__pendingFetches.length;
        const joinedAfterOldAck = messagePaginationState.wsRoomJoined;

        // Latest bob join2 ack completes bob #2 cleanly
        handleSocketMessage({ data: JSON.stringify({
            type: 'room_joined', room: 'bob', include_history: false, join_id: join2.join_id
        })});
        const validCatchup = global.__pendingFetches.shift();
        validCatchup.resolveJson({
            messages: [makeMsg(51)],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 51
        });
        await flushMicrotasks();

        return {
            distinctJoinIds: join1.join_id !== join2.join_id,
            bob1InitAborted: bob1Init.aborted,
            carolTriggeredAfterOldBobAck,
            fetchesAfterOldBobAckOnBob2,
            joinedAfterOldAck,
            validCatchupUrl: validCatchup.url,
            finalJoined: messagePaginationState.wsRoomJoined,
            finalSynced: messagePaginationState.isLiveSynchronized,
            finalWatermark: messagePaginationState.catchupSinceId
        };
        """)
        self.assertTrue(res["distinctJoinIds"])
        self.assertTrue(res["bob1InitAborted"])
        self.assertEqual(res["carolTriggeredAfterOldBobAck"], 0)
        self.assertEqual(res["fetchesAfterOldBobAckOnBob2"], 0)
        self.assertFalse(res["joinedAfterOldAck"])
        self.assertEqual(res["validCatchupUrl"], "/chat/history/bob/paginated?since_id=50&limit=50")
        self.assertTrue(res["finalJoined"])
        self.assertTrue(res["finalSynced"])
        self.assertEqual(res["finalWatermark"], 51)

    def test_7_defect_b_disconnect_during_initial_catchup(self):
        """Defect B: Disconnect before ack or during initial catch-up keeps gap state active, commits valid page, and resumes cleanly."""
        res = self._run_ui07e_harness("""
        // 1. Disconnect BEFORE room_joined
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(99), makeMsg(100)],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: 100, next_since_id: null
        });
        await flushMicrotasks();
        handleWebSocketDisconnected();
        const gapAfterEarlyDisconnect = messagePaginationState.catchupHasKnownGap;
        const syncedAfterEarlyDisconnect = messagePaginationState.isLiveSynchronized;

        // Reconnect and send join -> ack -> initial catch-up starts from since_id=100
        reconnectWithJoin('bob');
        ackCurrentJoin('bob');
        const initialCatchupReq = global.__pendingFetches.shift();

        // 2. Disconnect WHILE initial catch-up HTTP request is still in flight!
        handleWebSocketDisconnected();

        // 3. Page 1 resolves after disconnect (still valid REST page for 101..102!)
        initialCatchupReq.resolveJson({
            messages: [makeMsg(101), makeMsg(102)],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 102
        });
        await flushMicrotasks();

        const watermarkCommittedOffline = messagePaginationState.catchupSinceId;
        const coordCompleteOffline = messagePaginationState.initialCoordComplete;
        const gapWhileStillDisconnected = messagePaginationState.catchupHasKnownGap;
        const syncedWhileDisconnected = messagePaginationState.isLiveSynchronized;
        const gapBannerVisibleWhileDisconnected = !document.getElementById('chat-history-detached-bar').hidden;

        // 6-7. Reconnect (and repeated reconnect trigger): resumes from committed watermark 102 cleanly without overlap
        reconnectWithJoin('bob');
        const reconnectJoin = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        handleRoomJoinedAck({ type: 'room_joined', room: 'bob', include_history: false, join_id: reconnectJoin.join_id });
        // Second reconnect trigger while catch-up is in flight coalesces
        runCatchupRecovery({ convToken: messagePaginationState.conversationToken, isInitialCoordination: false });
        const overlappingFetches = global.__pendingFetches.length;

        const resumeCall = global.__pendingFetches.shift();
        resumeCall.resolveJson({
            messages: [makeMsg(103)],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 103
        });
        await flushMicrotasks();

        // Queued coalesced rerun starts sequentially from committed 103 after resumeCall finishes
        const coalescedRerun = global.__pendingFetches.shift();
        coalescedRerun.resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        return {
            gapAfterEarlyDisconnect,
            syncedAfterEarlyDisconnect,
            watermarkCommittedOffline,
            coordCompleteOffline,
            gapWhileStillDisconnected,
            syncedWhileDisconnected,
            gapBannerVisibleWhileDisconnected,
            overlappingFetches,
            resumeUrl: resumeCall.url,
            coalescedRerunUrl: coalescedRerun.url,
            finalSynced: messagePaginationState.isLiveSynchronized,
            finalGap: messagePaginationState.catchupHasKnownGap,
            finalWatermark: messagePaginationState.catchupSinceId
        };
        """)
        self.assertTrue(res["gapAfterEarlyDisconnect"])
        self.assertFalse(res["syncedAfterEarlyDisconnect"])
        self.assertEqual(res["watermarkCommittedOffline"], 102)
        self.assertTrue(res["coordCompleteOffline"])
        self.assertTrue(res["gapWhileStillDisconnected"])
        self.assertFalse(res["syncedWhileDisconnected"])
        self.assertTrue(res["gapBannerVisibleWhileDisconnected"])
        self.assertEqual(res["overlappingFetches"], 1)
        self.assertEqual(res["resumeUrl"], "/chat/history/bob/paginated?since_id=102&limit=50")
        self.assertEqual(res["coalescedRerunUrl"], "/chat/history/bob/paginated?since_id=103&limit=50")
        self.assertTrue(res["finalSynced"])
        self.assertFalse(res["finalGap"])
        self.assertEqual(res["finalWatermark"], 103)

    def test_8_defect_c_backdated_message_in_detached_pending(self):
        """Defect C: Backdated message with higher ID and older timestamp than detached newest stays pending until Jump to latest."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(499, { timestamp: '2026-06-15T10:08:00Z' }), makeMsg(500, { timestamp: '2026-06-15T10:10:00Z' })],
            has_more: true, next_cursor: 'c-499', has_newer: false, newer_cursor: null,
            snapshot_since_id: 500, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // Enter detached window around msg 50
        jumpToMessageById(50);
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(50, { timestamp: '2026-06-14T10:00:00Z' })],
            has_more: false, next_cursor: null, has_newer: true, newer_cursor: 'after-50',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // 1-3. Backdated msg 505 arrives with timestamp 10:09 (earlier than msg 500 @ 10:10!) while detached
        handleSocketMessage({ data: JSON.stringify({
            id: 505, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Backdated 505', timestamp: '2026-06-15T10:09:00Z', status: 'sent'
        })});

        // 4-5. Newer page reaches msg 500 @ 10:10 with has_newer=false, WITHOUT 505 included in this page
        loadNewerMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(499, { timestamp: '2026-06-15T10:08:00Z' }), makeMsg(500, { timestamp: '2026-06-15T10:10:00Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        const inDetachedDom505 = Boolean(messagesEl.querySelector('.msg[data-message-id="505"]'));
        const pendingIdsAfterAfterPage = messagePaginationState.pendingLiveMessages.map(m => m.id);
        const stillDetachedWith505Pending = messagePaginationState.isDetachedHistoryWindow;

        // 6-7. Jump to latest reconciles 505 chronologically without duplicating
        jumpToLatestMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(499, { timestamp: '2026-06-15T10:08:00Z' }), makeMsg(500, { timestamp: '2026-06-15T10:10:00Z' })],
            has_more: true, next_cursor: 'c-499', has_newer: false, newer_cursor: null,
            snapshot_since_id: 505, next_since_id: null
        });
        await flushMicrotasks();

        const idsAfterJump = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        return {
            inDetachedDom505,
            pendingIdsAfterAfterPage,
            stillDetachedWith505Pending,
            detachedAfterJump: messagePaginationState.isDetachedHistoryWindow,
            idsAfterJump,
            count505: messagesEl.querySelectorAll('.msg[data-message-id="505"]').length
        };
        """)
        self.assertFalse(res["inDetachedDom505"])
        self.assertEqual(res["pendingIdsAfterAfterPage"], [505])
        self.assertTrue(res["stillDetachedWith505Pending"])
        self.assertFalse(res["detachedAfterJump"])
        self.assertEqual(res["idsAfterJump"], [499, 505, 500])
        self.assertEqual(res["count505"], 1)

    def test_9_defect_d_pending_live_queue_overflow(self):
        """Defect D: Overflow >500 queued messages while detached keeps buffer bounded, flags overflow, blocks auto-exit, and clears on Jump to latest."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(499), makeMsg(500)],
            has_more: true, next_cursor: 'c-499', has_newer: false, newer_cursor: null,
            snapshot_since_id: 500, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        jumpToMessageById(10);
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(10, { timestamp: '2026-06-14T10:00:00Z' })],
            has_more: false, next_cursor: null, has_newer: true, newer_cursor: 'after-10',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // 1-2. Deliver 503 live messages while detached
        for (let i = 501; i <= 1003; i++) {
            handleSocketMessage({ data: JSON.stringify({
                id: i, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
                text: 'Burst ' + i, timestamp: '2026-06-15T12:' + String(Math.floor((i - 501) / 60)).padStart(2, '0') + ':' + String((i - 501) % 60).padStart(2, '0') + 'Z',
                status: 'sent'
            })});
        }

        const queueLenBounded = messagePaginationState.pendingLiveMessages.length;
        const overflowFlagSet = messagePaginationState.pendingLiveOverflow;
        const overflowCount = messagePaginationState.pendingLiveOverflowCount;
        const barTextWithOverflow = document.querySelector('#chat-history-detached-bar .chat-history-status-text').textContent;
        const syncedWithOverflow = messagePaginationState.isLiveSynchronized;

        // 5. Even if after= catches DOM up to liveTailBoundary 1003, overflow + remaining pending MUST block automatic exit
        loadNewerMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(1003, { timestamp: '2026-06-15T12:08:22Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const stillDetachedOnOverflow = messagePaginationState.isDetachedHistoryWindow;

        // 6-7. Jump to latest fetches latest page and clears overflow after recovery
        jumpToLatestMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(1002, { timestamp: '2026-06-15T12:08:21Z' }), makeMsg(1003, { timestamp: '2026-06-15T12:08:22Z' })],
            has_more: true, next_cursor: 'c-1002', has_newer: false, newer_cursor: null,
            snapshot_since_id: 1003, next_since_id: null
        });
        await flushMicrotasks();

        return {
            queueLenBounded,
            overflowFlagSet,
            overflowCount,
            barTextWithOverflow,
            syncedWithOverflow,
            stillDetachedOnOverflow,
            overflowClearedAfterJump: messagePaginationState.pendingLiveOverflow,
            detachedAfterJump: messagePaginationState.isDetachedHistoryWindow,
            syncedAfterJump: messagePaginationState.isLiveSynchronized
        };
        """)
        self.assertEqual(res["queueLenBounded"], 500)
        self.assertTrue(res["overflowFlagSet"])
        self.assertEqual(res["overflowCount"], 3)
        self.assertIn("500+ new", res["barTextWithOverflow"])
        self.assertFalse(res["syncedWithOverflow"])
        self.assertTrue(res["stillDetachedOnOverflow"])
        self.assertFalse(res["overflowClearedAfterJump"])
        self.assertFalse(res["detachedAfterJump"])
        self.assertTrue(res["syncedAfterJump"])

    def test_10_defect_e_deferred_deep_navigation_during_initial(self):
        """Defect E: Deep navigation during pending initial REST or before room_joined defers safely, keeps WS frames & watermark, and cancels on switch."""
        res = self._run_ui07e_harness("""
        // Case 1: Deep navigation requested BEFORE initial REST finishes
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const bobInit = global.__pendingFetches.shift();
        jumpToMessageById(10); // Request deep jump before initial REST completes -> must defer, NOT abort bobInit!
        const bobInitAbortedByJump = bobInit.aborted;
        const deferredBeforeRest = messagePaginationState.deferredNavigation ? messagePaginationState.deferredNavigation.messageId : null;

        // Live frame 501 arrives while deferred
        handleSocketMessage({ data: JSON.stringify({
            id: 501, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live while deferred 501', timestamp: '2026-06-15T10:25:00Z', status: 'sent'
        })});

        bobInit.resolveJson({
            messages: [makeMsg(500)],
            has_more: true, next_cursor: 'c-500', has_newer: false, newer_cursor: null,
            snapshot_since_id: 500, next_since_id: null
        });
        await flushMicrotasks();

        // Still before room_joined: around_id MUST NOT fire yet!
        const fetchesBeforeAck = global.__pendingFetches.length;

        ackCurrentJoin('bob');
        const initialCatchup = global.__pendingFetches.shift();
        initialCatchup.resolveJson({
            messages: [makeMsg(501, { sender: 'bob', timestamp: '2026-06-15T10:25:00Z' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: 501
        });
        await flushMicrotasks();

        // Now deferred around_id=10 fires automatically!
        const deferredAroundReq = global.__pendingFetches.shift();
        deferredAroundReq.resolveJson({
            messages: [makeMsg(10, { timestamp: '2026-06-14T10:00:00Z' })],
            has_more: false, next_cursor: null, has_newer: true, newer_cursor: 'after-10',
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        const bobWatermark = messagePaginationState.catchupSinceId; // Must remain 501 (not overwritten by around_id!)
        const bobLiveTailAfterAround = messagePaginationState.liveTailBoundary.id; // Must still track 501!
        const bobDetachedActive = messagePaginationState.isDetachedHistoryWindow;

        // Case 2: Deep navigation requested AFTER REST but BEFORE room_joined, then canceled by conversation switch
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(600, { sender: 'carol' })],
            has_more: true, next_cursor: 'c-600', has_newer: false, newer_cursor: null,
            snapshot_since_id: 600, next_since_id: null
        });
        await flushMicrotasks();
        jumpToMessageById(5); // Deferred because carol room_joined not yet received
        const carolDeferred = Boolean(messagePaginationState.deferredNavigation);

        // Switch to dave before carol room_joined arrives -> cancels carol's deferred navigation!
        startChat({ username: 'dave', display_name: 'Dave', is_online: true });
        const daveInit = global.__pendingFetches.shift();
        const deferredClearedOnSwitch = messagePaginationState.deferredNavigation === null;
        daveInit.resolveJson({
            messages: [makeMsg(700, { sender: 'dave' })],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: 700, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('dave');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        const daveFetchesRemaining = global.__pendingFetches.length;

        return {
            bobInitAbortedByJump,
            deferredBeforeRest,
            fetchesBeforeAck,
            deferredAroundUrl: deferredAroundReq.url,
            bobWatermark,
            bobLiveTailAfterAround,
            bobDetachedActive,
            carolDeferred,
            deferredClearedOnSwitch,
            daveFetchesRemaining,
            daveDetached: messagePaginationState.isDetachedHistoryWindow
        };
        """)
        self.assertFalse(res["bobInitAbortedByJump"])
        self.assertEqual(res["deferredBeforeRest"], "10")
        self.assertEqual(res["fetchesBeforeAck"], 0)
        self.assertEqual(res["deferredAroundUrl"], "/chat/history/bob/paginated?around_id=10&limit=50")
        self.assertEqual(res["bobWatermark"], 501)
        self.assertEqual(res["bobLiveTailAfterAround"], 501)
        self.assertTrue(res["bobDetachedActive"])
        self.assertTrue(res["carolDeferred"])
        self.assertTrue(res["deferredClearedOnSwitch"])
        self.assertEqual(res["daveFetchesRemaining"], 0)
        self.assertFalse(res["daveDetached"])

    def test_11_defect_f_monotonic_status_and_minor_cleanup(self):
        """Defect F & 8.1/8.2: Pending & live statuses never downgrade read/delivered, preserve readAt, clean stale pending edits on delete."""
        res = self._run_ui07e_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(100, { sender: 'alice', status: 'read', read_at: '2026-06-15T10:10:00Z' })],
            has_more: true, next_cursor: 'c-100', has_newer: false, newer_cursor: null,
            snapshot_since_id: 100, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('bob');
        global.__pendingFetches.shift().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // Buffer statuses for unloaded messages 10..13 before older page loads
        updateMessageStatus(10, 'delivered', null); // REST is read -> stays read
        updateMessageStatus(11, 'sent', null);      // REST is delivered -> stays delivered
        updateMessageStatus(12, 'delivered', null); // REST is sent -> upgrades to delivered
        updateMessageStatus(13, 'read', '2026-06-15T10:05:00Z'); // REST is delivered -> upgrades to read

        // Minor 8.2: pending edit for msg 14, then msg 14 deleted -> obsolete edit cleaned & later edit ignored
        updateMessageContent(14, 'Temp edit 14', '2026-06-15T10:06:00Z');
        const hadPendingEdit14 = Boolean(window.pendingMessageEdits['14']);
        updateDeletedMessage(14, 'This message was deleted', '2026-06-15T10:07:00Z');
        const cleanedPendingEdit14AfterDelete = !window.pendingMessageEdits['14'];
        // Stale delayed edit arrives after delete -> still blocked!
        updateMessageContent(14, 'Zombie edit 14', '2026-06-15T10:08:00Z');
        const blockedEditAfterDelete = !window.pendingMessageEdits['14'];

        loadOlderMessages();
        global.__pendingFetches.shift().resolveJson({
            messages: [
                makeMsg(10, { sender: 'alice', status: 'read', is_read: true, read_at: '2026-06-15T10:01:00Z' }),
                makeMsg(11, { sender: 'alice', status: 'delivered', is_read: false }),
                makeMsg(12, { sender: 'alice', status: 'sent', is_read: false }),
                makeMsg(13, { sender: 'alice', status: 'delivered', is_read: false }),
                makeMsg(14, { sender: 'alice', content: 'Orig 14', is_deleted: false })
            ],
            has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // Live downgrade attempt on rendered DOM messages
        updateMessageStatus(10, 'delivered', null);
        updateMessageStatus(11, 'sent', null);
        // Live edit attempt onto already deleted DOM message 14 -> must NOT restore text!
        updateMessageContent(14, 'Restored zombie text', '2026-06-15T10:09:00Z');
        // Minor 8.1: unsafe selector characters cannot throw
        updateDeletedMessage('14"]', 'Ignored bad', '');
        updateMessageContent('14"]', 'Ignored bad', '');

        const m10 = messagesEl.querySelector('.msg[data-message-id="10"]');
        const m11 = messagesEl.querySelector('.msg[data-message-id="11"]');
        const m12 = messagesEl.querySelector('.msg[data-message-id="12"]');
        const m13 = messagesEl.querySelector('.msg[data-message-id="13"]');
        const m14 = messagesEl.querySelector('.msg[data-message-id="14"]');

        return {
            m10Status: m10.dataset.status,
            m10ReadAt: m10.dataset.readAt,
            m11Status: m11.dataset.status,
            m12Status: m12.dataset.status,
            m13Status: m13.dataset.status,
            m13ReadAt: m13.dataset.readAt,
            hadPendingEdit14,
            cleanedPendingEdit14AfterDelete,
            blockedEditAfterDelete,
            m14Deleted: m14.dataset.isDeleted,
            m14Text: m14.dataset.text
        };
        """)
        self.assertEqual(res["m10Status"], "read")
        self.assertEqual(res["m10ReadAt"], "2026-06-15T10:01:00Z")
        self.assertEqual(res["m11Status"], "delivered")
        self.assertEqual(res["m12Status"], "delivered")
        self.assertEqual(res["m13Status"], "read")
        self.assertEqual(res["m13ReadAt"], "2026-06-15T10:05:00Z")
        self.assertTrue(res["hadPendingEdit14"])
        self.assertTrue(res["cleanedPendingEdit14AfterDelete"])
        self.assertTrue(res["blockedEditAfterDelete"])
        self.assertEqual(res["m14Deleted"], "true")
        self.assertEqual(res["m14Text"], "This message was deleted")

    def test_12_mobile_search_result_navigation_regressions(self):
        """Android search result navigation: loaded, nearby, deep around_id, desktop parity, jumpToLatest, conversation switch, search cancel."""
        res = self._run_ui07e_harness("""
        // Attach a .chat-area parent around messages-stage so updateEmojiPickerBounds updates --chat-viewport-height
        const chatAreaEl = new MockElement('div');
        chatAreaEl.className = 'chat-area';
        const styleProps = {};
        chatAreaEl.style.setProperty = (k, v) => { styleProps[k] = v; };
        chatAreaEl.style.removeProperty = (k) => { delete styleProps[k]; };
        chatAreaEl.style.getPropertyValue = (k) => styleProps[k] || '';
        chatAreaEl.appendChild(messagesStageEl);
        bodyEl.appendChild(chatAreaEl);

        const emojiHost = ensureEl('emoji-picker-host', 'div');
        emojiHost.style.setProperty = () => {};
        emojiHost.style.removeProperty = () => {};
        emojiHost.style.getPropertyValue = () => '';

        // Simulate realistic scrollIntoView centering and mobile viewport height changes
        global.__onMockScrollIntoView = (el) => {
            if (!el || !messagesEl.contains(el)) return;
            const offset = computeOffsetTopWithin(el, messagesEl);
            const h = computeElementHeight(el);
            const maxTop = Math.max(0, messagesEl.scrollHeight - messagesEl.clientHeight);
            const centered = Math.max(0, Math.min(maxTop, offset - Math.floor((messagesEl.clientHeight - h) / 2)));
            messagesEl.scrollTop = centered;
            messagesEl.dispatch('scroll');
        };

        function setMobileViewport(vvHeight) {
            window.innerWidth = 390;
            window.innerHeight = vvHeight;
            window.visualViewport.width = 390;
            window.visualViewport.height = vvHeight;
            messagesEl.clientHeight = Math.max(180, vvHeight - 160);
        }

        function fireViewportResize(vvHeight) {
            setMobileViewport(vvHeight);
            (vvListeners['resize'] || []).forEach((fn) => fn());
            (winListeners['resize'] || []).forEach((fn) => fn());
        }

        function isElVisibleInMessages(el) {
            if (!el || !messagesEl.contains(el)) return false;
            const top = computeOffsetTopWithin(el, messagesEl);
            const bottom = top + computeElementHeight(el);
            return bottom > messagesEl.scrollTop && top < (messagesEl.scrollTop + messagesEl.clientHeight);
        }

        async function openBobWithLatest50(startId = 251, endId = 300) {
            startChat({ username: 'bob', display_name: 'Bob', is_online: true });
            const msgs = [];
            for (let i = startId; i <= endId; i++) msgs.push(makeMsg(i));
            global.__pendingFetches.shift().resolveJson({
                messages: msgs, has_more: true, next_cursor: 'c-' + startId,
                has_newer: false, newer_cursor: null, snapshot_since_id: endId, next_since_id: null
            });
            await flushMicrotasks();
            ackCurrentJoin('bob');
            global.__pendingFetches.shift().resolveJson({
                messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
                snapshot_since_id: null, next_since_id: null
            });
            await flushMicrotasks();
            flushAllRafs();
            advanceTimersBy(200);
        }

        // 1. Loaded historical target + mobile keyboard open -> blur -> resize during jump
        setMobileViewport(760);
        await openBobWithLatest50(251, 300);
        const bottomScrollAfterOpen = messagesEl.scrollTop;

        openConversationSearchOverlay();
        advanceTimersBy(60); // #chat-search-input focused -> Android keyboard opens
        fireViewportResize(420);
        const viewportVarWithKeyboard = styleProps['--chat-viewport-height'] || '';

        searchConversationMessages('Msg 260');
        global.__pendingFetches.shift().resolveJson([makeMsg(260, { content: 'Msg 260 target' })]);
        await flushMicrotasks();

        const loadedItem = document.getElementById('chat-search-results').querySelector('.chat-search-result-item');
        loadedItem.click();
        const pinnedImmediatelyOnClick = messageScrollState.isUserPinnedBottom;
        const overlayDisplayAfterClick = document.getElementById('chat-search-overlay').style.display;

        // Keyboard begins closing even before rAF runs, and continues resizing during jump-target
        fireViewportResize(560);
        flushAllRafs();
        const kindDuringLoadedJump = messageScrollState.programmaticScroll.kind;
        fireViewportResize(760);
        flushAllRafs();
        advanceTimersBy(200);

        const loadedTargetEl = messagesEl.querySelector('.msg[data-message-id="260"]');
        const loadedScrollTop = messagesEl.scrollTop;
        const loadedTargetVisible = isElVisibleInMessages(loadedTargetEl);
        const loadedPinnedAfter = messageScrollState.isUserPinnedBottom;
        const loadedProtectionCleared = !messageScrollState.targetNavigation.active;

        // 2. Nearby unloaded target (<= 200 IDs older): resize while older fetch pending AND during positioning
        scrollMessagesToBottom({ smooth: false });
        advanceTimersBy(200);
        openConversationSearchOverlay();
        advanceTimersBy(60);
        fireViewportResize(420);

        searchConversationMessages('Msg 220');
        global.__pendingFetches.shift().resolveJson([makeMsg(220, { content: 'Msg 220 nearby' })]);
        await flushMicrotasks();

        document.getElementById('chat-search-results').querySelector('.chat-search-result-item').click();
        flushAllRafs(); // calls jumpToMessageById(220) -> loadOlderMessages()
        // Keyboard resize fires while older-page fetch is still pending!
        fireViewportResize(600);
        flushAllRafs();

        const olderMsgs201To250 = [];
        for (let i = 201; i <= 250; i++) olderMsgs201To250.push(makeMsg(i));
        global.__pendingFetches.shift().resolveJson({
            messages: olderMsgs201To250, has_more: true, next_cursor: 'c-201',
            has_newer: false, newer_cursor: null, snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // Final keyboard resize fires while target 220 is being positioned
        fireViewportResize(760);
        flushAllRafs();
        advanceTimersBy(200);

        const nearbyTargetEl = messagesEl.querySelector('.msg[data-message-id="220"]');
        const nearbyTargetVisible = isElVisibleInMessages(nearbyTargetEl);
        const nearbyPinnedAfter = messageScrollState.isUserPinnedBottom;
        const nearbyNotAtBottom = messagesEl.scrollTop < (messagesEl.scrollHeight - messagesEl.clientHeight - 100);

        // 3. Deep unloaded target (around_id > 200 IDs older): around_id resolves BEFORE keyboard finishes dismissing
        await openBobWithLatest50(451, 500);
        openConversationSearchOverlay();
        advanceTimersBy(60);
        fireViewportResize(420);

        searchConversationMessages('Msg 25');
        global.__pendingFetches.shift().resolveJson([makeMsg(25, { content: 'Msg 25 deep' })]);
        await flushMicrotasks();

        document.getElementById('chat-search-results').querySelector('.chat-search-result-item').click();
        flushAllRafs(); // fires around_id=25 while vvHeight is still 420

        const aroundMsgs = [];
        for (let i = 1; i <= 50; i++) aroundMsgs.push(makeMsg(i, { timestamp: '2026-06-14T10:' + String(i).padStart(2, '0') + ':00Z' }));
        global.__pendingFetches.shift().resolveJson({
            messages: aroundMsgs, has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'after-50', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // Now keyboard dismissal expands viewport back to 760 while target 25 is positioning
        fireViewportResize(760);
        flushAllRafs();
        advanceTimersBy(200);

        const deepTargetEl = messagesEl.querySelector('.msg[data-message-id="25"]');
        const deepDetachedActive = messagePaginationState.isDetachedHistoryWindow;
        const deepTargetVisible = isElVisibleInMessages(deepTargetEl);
        const deepPinnedAfter = messageScrollState.isUserPinnedBottom;
        const deepProtectionCleared = !messageScrollState.targetNavigation.active;

        // 4. Latest-message navigation restores bottom-pinned state and live messages stay pinned
        jumpToLatestMessages();
        const latestMsgs = [];
        for (let i = 451; i <= 500; i++) latestMsgs.push(makeMsg(i));
        global.__pendingFetches.shift().resolveJson({
            messages: latestMsgs, has_more: true, next_cursor: 'c-451',
            has_newer: false, newer_cursor: null, snapshot_since_id: 500, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        const pinnedAfterJumpToLatest = messageScrollState.isUserPinnedBottom;
        const detachedAfterJumpToLatest = messagePaginationState.isDetachedHistoryWindow;
        handleSocketMessage({ data: JSON.stringify({
            id: 501, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live 501', timestamp: '2026-06-15T11:00:00Z', status: 'sent'
        })});
        flushAllRafs();
        advanceTimersBy(200);
        const live301AtBottom = messagesEl.scrollTop >= (messagesEl.scrollHeight - messagesEl.clientHeight - 5);

        // 5. Desktop regression (1024px, no visualViewport resize): loaded & deep search navigation still work
        window.innerWidth = 1024;
        window.innerHeight = 720;
        window.visualViewport.width = 1024;
        window.visualViewport.height = 720;
        messagesEl.clientHeight = 520;
        openConversationSearchOverlay();
        advanceTimersBy(60);
        searchConversationMessages('Msg 465');
        global.__pendingFetches.shift().resolveJson([makeMsg(465)]);
        await flushMicrotasks();
        document.getElementById('chat-search-results').querySelector('.chat-search-result-item').click();
        flushAllRafs();
        advanceTimersBy(200);
        const desktopTargetVisible = isElVisibleInMessages(messagesEl.querySelector('.msg[data-message-id="465"]'));
        const desktopPinnedAfter = messageScrollState.isUserPinnedBottom;

        // 6. Conversation switch cancels stale target navigation protection
        setMobileViewport(760);
        await openBobWithLatest50(251, 300);
        openConversationSearchOverlay();
        advanceTimersBy(60);
        fireViewportResize(420);
        searchConversationMessages('Msg 15');
        global.__pendingFetches.shift().resolveJson([makeMsg(15)]);
        await flushMicrotasks();
        document.getElementById('chat-search-results').querySelector('.chat-search-result-item').click();
        flushAllRafs(); // pending around_id=15 for bob

        // User switches to Carol while Bob's search jump was pending and viewport resizes back
        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const protectionClearedOnSwitch = !messageScrollState.targetNavigation.active;
        const carolMsgs = [];
        for (let i = 401; i <= 450; i++) carolMsgs.push(makeMsg(i, { sender: 'carol' }));
        const carolFetch = global.__pendingFetches.pop();
        carolFetch.resolveJson({
            messages: carolMsgs, has_more: false, next_cursor: null,
            has_newer: false, newer_cursor: null, snapshot_since_id: 450, next_since_id: null
        });
        await flushMicrotasks();
        ackCurrentJoin('carol');
        global.__pendingFetches.pop().resolveJson({
            messages: [], has_more: false, next_cursor: null, has_newer: false, newer_cursor: null,
            snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        fireViewportResize(760);
        flushAllRafs();
        advanceTimersBy(200);
        flushAllRafs();
        advanceTimersBy(200);
        const carolPinnedAfterResize = messageScrollState.isUserPinnedBottom;
        const carolAtBottom = messagesEl.scrollTop >= (messagesEl.scrollHeight - messagesEl.clientHeight - 5);

        // 7. Search cancellation without selection restores searchPreOpenScrollTop
        messagesEl.scrollTop = 180;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        openConversationSearchOverlay();
        advanceTimersBy(60);
        messagesEl.scrollTop = 20;
        closeConversationSearchOverlay(false);
        const restoredScrollTopOnCancel = messagesEl.scrollTop;

        return {
            bottomScrollAfterOpen,
            viewportVarWithKeyboard,
            pinnedImmediatelyOnClick,
            overlayDisplayAfterClick,
            kindDuringLoadedJump,
            loadedScrollTop,
            loadedTargetVisible,
            loadedPinnedAfter,
            loadedProtectionCleared,
            nearbyTargetVisible,
            nearbyPinnedAfter,
            nearbyNotAtBottom,
            deepDetachedActive,
            deepTargetVisible,
            deepPinnedAfter,
            deepProtectionCleared,
            pinnedAfterJumpToLatest,
            detachedAfterJumpToLatest,
            live301AtBottom,
            desktopTargetVisible,
            desktopPinnedAfter,
            protectionClearedOnSwitch,
            carolPinnedAfterResize,
            carolAtBottom,
            restoredScrollTopOnCancel
        };
        """)
        self.assertGreater(res["bottomScrollAfterOpen"], 0)
        self.assertEqual(res["viewportVarWithKeyboard"], "420px")
        self.assertFalse(res["pinnedImmediatelyOnClick"])
        self.assertEqual(res["overlayDisplayAfterClick"], "none")
        self.assertEqual(res["kindDuringLoadedJump"], "jump-target")
        self.assertLess(res["loadedScrollTop"], res["bottomScrollAfterOpen"])
        self.assertTrue(res["loadedTargetVisible"])
        self.assertFalse(res["loadedPinnedAfter"])
        self.assertTrue(res["loadedProtectionCleared"])
        self.assertTrue(res["nearbyTargetVisible"])
        self.assertFalse(res["nearbyPinnedAfter"])
        self.assertTrue(res["nearbyNotAtBottom"])
        self.assertTrue(res["deepDetachedActive"])
        self.assertTrue(res["deepTargetVisible"])
        self.assertFalse(res["deepPinnedAfter"])
        self.assertTrue(res["deepProtectionCleared"])
        self.assertTrue(res["pinnedAfterJumpToLatest"])
        self.assertFalse(res["detachedAfterJumpToLatest"])
        self.assertTrue(res["live301AtBottom"])
        self.assertTrue(res["desktopTargetVisible"])
        self.assertFalse(res["desktopPinnedAfter"])
        self.assertTrue(res["protectionClearedOnSwitch"])
        self.assertTrue(res["carolPinnedAfterResize"])
        self.assertTrue(res["carolAtBottom"])
        self.assertEqual(res["restoredScrollTopOnCancel"], 180)


if __name__ == "__main__":
    unittest.main()
