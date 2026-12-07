import json
import os
import re
import shutil
import subprocess
import unittest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_JS = os.path.join(REPO_ROOT, "static", "js")
STATIC_CSS = os.path.join(REPO_ROOT, "static", "css")
INDEX_HTML = os.path.join(REPO_ROOT, "static", "index.html")


class TestChatHistoryPaginationUI(unittest.TestCase):
    """UI-07D frontend verification suite for initial loading & older-message pagination."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("Node.js runtime not available for frontend VM harness")

    def _run_pagination_harness(self, js_code: str, client_height: int = 400):
        static_js_posix = STATIC_JS.replace("\\", "/")
        index_html_posix = INDEX_HTML.replace("\\", "/")

        harness = f"""
const fs = require('fs');
const vm = require('vm');

// --- Timers & rAF ---
let nowMs = new Date('2026-06-15T12:00:00.000Z').getTime();
let nextTimerId = 1;
const activeTimers = new Map();
let nextRafId = 1;
const pendingRafs = new Map();

const origSetTimeout = global.setTimeout;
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
global.flushMicrotasks = async (ticks = 10) => {{
    for (let i = 0; i < ticks; i++) {{
        await Promise.resolve();
    }}
}};

// --- Mock AbortController & fetch ---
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

// --- DOM with realistic vertical layout geometry ---
const allElementsById = new Map();

function createStyleObj(owner) {{
    const backing = {{ display: '', visibility: '', color: '' }};
    return new Proxy(backing, {{
        set(target, prop, value) {{
            target[prop] = value;
            return true;
        }}
    }});
}}

function computeElementHeight(el) {{
    if (!el || el.nodeType === 11) return 0;
    if (el.hidden || el.style.display === 'none') return 0;
    if (typeof el._explicitHeight === 'number') return el._explicitHeight;
    if (el.classList.contains('chat-history-top-bar')) {{
        return el.children.length > 0 ? 36 : 0;
    }}
    if (el.classList.contains('chat-history-initial-state')) return 44;
    if (el.classList.contains('chat-date-separator')) return 28;
    if (el.classList.contains('msg-image')) {{
        return el.classList.contains('loading') ? 120 : (typeof el._loadedHeight === 'number' ? el._loadedHeight : 120);
    }}
    if (el.classList.contains('msg')) {{
        let h = 48;
        const walkExtra = (node) => {{
            for (const c of node.children || []) {{
                if (c.classList && c.classList.contains('msg-image')) {{
                    h += c.classList.contains('loading') ? 120 : (typeof c._loadedHeight === 'number' ? c._loadedHeight : 120);
                }} else if (typeof c._extraHeight === 'number') {{
                    h += c._extraHeight;
                }}
                walkExtra(c);
            }}
        }};
        walkExtra(el);
        return h;
    }}
    let total = 0;
    for (const c of el.children || []) total += computeElementHeight(c);
    return total || 20;
}}

function computeOffsetTopWithin(target, container) {{
    if (!target || !container) return 0;
    if (typeof target._explicitOffsetTop === 'number') return target._explicitOffsetTop;
    let y = 0;
    for (const child of container.children) {{
        if (child === target) return y;
        y += computeElementHeight(child);
    }}
    return y;
}}

class MockClassList {{
    constructor(el) {{ this.el = el; this.set = new Set(); }}
    _syncFromClassName(str) {{
        this.set = new Set((str || '').split(/\\s+/).filter(Boolean));
    }}
    _syncToClassName() {{
        this.el._className = Array.from(this.set).join(' ');
    }}
    add(...cls) {{ cls.filter(Boolean).forEach(c => this.set.add(c)); this._syncToClassName(); }}
    remove(...cls) {{ cls.forEach(c => this.set.delete(c)); this._syncToClassName(); }}
    toggle(c, force) {{
        if (force === undefined) {{
            if (this.set.has(c)) this.set.delete(c); else this.set.add(c);
        }} else if (force) this.set.add(c); else this.set.delete(c);
        this._syncToClassName();
    }}
    contains(c) {{ return this.set.has(c); }}
}}

class MockDocumentFragment {{
    constructor() {{
        this.nodeType = 11;
        this.children = [];
    }}
    removeChild(child) {{
        const idx = this.children.indexOf(child);
        if (idx !== -1) {{
            this.children.splice(idx, 1);
            child.parentNode = null;
        }}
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
        this.style = createStyleObj(this);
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
    get textContent() {{
        if (this._textContent) return this._textContent;
        return this.children.map(c => c.textContent).join('');
    }}
    set textContent(v) {{
        this._textContent = v == null ? '' : String(v);
        this.children = [];
    }}
    get innerText() {{ return this.textContent; }}
    set innerText(v) {{ this.textContent = v; }}
    get innerHTML() {{ return this._innerHTML; }}
    set innerHTML(v) {{
        this._innerHTML = String(v || '');
        if (this._innerHTML === '') {{
            this.children = [];
            this._textContent = '';
        }}
    }}
    get clientHeight() {{ return this._clientHeight; }}
    set clientHeight(v) {{ this._clientHeight = v; }}
    get scrollHeight() {{
        if (typeof this._explicitScrollHeight === 'number') return this._explicitScrollHeight;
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
        if (child.parentNode) child.parentNode.removeChild(child);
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
        if (newNode.parentNode) newNode.parentNode.removeChild(newNode);
        const idx = this.children.indexOf(refNode);
        if (idx === -1) return this.appendChild(newNode);
        newNode.parentNode = this;
        this.children.splice(idx, 0, newNode);
        return newNode;
    }}
    removeChild(child) {{
        const idx = this.children.indexOf(child);
        if (idx !== -1) {{
            this.children.splice(idx, 1);
            child.parentNode = null;
        }}
        return child;
    }}
    remove() {{
        if (this.parentNode) this.parentNode.removeChild(this);
    }}
    contains(node) {{
        if (node === this) return true;
        for (const c of this.children) {{
            if (c.contains && c.contains(node)) return true;
        }}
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
            type,
            target: this,
            currentTarget: this,
            defaultPrevented: false,
            preventDefault() {{ this.defaultPrevented = true; }},
            stopPropagation() {{}}
        }}, eventObj);
        const list = (this.listeners[type] || []).slice();
        for (const fn of list) fn(evt);
        return evt;
    }}
    click() {{ return this.dispatch('click'); }}
    scrollTo(opts) {{
        if (opts && typeof opts === 'object' && typeof opts.top === 'number') {{
            this.scrollTop = opts.top;
        }} else if (typeof opts === 'number') {{
            this.scrollTop = opts;
        }}
    }}
    scrollIntoView() {{}}
    focus() {{}}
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
            if (anc._matchesSingle && anc._matchesSingle(parts[idx])) {{
                idx -= 1;
            }}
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
    querySelector(selector) {{
        return this.querySelectorAll(selector)[0] || null;
    }}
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
const datePillEl = ensureEl('floating-date-pill', 'div');
const datePillTextEl = ensureEl('floating-date-pill-text', 'span');
datePillEl.appendChild(datePillTextEl);
messagesStageEl.appendChild(datePillEl);

const newMsgBtnEl = ensureEl('new-messages-indicator', 'button');
newMsgBtnEl.hidden = true;
const chatTitleEl = ensureEl('chat-title', 'div');
const chatStatusEl = ensureEl('chat-status', 'div');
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
ensureEl('list-area', 'div');
ensureEl('app-container', 'div');
ensureEl('login-screen', 'div');
ensureEl('username', 'input');
ensureEl('password', 'input');

const docListeners = {{}};
const winListeners = {{}};

global.document = {{
    body: bodyEl,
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
global.AppState = {{
    token: 'test-token',
    currentUser: 'alice',
    currentFriend: null,
    currentSection: 'chats',
    sessionGeneration: 1
}};
global.getSessionGeneration = () => currentSessionGen;
global.isSessionValid = (gen, user) => gen === currentSessionGen && user === global.currentUser && Boolean(global.token);
global.invalidateSessionGeneration = () => {{ currentSessionGen += 1; global.AppState.sessionGeneration = currentSessionGen; }};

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
    requestAnimationFrame: fakeRequestAnimationFrame,
    cancelAnimationFrame: fakeCancelAnimationFrame,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout
}};
global.fetch = mockFetch;
global.navigator = {{ maxTouchPoints: 0 }};
global.__sentWsFrames = [];
global.__toasts = [];
global.WebSocket = class MockWebSocket {{
    constructor(url) {{ this.url = url; this.readyState = 1; global.__lastWebSocket = this; }}
    send(raw) {{ global.__sentWsFrames.push(JSON.parse(raw)); }}
    close() {{ this.readyState = 3; }}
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

global.makeMsg = (id, opts = {{}}) => ({{
    id,
    sender: opts.sender || (id % 2 === 0 ? 'alice' : 'bob'),
    sender_display_name: opts.sender_display_name || (id % 2 === 0 ? 'Alice' : 'Bob'),
    receiver: opts.receiver || (id % 2 === 0 ? 'bob' : 'alice'),
    content: opts.content !== undefined ? opts.content : ('Msg ' + id),
    timestamp: opts.timestamp || ('2026-06-15T10:' + String(Math.floor(id / 60)).padStart(2, '0') + ':' + String(id % 60).padStart(2, '0') + 'Z'),
    status: opts.status || 'read',
    is_read: opts.is_read !== undefined ? opts.is_read : true,
    is_deleted: Boolean(opts.is_deleted),
    deleted_at: opts.deleted_at || null,
    edited_at: opts.edited_at || null,
    reactions: opts.reactions || [],
    reply_to: opts.reply_to || null,
    image_url: opts.image_url || null,
    video_url: opts.video_url || null,
    file_url: opts.file_url || null,
    file_name: opts.file_name || null,
    file_size: opts.file_size || null,
    media_type: opts.media_type || 'text',
    voice_url: opts.voice_url || null
}});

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
        proc = subprocess.run(
            ["node", "-e", harness],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Node pagination harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
        return json.loads(lines[-1])

    def test_1_initial_load_renders_50_chronological_and_lands_at_bottom(self):
        """1-2. Initial load requests ?limit=50 with Auth, renders 50 messages chronologically, and lands at bottom."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const call = global.__pendingFetches.shift();
        const msgs = [];
        for (let i = 101; i <= 150; i++) msgs.push(makeMsg(i));

        call.resolveJson({
            messages: msgs.slice().reverse(), // Even if unsorted input, renders chronologically
            has_more: true,
            next_cursor: 'cursor-101',
            has_newer: false,
            newer_cursor: null,
            snapshot_since_id: 150,
            next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        const domIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        return {
            url: call.url,
            authHeader: call.opts && call.opts.headers ? call.opts.headers.Authorization : null,
            count: domIds.length,
            firstId: domIds[0],
            lastId: domIds[domIds.length - 1],
            isSortedAsc: domIds.every((id, idx) => idx === 0 || id > domIds[idx - 1]),
            scrollTop: messagesEl.scrollTop,
            scrollHeight: messagesEl.scrollHeight,
            snapshotSinceId: messagePaginationState.snapshotSinceId,
            hasMore: messagePaginationState.hasMore,
            nextCursor: messagePaginationState.nextCursor,
            unreadCount: messageScrollState.unreadNewCount
        };
        """)
        self.assertEqual(res["url"], "/chat/history/bob/paginated?limit=50")
        self.assertEqual(res["authHeader"], "Bearer test-token")
        self.assertEqual(res["count"], 50)
        self.assertEqual(res["firstId"], 101)
        self.assertEqual(res["lastId"], 150)
        self.assertTrue(res["isSortedAsc"])
        self.assertEqual(res["scrollTop"], res["scrollHeight"])
        self.assertEqual(res["snapshotSinceId"], 150)
        self.assertTrue(res["hasMore"])
        self.assertEqual(res["nextCursor"], "cursor-101")
        self.assertEqual(res["unreadCount"], 0)

    def test_2_empty_conversation_and_anti_flicker_120ms_delay(self):
        """3. Fast empty response (<120ms) suppresses loader; slow load (>120ms) shows loader until settled."""
        res = self._run_pagination_harness("""
        // Fast empty conversation
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        advanceTimersBy(60);
        const fastLoaderBefore120 = Boolean(messagesEl.querySelector('#chat-history-initial-loader'));
        const fastCall = global.__pendingFetches.shift();
        fastCall.resolveJson({
            messages: [], has_more: false, next_cursor: null,
            has_newer: false, newer_cursor: null, snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        advanceTimersBy(200);
        const loaderAfterFastEmpty = Boolean(messagesEl.querySelector('#chat-history-initial-loader'));
        const emptyMsgCount = messagesEl.querySelectorAll('.msg').length;

        // Slow conversation (> 120ms) shows loading placeholder without premature empty text
        startChat({ username: 'carol', display_name: 'Carol', is_online: false });
        const before120 = Boolean(messagesEl.querySelector('#chat-history-initial-loader'));
        advanceTimersBy(125);
        const after125 = Boolean(messagesEl.querySelector('#chat-history-initial-loader'));
        const slowCall = global.__pendingFetches.shift();
        slowCall.resolveJson({
            messages: [makeMsg(1, { sender: 'carol' })],
            has_more: false, next_cursor: null,
            has_newer: false, newer_cursor: null, snapshot_since_id: 1, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        const loaderClearedAfterResolve = !messagesEl.querySelector('#chat-history-initial-loader');
        const renderedAfterSlow = messagesEl.querySelectorAll('.msg').length;

        return {
            fastLoaderBefore120,
            loaderAfterFastEmpty,
            emptyMsgCount,
            before120,
            after125,
            loaderClearedAfterResolve,
            renderedAfterSlow
        };
        """)
        self.assertFalse(res["fastLoaderBefore120"])
        self.assertFalse(res["loaderAfterFastEmpty"])
        self.assertEqual(res["emptyMsgCount"], 0)
        self.assertFalse(res["before120"])
        self.assertTrue(res["after125"])
        self.assertTrue(res["loaderClearedAfterResolve"])
        self.assertEqual(res["renderedAfterSlow"], 1)

    def test_3_legacy_ws_replay_filtering_buffering_and_reconciliation(self):
        """4-7. Filters id<=snapshot_since_id unrendered replay frames, buffers during pending, reconciles existing & id>snapshot_since_id."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const initCall = global.__pendingFetches.shift();

        // While initial REST is pending, WS delivers:
        // - id 95 (edit/reaction/status queued too), id 99 (unrendered old msg), id 101 (already in REST batch), id 102 (newer than snapshot 101)
        handleSocketMessage({ data: JSON.stringify({
            id: 99, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Legacy replay 99', timestamp: '2026-06-15T09:59:00Z', status: 'read'
        })});
        handleSocketMessage({ data: JSON.stringify({
            id: 101, type: 'chat', sender: 'alice', sender_display_name: 'Alice',
            text: 'REST + WS overlap 101', timestamp: '2026-06-15T10:01:41Z', status: 'read'
        })});
        handleSocketMessage({ data: JSON.stringify({
            id: 102, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live during pending 102', timestamp: '2026-06-15T10:02:00Z', status: 'sent'
        })});
        // Reaction & edit event for message 100 arriving before REST finishes
        handleSocketMessage({ data: JSON.stringify({
            type: 'reaction_update', message_id: 100,
            reactions: [{ emoji: '🔥', count: 1, reacted_by_me: false, users: ['bob'] }]
        })});

        const domCountWhilePending = messagesEl.querySelectorAll('.msg').length;

        initCall.resolveJson({
            messages: [
                makeMsg(100, { sender: 'alice', status: 'sent', is_read: false }),
                makeMsg(101, { sender: 'alice', status: 'sent', is_read: false, content: 'REST + WS overlap 101' })
            ],
            has_more: true, next_cursor: 'cursor-100',
            has_newer: false, newer_cursor: null,
            snapshot_since_id: 101, next_since_id: null
        });
        await flushMicrotasks();
        const latestJoinFrame = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        handleSocketMessage({ data: JSON.stringify({
            type: 'room_joined', room: 'bob', room_id: 'dm_alice_bob',
            include_history: false, join_id: latestJoinFrame ? latestJoinFrame.join_id : undefined
        })});
        const catchupCall = global.__pendingFetches.shift();
        if (catchupCall) {
            catchupCall.resolveJson({
                messages: [], has_more: false, next_cursor: null,
                has_newer: false, newer_cursor: null,
                snapshot_since_id: null, next_since_id: null
            });
            await flushMicrotasks();
        }
        flushAllRafs();

        // Now post-init WS legacy replay sends old message 50 (<= 101, not in DOM) and replay of 100 (<= 101, IN DOM, status=read)
        handleSocketMessage({ data: JSON.stringify({
            id: 50, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Old replay 50', timestamp: '2026-06-15T09:50:00Z', status: 'read'
        })});
        handleSocketMessage({ data: JSON.stringify({
            id: 100, type: 'chat', sender: 'alice', sender_display_name: 'Alice',
            text: 'Msg 100', timestamp: '2026-06-15T10:01:40Z', status: 'read'
        })});
        // And live message 103 (> 101)
        handleSocketMessage({ data: JSON.stringify({
            id: 103, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live after init 103', timestamp: '2026-06-15T10:03:00Z', status: 'sent'
        })});

        const domIds = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));
        const el100 = messagesEl.querySelector('.msg[data-message-id="100"]');
        const el101 = messagesEl.querySelector('.msg[data-message-id="101"]');
        return {
            domCountWhilePending,
            domIds,
            el100Status: el100 ? el100.dataset.status : null,
            el100ReactionsCount: el100 ? el100.querySelectorAll('.reaction-chip').length : 0,
            el101Status: el101 ? el101.dataset.status : null,
            el101Count: messagesEl.querySelectorAll('.msg[data-message-id="101"]').length
        };
        """)
        self.assertEqual(res["domCountWhilePending"], 0)
        self.assertEqual(res["domIds"], [100, 101, 102, 103])
        self.assertEqual(res["el100Status"], "read")
        self.assertEqual(res["el100ReactionsCount"], 1)
        self.assertEqual(res["el101Status"], "read")
        self.assertEqual(res["el101Count"], 1)

    def test_4_scroll_up_loads_older_pages_sequentially_and_blocks_concurrent(self):
        """8-10, 13. Scroll <=120px requests ?before=&limit=50, locks duplicate scrolls, supports multi-page prepend, stops when has_more=false."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: Array.from({ length: 50 }, (_, idx) => makeMsg(101 + idx)),
            has_more: true, next_cursor: 'cursor-101',
            has_newer: false, newer_cursor: null, snapshot_since_id: 150, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200); // settle hydration

        // Scroll near top twice concurrently -> only 1 fetch should fire
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 90;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        messagesEl.scrollTop = 40;
        messagesEl.dispatch('scroll');
        flushAllRafs();

        const fetchesDuringFirstOlder = global.__pendingFetches.length;
        const firstOlderCall = global.__pendingFetches.shift();
        const loaderVisibleWhilePending = !messagesEl.querySelector('#chat-history-top-bar').hidden;

        firstOlderCall.resolveJson({
            messages: Array.from({ length: 50 }, (_, idx) => makeMsg(51 + idx)),
            has_more: true, next_cursor: 'cursor-51',
            has_newer: true, newer_cursor: 'newer-100', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        const afterPage2Count = messagesEl.querySelectorAll('.msg').length;
        const firstAfterPage2 = Number(messagesEl.querySelectorAll('.msg')[0].dataset.messageId);
        const loaderHiddenAfterPage2 = messagesEl.querySelector('#chat-history-top-bar').hidden;

        // Scroll near top again -> loads final page (1..50, overlap duplicate 51 included in payload to test dedup!)
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 50;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        const secondOlderCall = global.__pendingFetches.shift();
        secondOlderCall.resolveJson({
            messages: Array.from({ length: 51 }, (_, idx) => makeMsg(1 + idx)), // 1..51 overlaps 51!
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'newer-50', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        const afterPage3Ids = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));

        // Scroll near top again when has_more is false -> zero extra requests
        const callsBeforeTerminalScroll = global.__fetchCalls.length;
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 0;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        const callsAfterTerminalScroll = global.__fetchCalls.length;

        return {
            fetchesDuringFirstOlder,
            firstOlderUrl: firstOlderCall.url,
            secondOlderUrl: secondOlderCall.url,
            loaderVisibleWhilePending,
            afterPage2Count,
            firstAfterPage2,
            loaderHiddenAfterPage2,
            afterPage3Count: afterPage3Ids.length,
            afterPage3Ordered: afterPage3Ids.every((id, idx) => id === idx + 1),
            hasMoreFinal: messagePaginationState.hasMore,
            callsBeforeTerminalScroll,
            callsAfterTerminalScroll
        };
        """)
        self.assertEqual(res["fetchesDuringFirstOlder"], 1)
        self.assertEqual(res["firstOlderUrl"], "/chat/history/bob/paginated?before=cursor-101&limit=50")
        self.assertEqual(res["secondOlderUrl"], "/chat/history/bob/paginated?before=cursor-51&limit=50")
        self.assertTrue(res["loaderVisibleWhilePending"])
        self.assertEqual(res["afterPage2Count"], 100)
        self.assertEqual(res["firstAfterPage2"], 51)
        self.assertTrue(res["loaderHiddenAfterPage2"])
        self.assertEqual(res["afterPage3Count"], 150)
        self.assertTrue(res["afterPage3Ordered"])
        self.assertFalse(res["hasMoreFinal"])
        self.assertEqual(res["callsBeforeTerminalScroll"], res["callsAfterTerminalScroll"])

    def test_5_anchor_offset_preservation_even_with_tight_overflow_and_loader_collapse(self):
        """11. Anchor message visual offset stays exact after prepend & loader collapse, even for <=80px overflow & suppresses date pill."""
        # Standard overflow check + top bar collapse compensation
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: Array.from({ length: 20 }, (_, idx) => makeMsg(21 + idx)),
            has_more: true, next_cursor: 'cursor-21',
            has_newer: false, newer_cursor: null, snapshot_since_id: 40, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        // User scrolls near top to read msg 23
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 100;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        advanceTimersBy(1200); // fade floating date pill before prepend

        const olderCall = global.__pendingFetches.shift();
        // Capture anchor BEFORE prepend settles (while loader height 36px is active at top!)
        const anchorBefore = messagesEl.querySelector('.msg[data-message-id="23"]');
        const visualTopBefore = anchorBefore.getBoundingClientRect().top;

        olderCall.resolveJson({
            messages: Array.from({ length: 20 }, (_, idx) => makeMsg(1 + idx)),
            has_more: true, next_cursor: 'cursor-1',
            has_newer: true, newer_cursor: 'newer-20', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        const anchorAfter = messagesEl.querySelector('.msg[data-message-id="23"]');
        const visualTopAfter = anchorAfter.getBoundingClientRect().top;
        messagesEl.dispatch('scroll'); // simulate browser scroll event fired by scrollTop reassignment
        const pillVisibleRightAfterPrepend = datePillEl.classList.contains('is-visible');
        flushAllRafs();
        const pillVisibleAfterRaf = datePillEl.classList.contains('is-visible');

        return {
            visualTopBefore,
            visualTopAfter,
            scrollTopAfter: messagesEl.scrollTop,
            pillVisibleRightAfterPrepend,
            pillVisibleAfterRaf
        };
        """)
        self.assertEqual(res["visualTopBefore"], res["visualTopAfter"])
        self.assertGreater(res["scrollTopAfter"], 100)
        self.assertFalse(res["pillVisibleRightAfterPrepend"])
        self.assertFalse(res["pillVisibleAfterRaf"])

        # Tight <= 80px overflow test (clientHeight 600 vs scrollHeight ~670)
        tight_res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: Array.from({ length: 13 }, (_, idx) => makeMsg(21 + idx)),
            has_more: true, next_cursor: 'cursor-21',
            has_newer: false, newer_cursor: null, snapshot_since_id: 33, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        // Overflow <= 80px -> scrollTop = 0 makes isUserPinnedBottom = true in UI-04F
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 0;
        messagesEl.dispatch('scroll');
        flushAllRafs();

        const olderCall = global.__pendingFetches.shift();
        const anchorBefore = messagesEl.querySelector('.msg[data-message-id="21"]');
        const visualTopBefore = anchorBefore.getBoundingClientRect().top;

        olderCall.resolveJson({
            messages: Array.from({ length: 20 }, (_, idx) => makeMsg(1 + idx)),
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'newer-20', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        const visualTopAfter = messagesEl.querySelector('.msg[data-message-id="21"]').getBoundingClientRect().top;
        return {
            visualTopBefore,
            visualTopAfter,
            scrollTopAfter: messagesEl.scrollTop
        };
        """, client_height=600)
        self.assertEqual(tight_res["visualTopBefore"], tight_res["visualTopAfter"])
        self.assertGreater(tight_res["scrollTopAfter"], 0)

    def test_6_date_separator_and_sender_grouping_seam_reconciliation(self):
        """12. Reconciles same-day separator & sender grouping across prepend seam while keeping distinct-day separators."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [
                makeMsg(10, { sender: 'bob', timestamp: '2026-06-15T10:01:00Z' }),
                makeMsg(11, { sender: 'bob', timestamp: '2026-06-15T10:02:00Z' })
            ],
            has_more: true, next_cursor: 'c-10',
            has_newer: false, newer_cursor: null, snapshot_since_id: 11, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        // Prepend messages from June 14 + June 15 (10:00:00Z by bob -> should group with msg 10!)
        prependOlderMessagesBatch([
            makeMsg(8, { sender: 'alice', timestamp: '2026-06-14T10:00:00Z' }),
            makeMsg(9, { sender: 'bob', timestamp: '2026-06-15T10:00:00Z' })
        ]);

        const seps = messagesEl.querySelectorAll('.chat-date-separator').map(s => s.dataset.dateKey);
        const msg9 = messagesEl.querySelector('.msg[data-message-id="9"]');
        const msg10 = messagesEl.querySelector('.msg[data-message-id="10"]');
        const msg11 = messagesEl.querySelector('.msg[data-message-id="11"]');

        return {
            seps,
            msg9Class: msg9.className,
            msg10Class: msg10.className,
            msg11Class: msg11.className
        };
        """)
        self.assertEqual(res["seps"], ["2026-06-14", "2026-06-15"])
        self.assertIn("group-first", res["msg9Class"])
        self.assertIn("group-middle", res["msg10Class"])
        self.assertIn("group-last", res["msg11Class"])

    def test_7_failed_initial_and_older_page_retry_preserves_state(self):
        """14. Failed initial load and failed older load show retry UI, preserve cursor/messages, and recover on retry."""
        res = self._run_pagination_harness("""
        // 14A. Failed initial load -> Retry button recovers
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({}, 500);
        await flushMicrotasks();

        const initRetryBtn = messagesEl.querySelector('#chat-history-initial-error .chat-history-retry-btn');
        const initialErrorFlag = messagePaginationState.initialError;
        initRetryBtn.click();
        const retryInitCall = global.__pendingFetches.shift();
        retryInitCall.resolveJson({
            messages: Array.from({ length: 20 }, (_, i) => makeMsg(21 + i)),
            has_more: true, next_cursor: 'cursor-21',
            has_newer: false, newer_cursor: null, snapshot_since_id: 40, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        // 14B. Failed older load -> preserves DOM & cursor, blocks auto-retry on scroll, recovers on button click
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 40;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        global.__pendingFetches.shift().resolveJson({}, 503);
        await flushMicrotasks();

        const msgCountAfterFail = messagesEl.querySelectorAll('.msg').length;
        const cursorAfterFail = messagePaginationState.nextCursor;
        const olderErrorFlag = messagePaginationState.olderError;
        const retryBtn = messagesEl.querySelector('#chat-history-top-bar .chat-history-retry-btn');

        // Scrolling again while olderError === true should NOT auto-spam requests
        const callsBeforeScroll = global.__fetchCalls.length;
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 10;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        const callsAfterScroll = global.__fetchCalls.length;

        // Click Retry -> succeeds
        retryBtn.click();
        const olderRetryCall = global.__pendingFetches.shift();
        olderRetryCall.resolveJson({
            messages: Array.from({ length: 20 }, (_, i) => makeMsg(1 + i)),
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'newer-20', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        return {
            initialErrorFlag,
            hadInitRetryBtn: Boolean(initRetryBtn),
            msgCountAfterFail,
            cursorAfterFail,
            olderErrorFlag,
            hadOlderRetryBtn: Boolean(retryBtn),
            callsBeforeScroll,
            callsAfterScroll,
            olderRetryUrl: olderRetryCall.url,
            finalMsgCount: messagesEl.querySelectorAll('.msg').length
        };
        """)
        self.assertTrue(res["initialErrorFlag"])
        self.assertTrue(res["hadInitRetryBtn"])
        self.assertEqual(res["msgCountAfterFail"], 20)
        self.assertEqual(res["cursorAfterFail"], "cursor-21")
        self.assertTrue(res["olderErrorFlag"])
        self.assertTrue(res["hadOlderRetryBtn"])
        self.assertEqual(res["callsBeforeScroll"], res["callsAfterScroll"])
        self.assertEqual(res["olderRetryUrl"], "/chat/history/bob/paginated?before=cursor-21&limit=50")
        self.assertEqual(res["finalMsgCount"], 40)

    def test_8_conversation_switch_and_logout_abort_stale_responses(self):
        """15-16. Switching conversations or logging out aborts/ignores stale responses and resets pagination state."""
        res = self._run_pagination_harness("""
        // 15A. Switch during initial load
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const staleBobCall = global.__pendingFetches.shift();

        startChat({ username: 'carol', display_name: 'Carol', is_online: true });
        const carolCall = global.__pendingFetches.shift();

        const bobAbortedOnSwitch = staleBobCall.aborted;
        carolCall.resolveJson({
            messages: [makeMsg(201, { sender: 'carol', content: 'Carol message' })],
            has_more: true, next_cursor: 'carol-201',
            has_newer: false, newer_cursor: null, snapshot_since_id: 201, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        // 15B. Trigger older load in carol, then switch to dave before response settles
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 0;
        // Inject second message or call loadOlderMessages directly for deterministic in-flight check
        loadOlderMessages();
        const carolOlderCall = global.__pendingFetches.shift();
        startChat({ username: 'dave', display_name: 'Dave', is_online: true });
        const carolOlderAborted = carolOlderCall.aborted;
        const daveCall = global.__pendingFetches.shift();
        daveCall.resolveJson({
            messages: [makeMsg(301, { sender: 'dave', content: 'Dave message' })],
            has_more: false, next_cursor: null,
            has_newer: false, newer_cursor: null, snapshot_since_id: 301, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        const daveIdsBeforeLogout = messagesEl.querySelectorAll('.msg').map(el => Number(el.dataset.messageId));

        // 16. Switch to eve and call logout() while eve fetch is in flight -> resets state & invalidates
        startChat({ username: 'eve', display_name: 'Eve', is_online: true });
        const eveCall = global.__pendingFetches.shift();
        logout();
        const eveAbortedOnLogout = eveCall.aborted;

        return {
            bobAbortedOnSwitch,
            carolOlderAborted,
            daveIdsBeforeLogout,
            eveAbortedOnLogout,
            stateFriendAfterLogout: messagePaginationState.friendUsername,
            statePendingAfterLogout: messagePaginationState.initialPending,
            stateHasMoreAfterLogout: messagePaginationState.hasMore,
            stateCursorAfterLogout: messagePaginationState.nextCursor,
            stateSnapshotAfterLogout: messagePaginationState.snapshotSinceId
        };
        """)
        self.assertTrue(res["bobAbortedOnSwitch"])
        self.assertTrue(res["carolOlderAborted"])
        self.assertEqual(res["daveIdsBeforeLogout"], [301])
        self.assertTrue(res["eveAbortedOnLogout"])
        self.assertIsNone(res["stateFriendAfterLogout"])
        self.assertFalse(res["statePendingAfterLogout"])
        self.assertFalse(res["stateHasMoreAfterLogout"])
        self.assertIsNone(res["stateCursorAfterLogout"])
        self.assertIsNone(res["stateSnapshotAfterLogout"])

    def test_9_short_list_manual_trigger_and_async_media_prepend_anchor(self):
        """17-18. Non-scrollable list with has_more=true shows manual Load older button; async image load above anchor preserves reading position."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: [makeMsg(20, { sender: 'bob' }), makeMsg(21, { sender: 'alice' })], // 2 msgs < clientHeight 400
            has_more: true, next_cursor: 'c-20',
            has_newer: false, newer_cursor: null, snapshot_since_id: 21, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();
        advanceTimersBy(200);

        const manualBtn = messagesEl.querySelector('#chat-history-top-bar .chat-history-retry-btn');
        const manualBtnText = manualBtn ? manualBtn.textContent : '';
        manualBtn.click();

        const olderCall = global.__pendingFetches.shift();
        olderCall.resolveJson({
            messages: [
                makeMsg(1, { sender: 'bob', image_url: '/uploads/a.png', media_type: 'image' }),
                ...Array.from({ length: 17 }, (_, i) => makeMsg(2 + i))
            ],
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'newer-19', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();

        // User scrolls up to read message 10 while older image message 1 finishes decoding asynchronously above anchor
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 200;
        messagesEl.dispatch('scroll');
        flushAllRafs();

        const msg10 = messagesEl.querySelector('.msg[data-message-id="10"]');
        const topBeforeImg = msg10.getBoundingClientRect().top;
        const imgEl = messagesEl.querySelector('.msg[data-message-id="1"] .msg-image');
        imgEl._loadedHeight = 260; // Decoded image expands from 120px loading placeholder to 260px on 'load'
        imgEl.dispatch('load');
        const topAfterImg = msg10.getBoundingClientRect().top;

        return {
            manualBtnText,
            olderUrl: olderCall.url,
            totalMsgs: messagesEl.querySelectorAll('.msg').length,
            topBeforeImg,
            topAfterImg
        };
        """)
        self.assertEqual(res["manualBtnText"], "Load older messages")
        self.assertEqual(res["olderUrl"], "/chat/history/bob/paginated?before=c-20&limit=50")
        self.assertEqual(res["totalMsgs"], 20)
        self.assertEqual(res["topBeforeImg"], res["topAfterImg"])

    def test_10_ui04f_unread_badge_and_css_contracts(self):
        """19-20. Preserves UI-04F unread indicator & Jump-to-latest while scrolled up; CSS includes overflow-anchor: none and preserves position: relative."""
        res = self._run_pagination_harness("""
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        global.__pendingFetches.shift().resolveJson({
            messages: Array.from({ length: 20 }, (_, i) => makeMsg(21 + i)),
            has_more: true, next_cursor: 'cursor-21',
            has_newer: false, newer_cursor: null, snapshot_since_id: 40, next_since_id: null
        });
        await flushMicrotasks();
        const latestJoinFrame = global.__sentWsFrames.filter(f => f.type === 'join' && f.room === 'bob').pop();
        handleSocketMessage({ data: JSON.stringify({
            type: 'room_joined', room: 'bob', room_id: 'dm_alice_bob',
            include_history: false, join_id: latestJoinFrame ? latestJoinFrame.join_id : undefined
        })});
        const catchupCall = global.__pendingFetches.shift();
        if (catchupCall) {
            catchupCall.resolveJson({
                messages: [], has_more: false, next_cursor: null,
                has_newer: false, newer_cursor: null, snapshot_since_id: null, next_since_id: null
            });
            await flushMicrotasks();
        }
        flushAllRafs();
        advanceTimersBy(200);

        // User scrolls up to top, prepends page, then receives a live incoming message while detached
        messagesEl.dispatch('wheel');
        messagesEl.scrollTop = 60;
        messagesEl.dispatch('scroll');
        flushAllRafs();
        global.__pendingFetches.shift().resolveJson({
            messages: Array.from({ length: 15 }, (_, i) => makeMsg(6 + i)),
            has_more: false, next_cursor: null,
            has_newer: true, newer_cursor: 'newer-20', snapshot_since_id: null, next_since_id: null
        });
        await flushMicrotasks();
        flushAllRafs();

        handleSocketMessage({ data: JSON.stringify({
            id: 41, type: 'chat', sender: 'bob', sender_display_name: 'Bob',
            text: 'Live unread after prepend', timestamp: '2026-06-15T10:15:00Z', status: 'sent'
        })});

        const unreadBeforeJump = messageScrollState.unreadNewCount;
        const badgeVisible = newMsgBtnEl.hidden === false;

        newMsgBtnEl.click();
        flushAllRafs();

        return {
            unreadBeforeJump,
            badgeVisible,
            unreadAfterJump: messageScrollState.unreadNewCount,
            badgeHiddenAfterJump: newMsgBtnEl.hidden === true,
            scrollTopAfterJump: messagesEl.scrollTop,
            scrollHeightAfterJump: messagesEl.scrollHeight
        };
        """)
        self.assertEqual(res["unreadBeforeJump"], 1)
        self.assertTrue(res["badgeVisible"])
        self.assertEqual(res["unreadAfterJump"], 0)
        self.assertTrue(res["badgeHiddenAfterJump"])
        self.assertEqual(res["scrollTopAfterJump"], res["scrollHeightAfterJump"])

        with open(os.path.join(STATIC_CSS, "components.css"), "r", encoding="utf-8") as f:
            css = f.read()
        msg_block = re.search(r"(?m)^\.messages\s*\{([^}]*)\}", css)
        self.assertIsNotNone(msg_block, ".messages rule not found in components.css")
        self.assertIn("position: relative;", msg_block.group(1))
        self.assertIn("overflow-anchor: none;", msg_block.group(1))
        self.assertIn(".chat-history-top-bar", css)
        self.assertIn(".chat-history-spinner", css)
        self.assertIn(".chat-history-retry-btn", css)
        self.assertIn(".chat-history-initial-state", css)


if __name__ == "__main__":
    unittest.main()
