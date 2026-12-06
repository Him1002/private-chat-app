"""Focused tests for Emoji Picker Option C implementation."""
import json
import os
import re
import shutil
import subprocess
import unittest


ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
STATIC_JS_DIR = os.path.join(STATIC_DIR, "js")


class TestEmojiPickerOptionC(unittest.TestCase):
    """Verify Option C bottom-docked mobile emoji picker, Chrome/Opera viewport handling, and desktop preservation."""

    @classmethod
    def setUpClass(cls):
        cls.node_available = shutil.which("node") is not None

    def setUp(self):
        if not self.node_available:
            self.skipTest("Node.js is not installed; skipping JS Option C tests.")

    def _run_option_c_harness(self, js_code: str, *, mobile: bool = True, vv_height: int = 720) -> dict:
        static_js_posix = STATIC_JS_DIR.replace("\\", "/")
        index_html_path = os.path.join(STATIC_DIR, "index.html").replace("\\", "/")
        mobile_js = "true" if mobile else "false"
        width_val = 375 if mobile else 1280
        wrapped = f"""
const fs = require('fs');
const vm = require('vm');

class MockElement {{
    constructor(tagName) {{
        this.tagName = (tagName || '').toUpperCase();
        this.children = [];
        this._textContent = '';
        this.value = '';
        this.disabled = false;
        this.placeholder = '';
        this.title = '';
        this.selectionStart = 0;
        this.selectionEnd = 0;
        this.scrollHeight = 40;
        this.scrollTop = 0;
        this._rect = {{ top: 0, bottom: 0, left: 0, right: {width_val}, width: {width_val}, height: 0 }};
        this.style = {{
            _props: {{}},
            setProperty: (k, v) => {{ this.style[k] = v; this.style._props[k] = v; }},
            getPropertyValue: (k) => this.style._props[k] || '',
            removeProperty: (k) => {{ delete this.style[k]; delete this.style._props[k]; }}
        }};
        this.dataset = {{}};
        this.attributes = {{}};
        this.listeners = {{}};
        this.parentNode = null;
        this.classList = {{
            _classes: new Set(),
            add: (c) => this.classList._classes.add(c),
            remove: (c) => this.classList._classes.delete(c),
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
    set textContent(val) {{ this._textContent = String(val == null ? '' : val); this.children = []; }}
    get textContent() {{ return this.children.length ? this.children.map(c => c.textContent).join('') : this._textContent; }}
    set innerText(val) {{ this.textContent = val; }}
    get innerText() {{ return this.textContent; }}
    set className(val) {{
        this._className = val;
        this.classList._classes = new Set((val || '').split(/\\s+/).filter(Boolean));
    }}
    get className() {{ return Array.from(this.classList._classes).join(' '); }}
    setAttribute(k, v) {{ this.attributes[k] = String(v); }}
    getAttribute(k) {{ return this.attributes[k] || null; }}
    appendChild(child) {{
        if (!child) return null;
        this.children.push(child);
        child.parentNode = this;
        return child;
    }}
    remove() {{
        if (this.parentNode && Array.isArray(this.parentNode.children)) {{
            this.parentNode.children = this.parentNode.children.filter(c => c !== this);
        }}
        this.parentNode = null;
    }}
    addEventListener(e, fn) {{
        this.listeners[e] = this.listeners[e] || [];
        this.listeners[e].push(fn);
    }}
    dispatch(e, payload = {{}}) {{
        const ev = Object.assign({{
            type: e,
            target: this,
            defaultPrevented: false,
            propagationStopped: false,
            preventDefault: () => {{ ev.defaultPrevented = true; }},
            stopPropagation: () => {{ ev.propagationStopped = true; }}
        }}, payload);
        (this.listeners[e] || []).forEach(fn => fn(ev));
        return ev;
    }}
    focus() {{
        globalDocument.activeElement = this;
        global.__focusLog.push(this.id || this.className);
        this.dispatch('focus');
    }}
    blur() {{
        if (globalDocument.activeElement === this) globalDocument.activeElement = null;
        global.__blurLog.push(this.id || this.className);
        this.dispatch('blur');
    }}
    setSelectionRange(start, end) {{
        this.selectionStart = start;
        this.selectionEnd = end;
    }}
    getBoundingClientRect() {{ return this._rect; }}
    querySelectorAll(selector) {{
        const results = [];
        const walk = (el) => {{
            if (selector.startsWith('.') && el.classList.contains(selector.slice(1))) results.push(el);
            for (const c of el.children) walk(c);
        }};
        for (const c of this.children) walk(c);
        return results;
    }}
    querySelector(selector) {{
        if (selector === '.emoji-picker__search') return searchInputEl;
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
inputAreaEl._rect = {{ top: {vv_height - 56}, bottom: {vv_height}, left: 0, right: {width_val}, width: {width_val}, height: 56 }};
const emojiHostEl = ensureEl('emoji-picker-host', 'div');
emojiHostEl._rect = {{ top: {vv_height - 56}, bottom: {vv_height - 56}, left: 0, right: {width_val}, width: {width_val}, height: 0 }};
const searchInputEl = new MockElement('input');
searchInputEl.className = 'emoji-picker__search';

const docListeners = {{}};
const winListeners = {{}};
const vvListeners = {{}};

const globalDocument = {{
    readyState: 'complete',
    activeElement: null,
    body: new MockElement('body'),
    documentElement: new MockElement('html'),
    createElement: (tag) => new MockElement(tag),
    getElementById: (id) => ensureEl(id, id === 'msg-input' ? 'textarea' : 'div'),
    querySelectorAll: (sel) => elementsById['messages'] ? elementsById['messages'].querySelectorAll(sel) : [],
    querySelector: (sel) => {{
        if (sel === '.chat-area') return chatAreaEl;
        if (sel === '.input-area') return inputAreaEl;
        if (sel === '.chat-area .chat-header') return headerEl;
        return null;
    }},
    addEventListener: (e, fn) => {{
        docListeners[e] = docListeners[e] || [];
        docListeners[e].push(fn);
    }}
}};

global.__focusLog = [];
global.__blurLog = [];
global.__sentPayloads = [];
global.__pickerEvents = [];

const visualViewportMock = {{
    height: {vv_height},
    offsetTop: 0,
    pageTop: 0,
    addEventListener: (e, fn) => {{
        vvListeners[e] = vvListeners[e] || [];
        vvListeners[e].push(fn);
    }}
}};

global.window = {{
    innerWidth: {width_val},
    innerHeight: {vv_height},
    scrollY: 0,
    scrollX: 0,
    location: {{ origin: 'http://localhost:8000', protocol: 'http:', host: 'localhost:8000' }},
    matchMedia: (q) => ({{
        matches: (q === '(pointer: coarse)' || q === '(hover: none)') ? {mobile_js} : false
    }}),
    getComputedStyle: () => ({{ maxHeight: '128px' }}),
    scrollTo: (x, y) => {{
        global.window.scrollX = x;
        global.window.scrollY = y;
    }},
    addEventListener: (e, fn) => {{
        winListeners[e] = winListeners[e] || [];
        winListeners[e].push(fn);
    }},
    requestAnimationFrame: (cb) => cb(),
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    visualViewport: visualViewportMock
}};
global.navigator = {{ maxTouchPoints: {5 if mobile else 0} }};
global.document = globalDocument;
global.currentUser = 'alice';
global.currentFriend = null;
global.ws = {{ readyState: 1 }};
global.voiceUploadState = 'idle';
global.showToast = () => {{}};
global.connectWebSocket = () => {{}};
global.sendSocketPayload = (payload) => {{
    global.__sentPayloads.push(payload);
    return true;
}};
global.formatLastSeen = () => 'Online';

// Mock @joeattardi/emoji-button@4.6.4 preserving its real event/visibility contract
class MockEmojiButton {{
    constructor(opts) {{
        this.opts = opts || {{}};
        this._visible = false;
        this._handlers = {{}};
        global.__emojiButtonOptions = this.opts;
    }}
    on(evt, fn) {{
        this._handlers[evt] = this._handlers[evt] || [];
        this._handlers[evt].push(fn);
    }}
    emit(evt, data) {{
        (this._handlers[evt] || []).forEach(fn => fn(data));
    }}
    isPickerVisible() {{ return this._visible; }}
    showPicker() {{
        this._visible = true;
        global.__pickerEvents.push('show');
    }}
    hidePicker() {{
        if (!this._visible) return;
        this._visible = false;
        global.__pickerEvents.push('hide');
        this.emit('hidden');
    }}
    togglePicker(trigger) {{
        if (this._visible) this.hidePicker();
        else this.showPicker(trigger);
    }}
}}
global.EmojiButton = MockEmojiButton;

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
let chatCode = fs.readFileSync('{static_js_posix}/chat.js', 'utf8');
chatCode = chatCode.replace('setConversationSearchEnabled(false);', '// disabled');
chatCode = chatCode.replace('resetConversationSearchUI(true);', '// disabled');
vm.runInThisContext(chatCode);

// Extract inline helper script (showChatView / showListView) and emoji module body from static/index.html
const htmlContent = fs.readFileSync('{index_html_path}', 'utf8');
const moduleMatch = htmlContent.match(/<script type="module">([\\s\\S]*?)<\\/script>/);
if (!moduleMatch) throw new Error('Missing emoji module script in index.html');
let moduleScript = moduleMatch[1].replace(/import\\s+\\{{\\s*EmojiButton\\s*\\}}\\s+from\\s+[^;]+;/, '// mocked EmojiButton');
vm.runInThisContext(moduleScript);
// Fire DOMContentLoaded so the module script wires up the picker identically to browser load
(winListeners['DOMContentLoaded'] || []).forEach(fn => fn());

// Helper to expose internal picker instance for simulating emoji clicks in tests
global.__triggerMockEmoji = (emojiChar) => {{
    // Capture the EmojiButton instance via monkeypatched emit on prototype isn't needed if we store last instance
}};
"""
        # Capture last EmojiButton instance directly
        wrapped = wrapped.replace(
            "global.__emojiButtonOptions = this.opts;",
            "global.__emojiButtonOptions = this.opts;\n        global.__emojiButtonInstance = this;"
        )
        wrapped += f"""
vm.runInThisContext({json.dumps(js_code)});
if (!global.__keepAliveForTimer) process.exit(0);
"""
        proc = subprocess.run(
            ["node", "-e", wrapped],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Node execution failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
        return json.loads(lines[-1])

    def test_1_open_close_and_mobile_keyboard_dismissal(self):
        """Opening Option C picker dismisses mobile keyboard, sets dock classes, and blocks disabled chat."""
        code = """
        const emojiBtn = document.getElementById('emoji-btn');
        const host = document.getElementById('emoji-picker-host');
        const input = document.getElementById('msg-input');

        // Guarded when no chat is selected / input disabled
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        const openWhenDisabled = window.isEmojiPickerOpen();

        // Select chat and open mobile keyboard on input
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        input.focus();
        const activeBeforeEmoji = document.activeElement === input;

        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');

        const openState = window.isEmojiPickerOpen();
        const hostHasOpen = host.classList.contains('is-open');
        const ariaExpandedOpen = emojiBtn.getAttribute('aria-expanded');
        const activeAfterEmoji = document.activeElement === input;
        const dockHeight = host.style.getPropertyValue('--emoji-picker-dock-height');

        // Close via Escape
        docListeners['keydown'].forEach(fn => fn({ key: 'Escape' }));
        const closedAfterEscape = !window.isEmojiPickerOpen();
        const hostOpenAfterClose = host.classList.contains('is-open');
        const ariaExpandedClosed = emojiBtn.getAttribute('aria-expanded');

        console.log(JSON.stringify({
            openWhenDisabled,
            activeBeforeEmoji,
            openState,
            hostHasOpen,
            ariaExpandedOpen,
            activeAfterEmoji,
            dockHeight,
            closedAfterEscape,
            hostOpenAfterClose,
            ariaExpandedClosed,
            autoFocusSearch: global.__emojiButtonOptions.autoFocusSearch,
            autoHide: global.__emojiButtonOptions.autoHide
        }));
        """
        res = self._run_option_c_harness(code, mobile=True, vv_height=720)
        self.assertFalse(res["openWhenDisabled"])
        self.assertTrue(res["activeBeforeEmoji"])
        self.assertTrue(res["openState"])
        self.assertTrue(res["hostHasOpen"])
        self.assertEqual(res["ariaExpandedOpen"], "true")
        self.assertFalse(res["activeAfterEmoji"])
        self.assertTrue(res["dockHeight"].endswith("px"))
        self.assertTrue(res["closedAfterEscape"])
        self.assertFalse(res["hostOpenAfterClose"])
        self.assertEqual(res["ariaExpandedClosed"], "false")
        self.assertFalse(res["autoFocusSearch"])
        self.assertFalse(res["autoHide"])

    def test_2_3_4_5_6_8_emoji_insertion_positions_consecutive_draft_cursor_send_state(self):
        """Insert at start/middle/end, consecutive emojis, preserve draft/cursor, update Send, no accidental send."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');
        const sendBtn = document.getElementById('send-btn');

        // Draft with cursor in middle
        input.value = 'Hello world';
        input.setSelectionRange(6, 6);
        saveComposerSelection();

        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');

        // Consecutive emoji insertions at middle
        global.__emojiButtonInstance.emit('emoji', { emoji: '😊' });
        global.__emojiButtonInstance.emit('emoji', { emoji: '🔥' });
        const afterMiddle = input.value;
        const stillOpenAfterEmoji = window.isEmojiPickerOpen();
        const caretAfterMiddle = getSavedComposerSelection();

        // Close without sending -> draft and caret preserved
        emojiBtn.dispatch('click');
        const draftAfterClose = input.value;
        const sendEnabledAfterClose = !sendBtn.disabled;

        // Beginning insertion
        input.setSelectionRange(0, 0);
        saveComposerSelection();
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        global.__emojiButtonInstance.emit('emoji', { emoji: '👋' });
        const afterStart = input.value;

        // End insertion
        const len = input.value.length;
        input.setSelectionRange(len, len);
        saveComposerSelection();
        global.__emojiButtonInstance.emit('emoji', { emoji: '🎉' });
        const afterEnd = input.value;

        // Start from empty input -> Send disabled -> insert emoji -> Send enabled
        window.closeEmojiPicker();
        input.value = '';
        handleInput();
        const disabledEmpty = sendBtn.disabled;
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        global.__emojiButtonInstance.emit('emoji', { emoji: '❤️' });
        const enabledAfterEmoji = !sendBtn.disabled;

        const sentMessages = global.__sentPayloads.filter(p => p.type === 'chat');
        console.log(JSON.stringify({
            afterMiddle,
            stillOpenAfterEmoji,
            caretAfterMiddle,
            draftAfterClose,
            sendEnabledAfterClose,
            afterStart,
            afterEnd,
            disabledEmpty,
            enabledAfterEmoji,
            accidentalSendCount: sentMessages.length
        }));
        """
        res = self._run_option_c_harness(code, mobile=True, vv_height=720)
        self.assertEqual(res["afterMiddle"], "Hello 😊🔥world")
        self.assertTrue(res["stillOpenAfterEmoji"])
        self.assertEqual(res["caretAfterMiddle"], {"start": 10, "end": 10})
        self.assertEqual(res["draftAfterClose"], "Hello 😊🔥world")
        self.assertTrue(res["sendEnabledAfterClose"])
        self.assertEqual(res["afterStart"], "👋Hello 😊🔥world")
        self.assertEqual(res["afterEnd"], "👋Hello 😊🔥world🎉")
        self.assertTrue(res["disabledEmpty"])
        self.assertTrue(res["enabledAfterEmoji"])
        self.assertEqual(res["accidentalSendCount"], 0)

        # Duplicate-event & close propagation guard + Option C config invariants
        dup_and_toggle_code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');

        // Pointerdown + mousedown + click opens once without triggering accidental hide/reopen
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('mousedown');
        emojiBtn.dispatch('click');
        const openedCount = global.__pickerEvents.filter(e => e === 'show').length;

        // Variant support remains enabled by default (not indiscriminately disabled), showAnimation disabled
        const showVariantsOption = ('showVariants' in global.__emojiButtonOptions) ? global.__emojiButtonOptions.showVariants : true;
        const showAnimationOption = global.__emojiButtonOptions.showAnimation;
        const showPreviewOption = ('showPreview' in global.__emojiButtonOptions) ? global.__emojiButtonOptions.showPreview : true;

        // Closing via #emoji-btn stops propagation so EmojiButton.onDocumentClick cannot double-hide
        const closeEvent = emojiBtn.dispatch('click');
        const closedCount = global.__pickerEvents.filter(e => e === 'hide').length;

        console.log(JSON.stringify({
            openedCount,
            showVariantsOption,
            showAnimationOption,
            showPreviewOption,
            closePropagationStopped: closeEvent.propagationStopped,
            closedCount,
            stillClosed: !window.isEmojiPickerOpen()
        }));
        """
        dt_res = self._run_option_c_harness(dup_and_toggle_code, mobile=True, vv_height=720)
        self.assertEqual(dt_res["openedCount"], 1)
        self.assertNotEqual(dt_res["showVariantsOption"], False)
        self.assertFalse(dt_res["showAnimationOption"])
        self.assertNotEqual(dt_res["showPreviewOption"], False)
        self.assertTrue(dt_res["closePropagationStopped"])
        self.assertEqual(dt_res["closedCount"], 1)
        self.assertTrue(dt_res["stillClosed"])

    def test_7_switching_back_to_composer_handoff_and_keyboard_restore(self):
        """Tapping composer closes picker, starts handoff spacer, absorbs keyboard resize, preserves draft, no send."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');
        const host = document.getElementById('emoji-picker-host');

        input.value = 'Draft ';
        input.setSelectionRange(6, 6);
        saveComposerSelection();

        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        global.__emojiButtonInstance.emit('emoji', { emoji: '✨' });
        const valueBeforeTap = input.value;

        // User taps #msg-input to switch back to keyboard
        input.dispatch('pointerdown');
        input.focus();

        const pickerClosedOnTap = !window.isEmojiPickerOpen();
        const handoffActive = host.classList.contains('is-handoff');
        const initialHandoffHeight = host.style.getPropertyValue('--emoji-picker-dock-height');
        const draftPreserved = input.value === valueBeforeTap;
        const selectionPreserved = input.selectionStart;

        // Simulate Android Chrome visualViewport shrinking as soft keyboard opens (720 -> 440, delta=280)
        visualViewportMock.height = 440;
        vvListeners['resize'].forEach(fn => fn());

        const handoffAfterKeyboardOpen = host.classList.contains('is-handoff');
        const chatHeightWithKeyboard = document.querySelector('.chat-area').style.getPropertyValue('--chat-viewport-height');
        const accidentalSends = global.__sentPayloads.filter(p => p.type === 'chat').length;

        console.log(JSON.stringify({
            pickerClosedOnTap,
            handoffActive,
            initialHandoffHeight,
            draftPreserved,
            selectionPreserved,
            handoffAfterKeyboardOpen,
            chatHeightWithKeyboard,
            accidentalSends
        }));
        """
        res = self._run_option_c_harness(code, mobile=True, vv_height=720)
        self.assertTrue(res["pickerClosedOnTap"])
        self.assertTrue(res["handoffActive"])
        self.assertTrue(res["initialHandoffHeight"].endswith("px"))
        self.assertTrue(res["draftPreserved"])
        self.assertEqual(res["selectionPreserved"], 7)
        self.assertFalse(res["handoffAfterKeyboardOpen"])
        self.assertEqual(res["chatHeightWithKeyboard"], "440px")
        self.assertEqual(res["accidentalSends"], 0)

    def test_9_measured_keyboard_height_and_search_keyboard_resize_desktop_preserved(self):
        """Option C reuses measured keyboard height, shrinks for search keyboard, and preserves desktop mode."""
        mobile_code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');
        const host = document.getElementById('emoji-picker-host');

        // 1. User opens normal keyboard first (720 -> 410 => 310px keyboard measured)
        input.focus();
        visualViewportMock.height = 410;
        vvListeners['resize'].forEach(fn => fn());

        // 2. User switches to emoji picker -> keyboard closes (720), picker matches measured 310px
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        visualViewportMock.height = 720;
        vvListeners['resize'].forEach(fn => fn());
        const matchedDockHeight = host.style.getPropertyValue('--emoji-picker-dock-height');

        // 3. User taps picker search field -> focuses on 1st tap, keyboard opens (720 -> 420), search result inserts cleanly
        searchInputEl.focus();
        const searchFocused = document.activeElement === searchInputEl;
        searchInputEl.value = 'fire';
        visualViewportMock.height = 420;
        vvListeners['resize'].forEach(fn => fn());
        const searchDockHeight = parseInt(host.style.getPropertyValue('--emoji-picker-dock-height'), 10);
        const chatViewportHeight = document.querySelector('.chat-area').style.getPropertyValue('--chat-viewport-height');
        global.__emojiButtonInstance.emit('emoji', { emoji: '🔥' });
        const insertedFromSearch = input.value;
        const stillSearchFocused = document.activeElement === searchInputEl;

        // 4. Tightened unmeasured fallback height when keyboard not yet opened
        lastMeasuredKeyboardHeight = null;
        visualViewportMock.height = 800;
        vvListeners['resize'].forEach(fn => fn());
        const fallbackDockHeight = parseInt(host.style.getPropertyValue('--emoji-picker-dock-height'), 10);

        console.log(JSON.stringify({
            matchedDockHeight,
            searchFocused,
            searchDockHeight,
            chatViewportHeight,
            insertedFromSearch,
            stillSearchFocused,
            fallbackDockHeight
        }));
        """
        m_res = self._run_option_c_harness(mobile_code, mobile=True, vv_height=720)
        self.assertEqual(m_res["matchedDockHeight"], "310px")
        self.assertTrue(m_res["searchFocused"])
        self.assertLessEqual(m_res["searchDockHeight"], 216)
        self.assertEqual(m_res["chatViewportHeight"], "420px")
        self.assertEqual(m_res["insertedFromSearch"], "🔥")
        self.assertTrue(m_res["stillSearchFocused"])
        self.assertLessEqual(m_res["fallbackDockHeight"], 264)

        desktop_code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');
        const host = document.getElementById('emoji-picker-host');
        const chatArea = document.querySelector('.chat-area');

        input.focus();
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        const desktopKeepsFocusOnInput = document.activeElement === input;
        const desktopHasNoDockHeight = !host.style.getPropertyValue('--emoji-picker-dock-height');
        const desktopHasNoChatViewportVar = !chatArea.style.getPropertyValue('--chat-viewport-height');
        global.__emojiButtonInstance.emit('emoji', { emoji: '🚀' });
        const restoredFocusDesktop = shouldRestoreComposerFocusAfterEmoji(true);

        console.log(JSON.stringify({
            desktopKeepsFocusOnInput,
            desktopHasNoDockHeight,
            desktopHasNoChatViewportVar,
            restoredFocusDesktop,
            value: input.value
        }));
        """
        d_res = self._run_option_c_harness(desktop_code, mobile=False, vv_height=800)
        self.assertTrue(d_res["desktopKeepsFocusOnInput"])
        self.assertTrue(d_res["desktopHasNoDockHeight"])
        self.assertTrue(d_res["desktopHasNoChatViewportVar"])
        self.assertTrue(d_res["restoredFocusDesktop"])
        self.assertEqual(d_res["value"], "🚀")

    def test_10_11_12_repeated_cycles_no_duplicate_listeners_and_viewport_search_regression(self):
        """Repeated open/close cleanup, no duplicate listeners on re-init, and search/viewport reset preserved."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const emojiBtn = document.getElementById('emoji-btn');
        const host = document.getElementById('emoji-picker-host');
        const chatArea = document.querySelector('.chat-area');

        const initialPointerdownListeners = (input.listeners['pointerdown'] || []).length;
        initComposerListeners();
        initComposerListeners();
        const afterReinitPointerdownListeners = (input.listeners['pointerdown'] || []).length;

        // 3 repeated open/close cycles
        for (let i = 0; i < 3; i++) {
            emojiBtn.dispatch('pointerdown');
            emojiBtn.dispatch('click');
            global.__emojiButtonInstance.emit('emoji', { emoji: '😀' });
            emojiBtn.dispatch('click');
        }

        // Open once more, switch chats -> cleans up stale state
        emojiBtn.dispatch('pointerdown');
        emojiBtn.dispatch('click');
        startChat({ username: 'charlie', display_name: 'Charlie', is_online: false });

        const cleanOpenAfterSwitch = window.isEmojiPickerOpen();
        const cleanHostOpen = host.classList.contains('is-open');
        const cleanHostHandoff = host.classList.contains('is-handoff');
        const cleanDockProp = host.style.getPropertyValue('--emoji-picker-dock-height');
        const cleanChatViewportVar = chatArea.style.getPropertyValue('--chat-viewport-height');

        // Existing visualViewport & search overlay scroll reset regression
        global.window.scrollY = 55;
        vvListeners['resize'].forEach(fn => fn());
        const resetAfterResize = global.window.scrollY === 0;

        global.window.scrollY = 25;
        vvListeners['scroll'].forEach(fn => fn());
        const resetAfterScroll = global.window.scrollY === 0;

        openConversationSearchOverlay();
        global.window.scrollY = 30;
        closeConversationSearchOverlay(false);
        const resetAfterSearchClose = global.window.scrollY === 0;

        console.log(JSON.stringify({
            initialPointerdownListeners,
            afterReinitPointerdownListeners,
            cleanOpenAfterSwitch,
            cleanHostOpen,
            cleanHostHandoff,
            cleanDockProp,
            cleanChatViewportVar,
            resetAfterResize,
            resetAfterScroll,
            resetAfterSearchClose
        }));
        """
        res = self._run_option_c_harness(code, mobile=True, vv_height=720)
        self.assertEqual(res["initialPointerdownListeners"], 1)
        self.assertEqual(res["afterReinitPointerdownListeners"], 1)
        self.assertFalse(res["cleanOpenAfterSwitch"])
        self.assertFalse(res["cleanHostOpen"])
        self.assertFalse(res["cleanHostHandoff"])
        self.assertEqual(res["cleanDockProp"], "")
        self.assertEqual(res["cleanChatViewportVar"], "")
        self.assertTrue(res["resetAfterResize"])
        self.assertTrue(res["resetAfterScroll"])
        self.assertTrue(res["resetAfterSearchClose"])

    def test_css_option_c_layout_contracts(self):
        """Verify Option C CSS/HTML/JS contracts for overlay suppression, flex scroll chain, dimensions, and placeholder."""
        with open(os.path.join(STATIC_DIR, "css", "components.css"), "r", encoding="utf-8") as f:
            css = f.read()
        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        with open(os.path.join(STATIC_JS_DIR, "chat.js"), "r", encoding="utf-8") as f:
            chat_js = f.read()

        # Overlay neutralization and wrapper stacking inside docked host
        self.assertIn(".emoji-picker__overlay", css)
        self.assertIn("pointer-events: none !important;", css)
        self.assertIn("z-index: auto !important;", css)

        # Corrected flex chain including .emoji-picker__emoji-area on desktop and mobile
        self.assertIn(".emoji-picker-host .emoji-picker__emoji-area", css)
        self.assertIn(".emoji-picker-host.is-open .emoji-picker__emoji-area", css)
        self.assertIn(".emoji-picker-host.is-open .emoji-picker__container.search-results", css)
        self.assertIn("height: var(--chat-viewport-height, 100dvh);", css)
        self.assertIn("order: 20;", css)
        self.assertIn(".emoji-picker-host.is-open", css)
        self.assertIn("padding-bottom: env(safe-area-inset-bottom, 0px);", css)
        self.assertIn(".emoji-picker-host.is-open .emoji-picker__emojis", css)
        self.assertIn("overflow-y: auto !important;", css)
        self.assertIn("touch-action: pan-y;", css)
        self.assertIn("overscroll-behavior: contain;", css)

        # Compact mobile dimensions & preview suppression while keeping desktop preview
        self.assertIn("clamp(204px, 34vh, 264px)", css)
        self.assertIn(".emoji-picker-host.is-open .emoji-picker__preview", css)
        self.assertIn("grid-template-columns: repeat(8, minmax(0, 1fr)) !important;", css)

        # Placeholder single-line ellipsis on mobile without breaking multiline input
        self.assertIn('id="msg-input" rows="1" placeholder="Message..." aria-label="Type a message"', html)
        self.assertIn('input.placeholder = "Message...";', chat_js)
        self.assertIn("#msg-input::placeholder", css)
        self.assertIn("text-overflow: ellipsis;", css)
        self.assertNotIn("Type a message...", html)
        self.assertNotIn("Type a message...", chat_js)

        # Ensure #msg-input itself does not force nowrap on typed messages
        msg_input_blocks = re.findall(r"#msg-input\s*\{[^}]*\}", css)
        self.assertTrue(msg_input_blocks)
        for block in msg_input_blocks:
            self.assertNotIn("white-space: nowrap", block)


if __name__ == "__main__":
    unittest.main()
