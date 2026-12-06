"""Focused tests for UI-04F Stage 3: Composer Refinement."""
import json
import os
import re
import shutil
import subprocess
import unittest


ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
STATIC_JS_DIR = os.path.join(STATIC_DIR, "js")


class TestComposerRefinement(unittest.TestCase):
    """Verify multiline textarea, IME protection, send guards, edit drafts, emoji, and viewport safety."""

    @classmethod
    def setUpClass(cls):
        cls.node_available = shutil.which("node") is not None

    def setUp(self):
        if not self.node_available:
            self.skipTest("Node.js is not installed; skipping JS composer tests.")

    def _run_node_composer(self, js_code: str, *, coarse_pointer: bool = False) -> dict:
        static_js_posix = STATIC_JS_DIR.replace("\\", "/")
        coarse_js = "true" if coarse_pointer else "false"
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
        this.style = {{
            setProperty: (k, v) => {{ this.style[k] = v; }}
        }};
        this.dataset = {{}};
        this.attributes = {{}};
        this.listeners = {{}};
        this.parentNode = null;
        this._rect = {{ top: 480, bottom: 480, left: 0, right: 360, width: 360, height: 0 }};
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
    insertBefore(newNode, refNode) {{
        if (!newNode) return null;
        if (!refNode) return this.appendChild(newNode);
        const idx = this.children.indexOf(refNode);
        if (idx === -1) return this.appendChild(newNode);
        this.children.splice(idx, 0, newNode);
        newNode.parentNode = this;
        return newNode;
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
        const ev = Object.assign({{ type: e, target: this }}, payload);
        (this.listeners[e] || []).forEach(fn => fn(ev));
    }}
    focus() {{
        globalDocument.activeElement = this;
        global.__focusCallCount += 1;
    }}
    blur() {{
        if (globalDocument.activeElement === this) globalDocument.activeElement = null;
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
    querySelector(selector) {{ return this.querySelectorAll(selector)[0] || null; }}
}}

const elementsById = {{}};
const ensureEl = (id, tag = 'div') => {{
    if (!elementsById[id]) {{
        elementsById[id] = new MockElement(tag);
        elementsById[id].id = id;
    }}
    return elementsById[id];
}};

const inputAreaEl = new MockElement('div');
inputAreaEl.className = 'input-area';
const headerEl = new MockElement('div');
headerEl.className = 'chat-header';
headerEl._rect = {{ top: 0, bottom: 60, left: 0, right: 360, width: 360, height: 60 }};
const emojiHostEl = ensureEl('emoji-picker-host', 'div');
emojiHostEl._rect = {{ top: 500, bottom: 500, left: 0, right: 360, width: 360, height: 0 }};

const docListeners = {{}};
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
        if (sel === '.input-area') return inputAreaEl;
        if (sel === '.chat-area .chat-header') return headerEl;
        const msgIdMatch = sel.match(/^\.msg\[data-message-id="([^"]+)"\]$/);
        if (msgIdMatch && elementsById['messages']) {{
            return elementsById['messages'].querySelectorAll('.msg').find(
                el => String(el.dataset.messageId) === msgIdMatch[1]
            ) || null;
        }}
        return null;
    }},
    addEventListener: (e, fn) => {{
        docListeners[e] = docListeners[e] || [];
        docListeners[e].push(fn);
    }}
}};

global.__focusCallCount = 0;
global.__scrollToCalls = [];
global.__sentPayloads = [];
global.__wsSendResult = true;
global.__toasts = [];

const visualViewportMock = {{
    height: 600,
    addEventListener: (e, fn) => {{
        vvListeners[e] = vvListeners[e] || [];
        vvListeners[e].push(fn);
    }}
}};

global.window = {{
    innerWidth: { "375" if coarse_pointer else "1280" },
    scrollY: 0,
    scrollX: 0,
    location: {{ origin: 'http://localhost:8000', protocol: 'http:', host: 'localhost:8000' }},
    matchMedia: (q) => ({{
        matches: (q === '(pointer: coarse)' || q === '(hover: none)') ? {coarse_js} : false
    }}),
    getComputedStyle: () => ({{ maxHeight: '128px' }}),
    scrollTo: (x, y) => {{
        global.__scrollToCalls.push([x, y]);
        global.window.scrollX = x;
        global.window.scrollY = y;
    }},
    visualViewport: visualViewportMock
}};
global.navigator = {{ maxTouchPoints: { "5" if coarse_pointer else "0" } }};
global.document = globalDocument;
global.currentUser = 'alice';
global.currentFriend = null;
global.ws = {{ readyState: 1 }};
global.voiceUploadState = 'idle';
global.showToast = (msg, type) => {{ global.__toasts.push({{ msg, type }}); }};
global.connectWebSocket = () => {{}};
global.sendSocketPayload = (payload) => {{
    global.__sentPayloads.push(payload);
    return global.__wsSendResult;
}};
global.formatLastSeen = () => 'Online';

// Initialize key composer DOM elements before loading chat.js
ensureEl('msg-input', 'textarea').disabled = true;
ensureEl('send-btn', 'button').disabled = true;
ensureEl('voice-record-bar', 'div').style.display = 'none';
ensureEl('voice-preview-tray', 'div').style.display = 'none';
ensureEl('edit-mode-banner', 'div').style.display = 'none';
ensureEl('reply-mode-banner', 'div').style.display = 'none';

vm.runInThisContext(fs.readFileSync('{static_js_posix}/utils.js', 'utf8'));
let chatCode = fs.readFileSync('{static_js_posix}/chat.js', 'utf8');
chatCode = chatCode.replace('setConversationSearchEnabled(false);', '// disabled');
chatCode = chatCode.replace('resetConversationSearchUI(true);', '// disabled');
vm.runInThisContext(chatCode);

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

    def test_desktop_enter_sends_and_shift_enter_inserts_newline(self):
        """On desktop, bare Enter sends and calls preventDefault; Shift+Enter does not send."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        input.value = 'Line 1\\nLine 2';
        handleInput();

        let shiftPrevented = false;
        handleEnter({ key: 'Enter', shiftKey: true, preventDefault: () => { shiftPrevented = true; } });
        const afterShiftCount = global.__sentPayloads.filter(p => p.type === 'chat').length;

        let enterPrevented = false;
        handleEnter({ key: 'Enter', shiftKey: false, preventDefault: () => { enterPrevented = true; } });
        const chatPayloads = global.__sentPayloads.filter(p => p.type === 'chat');

        console.log(JSON.stringify({
            shiftPrevented,
            afterShiftCount,
            enterPrevented,
            sentCount: chatPayloads.length,
            sentText: chatPayloads[0] ? chatPayloads[0].text : null,
            valueAfterSend: input.value,
            sendDisabledAfterSend: document.getElementById('send-btn').disabled
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertFalse(res["shiftPrevented"])
        self.assertEqual(res["afterShiftCount"], 0)
        self.assertTrue(res["enterPrevented"])
        self.assertEqual(res["sentCount"], 1)
        self.assertEqual(res["sentText"], "Line 1\nLine 2")
        self.assertEqual(res["valueAfterSend"], "")
        self.assertTrue(res["sendDisabledAfterSend"])

    def test_mobile_enter_does_not_send_and_send_button_sends(self):
        """On mobile, Enter does not send (allows newline); explicit send() sends."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        input.value = 'Hello mobile';
        handleInput();

        let enterPrevented = false;
        handleEnter({ key: 'Enter', shiftKey: false, preventDefault: () => { enterPrevented = true; } });
        const afterEnterCount = global.__sentPayloads.filter(p => p.type === 'chat').length;

        send();
        const chatPayloads = global.__sentPayloads.filter(p => p.type === 'chat');

        console.log(JSON.stringify({
            isMobile: isMobileComposerEnvironment(),
            enterPrevented,
            afterEnterCount,
            afterSendCount: chatPayloads.length,
            sentText: chatPayloads[0] ? chatPayloads[0].text : null
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=True)
        self.assertTrue(res["isMobile"])
        self.assertFalse(res["enterPrevented"])
        self.assertEqual(res["afterEnterCount"], 0)
        self.assertEqual(res["afterSendCount"], 1)
        self.assertEqual(res["sentText"], "Hello mobile")

    def test_ime_composition_protection(self):
        """Enter during IME composition (isComposing, keyCode 229, compositionstart/end) must not send."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        input.value = 'नमस्ते';
        handleInput();

        handleEnter({ key: 'Enter', isComposing: true, preventDefault: () => {} });
        handleEnter({ key: 'Enter', keyCode: 229, preventDefault: () => {} });

        input.dispatch('compositionstart');
        handleEnter({ key: 'Enter', isComposing: false, preventDefault: () => {} });
        const duringCompositionCount = global.__sentPayloads.filter(p => p.type === 'chat').length;

        input.dispatch('compositionend');
        // Immediate post-compositionend Enter in the same tick must also be blocked
        handleEnter({ key: 'Enter', isComposing: false, preventDefault: () => {} });
        const rightAfterEndCount = global.__sentPayloads.filter(p => p.type === 'chat').length;

        // Deliberate follow-up Enter after composition cooldown expires
        global.__keepAliveForTimer = true;
        setTimeout(() => {
            handleEnter({ key: 'Enter', isComposing: false, preventDefault: () => {} });
            const followUpCount = global.__sentPayloads.filter(p => p.type === 'chat').length;
            console.log(JSON.stringify({
                duringCompositionCount,
                rightAfterEndCount,
                followUpCount
            }));
            process.exit(0);
        }, 70);
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertEqual(res["duringCompositionCount"], 0)
        self.assertEqual(res["rightAfterEndCount"], 0)
        self.assertEqual(res["followUpCount"], 1)

    def test_textarea_resize_max_height_and_reset(self):
        """Textarea grows up to maxHeight, scrolls internally above it, and resets after send."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');

        input.value = 'Line 1\\nLine 2';
        input.scrollHeight = 72;
        handleInput();
        const midHeight = input.style.height;
        const midOverflow = input.style.overflowY;

        input.value = 'Line 1\\nLine 2\\nLine 3\\nLine 4\\nLine 5\\nLine 6';
        input.scrollHeight = 200;
        handleInput();
        const cappedHeight = input.style.height;
        const cappedOverflow = input.style.overflowY;

        send();
        const resetHeight = input.style.height;
        const resetOverflow = input.style.overflowY;

        console.log(JSON.stringify({
            midHeight, midOverflow,
            cappedHeight, cappedOverflow,
            resetHeight, resetOverflow
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertEqual(res["midHeight"], "72px")
        self.assertEqual(res["midOverflow"], "hidden")
        self.assertEqual(res["cappedHeight"], "128px")
        self.assertEqual(res["cappedOverflow"], "auto")
        self.assertEqual(res["resetHeight"], "")
        self.assertEqual(res["resetOverflow"], "hidden")

    def test_empty_whitespace_send_state_and_reconnect_preservation(self):
        """startChat keeps Send disabled when empty; whitespace blocked; WS failure preserves text & reply."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const sendBtn = document.getElementById('send-btn');
        const disabledOnOpen = sendBtn.disabled;

        input.value = '   \\n  ';
        handleInput();
        const disabledOnWhitespace = sendBtn.disabled;
        send();
        const sentOnWhitespace = global.__sentPayloads.filter(p => p.type === 'chat').length;

        // Valid text + reply target, simulate WS down
        const msgBox = document.getElementById('messages');
        addMessage('bob', 'Bob', 'Original msg', null, '2026-06-15T10:00:00Z', '42', 'sent');
        const targetMsg = msgBox.querySelector('.msg');
        enterReplyMode(targetMsg);

        input.value = 'Reply text';
        handleInput();
        const enabledOnValid = !sendBtn.disabled;

        global.__wsSendResult = false;
        send();
        const preservedTextOnFail = input.value;
        const preservedReplyOnFail = Boolean(activeReplyTarget && activeReplyTarget.messageId === '42');
        const stillEnabledOnFail = !sendBtn.disabled;

        // Reconnect succeeds
        global.__wsSendResult = true;
        send();
        const clearedAfterSuccess = input.value === '';
        const replyClearedAfterSuccess = activeReplyTarget === null;
        const disabledAfterSuccess = sendBtn.disabled;

        console.log(JSON.stringify({
            disabledOnOpen,
            disabledOnWhitespace,
            sentOnWhitespace,
            enabledOnValid,
            preservedTextOnFail,
            preservedReplyOnFail,
            stillEnabledOnFail,
            clearedAfterSuccess,
            replyClearedAfterSuccess,
            disabledAfterSuccess
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertTrue(res["disabledOnOpen"])
        self.assertTrue(res["disabledOnWhitespace"])
        self.assertEqual(res["sentOnWhitespace"], 0)
        self.assertTrue(res["enabledOnValid"])
        self.assertEqual(res["preservedTextOnFail"], "Reply text")
        self.assertTrue(res["preservedReplyOnFail"])
        self.assertTrue(res["stillEnabledOnFail"])
        self.assertTrue(res["clearedAfterSuccess"])
        self.assertTrue(res["replyClearedAfterSuccess"])
        self.assertTrue(res["disabledAfterSuccess"])

    def test_duplicate_send_and_duplicate_edit_protection(self):
        """In-flight normal send and in-flight edit submissions ignore rapid duplicates."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const sendBtn = document.getElementById('send-btn');

        // Re-entrant duplicate normal send guard
        input.value = 'First';
        handleInput();
        let reentrantAttempted = false;
        const origSendSocketPayload = global.sendSocketPayload;
        global.sendSocketPayload = (payload) => {{
            const ok = origSendSocketPayload(payload);
            if (payload.type === 'chat' && !reentrantAttempted) {{
                reentrantAttempted = true;
                send();
            }}
            return ok;
        }};
        send();
        global.sendSocketPayload = origSendSocketPayload;
        const normalChatCount = global.__sentPayloads.filter(p => p.type === 'chat').length;

        // Duplicate edit guard
        addMessage('alice', 'Alice', 'Old text', null, '2026-06-15T10:00:00Z', '77', 'sent');
        const msgEl = document.getElementById('messages').querySelector('.msg');
        enterMessageEditMode(msgEl);
        input.value = 'Updated text';
        handleInput();
        send();
        const sendBtnDisabledWhileEditing = sendBtn.disabled;
        send(); // duplicate attempt while awaiting message_updated
        const editCount = global.__sentPayloads.filter(p => p.type === 'message_edit').length;

        console.log(JSON.stringify({
            normalChatCount,
            sendBtnDisabledWhileEditing,
            editCount
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertEqual(res["normalChatCount"], 1)
        self.assertTrue(res["sendBtnDisabledWhileEditing"])
        self.assertEqual(res["editCount"], 1)

    def test_edit_draft_preservation_and_clear_on_success(self):
        """Edit mode preserves unsent draft on cancel and clears it on successful edit."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        addMessage('alice', 'Alice', 'Message A', null, '2026-06-15T10:00:00Z', '88', 'sent');
        const msgEl = document.getElementById('messages').querySelector('.msg');

        input.value = 'Unsent draft message';
        handleInput();
        enterMessageEditMode(msgEl);
        const valueWhileEditing = input.value;

        cancelMessageEdit();
        const restoredAfterCancel = input.value;
        const sendEnabledAfterRestore = !document.getElementById('send-btn').disabled;

        // Now edit and succeed
        enterMessageEditMode(msgEl);
        input.value = 'Message A edited';
        handleInput();
        send();
        updateMessageContent('88', 'Message A edited', '2026-06-15T10:01:00Z');
        const clearedAfterSuccess = input.value;
        const sendDisabledAfterSuccess = document.getElementById('send-btn').disabled;

        console.log(JSON.stringify({
            valueWhileEditing,
            restoredAfterCancel,
            sendEnabledAfterRestore,
            clearedAfterSuccess,
            sendDisabledAfterSuccess
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertEqual(res["valueWhileEditing"], "Message A")
        self.assertEqual(res["restoredAfterCancel"], "Unsent draft message")
        self.assertTrue(res["sendEnabledAfterRestore"])
        self.assertEqual(res["clearedAfterSuccess"], "")
        self.assertTrue(res["sendDisabledAfterSuccess"])

    def test_emoji_cursor_insertion_and_keyboard_focus_rules(self):
        """Emoji inserts at saved cursor/selection, updates Send state, and does not force keyboard open."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        input.value = 'Hello  how are you?';
        input.selectionStart = 6;
        input.selectionEnd = 6;
        saveComposerSelection();

        // Simulate blurred composer (mobile keyboard closed)
        document.activeElement = null;
        global.__focusCallCount = 0;

        const inserted = insertEmojiAtComposerCursor('😊');
        const focusCountWhenClosed = global.__focusCallCount;
        const shouldFocusClosed = shouldRestoreComposerFocusAfterEmoji(false);
        const shouldFocusOpen = shouldRestoreComposerFocusAfterEmoji(true);

        // Insert another emoji immediately at updated caret
        const insertedSecond = insertEmojiAtComposerCursor('👍');

        console.log(JSON.stringify({
            afterFirst: inserted.value,
            firstCaret: inserted.caret,
            afterSecond: insertedSecond.value,
            focusCountWhenClosed,
            shouldFocusClosed,
            shouldFocusOpen,
            sendEnabled: !document.getElementById('send-btn').disabled
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=True)
        self.assertEqual(res["afterFirst"], "Hello 😊 how are you?")
        self.assertEqual(res["afterSecond"], "Hello 😊👍 how are you?")
        self.assertEqual(res["focusCountWhenClosed"], 0)
        self.assertFalse(res["shouldFocusClosed"])
        self.assertFalse(res["shouldFocusOpen"])
        self.assertTrue(res["sendEnabled"])

        desktop_res = self._run_node_composer(
            "console.log(JSON.stringify({ desktopRestore: shouldRestoreComposerFocusAfterEmoji(true) }));",
            coarse_pointer=False,
        )
        self.assertTrue(desktop_res["desktopRestore"])

    def test_typing_mode_preserves_voice_controls(self):
        """Mobile typing mode hides camera/voice only when voice is idle; never during recording/preview."""
        code = """
        startChat({ username: 'bob', display_name: 'Bob', is_online: true });
        const input = document.getElementById('msg-input');
        const inputArea = document.querySelector('.input-area');

        input.value = 'typing text';
        handleInput();
        const typingWhenIdle = inputArea.classList.contains('is-typing');

        // Clear text -> restores controls
        input.value = '';
        handleInput();
        const typingWhenEmpty = inputArea.classList.contains('is-typing');

        // Voice recording active + text typed -> must NOT hide voice controls
        global.voiceUploadState = 'recording';
        document.getElementById('voice-record-bar').style.display = 'flex';
        input.value = 'text while recording';
        handleInput();
        const typingDuringRecording = inputArea.classList.contains('is-typing');

        // Voice preview active + text typed -> must NOT hide voice controls
        global.voiceUploadState = 'previewing';
        document.getElementById('voice-record-bar').style.display = 'none';
        document.getElementById('voice-preview-tray').style.display = 'flex';
        handleInput();
        const typingDuringPreview = inputArea.classList.contains('is-typing');

        console.log(JSON.stringify({
            typingWhenIdle,
            typingWhenEmpty,
            typingDuringRecording,
            typingDuringPreview
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=True)
        self.assertTrue(res["typingWhenIdle"])
        self.assertFalse(res["typingWhenEmpty"])
        self.assertFalse(res["typingDuringRecording"])
        self.assertFalse(res["typingDuringPreview"])

    def test_android_viewport_protection_and_emoji_bounds(self):
        """visualViewport listeners continue calling resetViewportScroll and update emoji bounds."""
        code = """
        global.window.scrollY = 42;
        vvListeners['resize'].forEach(fn => fn());
        const resetAfterResize = global.window.scrollY === 0;

        global.window.scrollY = 18;
        vvListeners['scroll'].forEach(fn => fn());
        const resetAfterScroll = global.window.scrollY === 0;

        const host = document.getElementById('emoji-picker-host');
        updateEmojiPickerBounds();
        const maxH = host.style['--emoji-picker-max-height'];

        console.log(JSON.stringify({
            resetAfterResize,
            resetAfterScroll,
            maxH
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=True)
        self.assertTrue(res["resetAfterResize"])
        self.assertTrue(res["resetAfterScroll"])
        self.assertEqual(res["maxH"], "228px")

    def test_bubble_newline_preservation_and_html_css_contracts(self):
        """Verify message bubble newline preservation and static HTML/CSS composer contracts."""
        code = """
        const box = document.getElementById('messages');
        addMessage('alice', 'Alice', 'Line A\\nLine B\\nLine C', null, '2026-06-15T14:32:48Z', '91', 'sent');
        const textEl = box.querySelector('.msg-text');
        const timeEl = box.querySelector('.msg-time');
        console.log(JSON.stringify({
            bubbleText: textEl.textContent,
            timeText: timeEl.textContent
        }));
        """
        res = self._run_node_composer(code, coarse_pointer=False)
        self.assertEqual(res["bubbleText"], "Line A\nLine B\nLine C")
        self.assertRegex(res["timeText"], r"^\d{2}:\d{2}:\d{2} (AM|PM)$")

        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()
        self.assertIn('<div id="emoji-picker-host" class="emoji-picker-host"></div>', html)
        self.assertIn('<textarea id="msg-input"', html)
        self.assertIn('onkeydown="handleEnter(event)"', html)
        self.assertIn("autoFocusSearch: false", html)
        self.assertIn("rootElement: pickerHost || document.body", html)
        self.assertIn("emoji-picker__search", html)
        self.assertIn("isComposerEmojiOpenAllowed", html)

        with open(os.path.join(STATIC_DIR, "css", "components.css"), "r", encoding="utf-8") as f:
            css = f.read()
        self.assertRegex(css, r"\.msg-text\s*\{[^}]*white-space:\s*pre-wrap;")
        self.assertRegex(css, r"#msg-input\s*\{[^}]*font-size:\s*16px;")
        self.assertRegex(css, r"#msg-input\s*\{[^}]*resize:\s*none;")
        self.assertIn(".input-area.is-typing #camera-btn", css)
        self.assertIn(".input-area.is-typing #voice-btn", css)
        self.assertIn(".emoji-picker-host .emoji-picker__wrapper", css)


if __name__ == "__main__":
    unittest.main()
