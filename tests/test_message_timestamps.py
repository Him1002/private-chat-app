"""Focused tests for UI-04F Stage 2 message timestamp precision (hh:mm:ss AM/PM)."""
import json
import os
import shutil
import subprocess
import unittest


STATIC_JS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "static", "js")
)


class TestMessageTimestampPrecision(unittest.TestCase):
    """Verify formatCompactMessageTime() and preservation of all other timestamp helpers."""

    @classmethod
    def setUpClass(cls):
        cls.node_available = shutil.which("node") is not None

    def setUp(self):
        if not self.node_available:
            self.skipTest("Node.js is not installed; skipping JS timestamp tests.")

    def _run_node_utils(self, js_code: str, tz: str = "UTC") -> dict:
        utils_path = os.path.join(STATIC_JS_DIR, "utils.js").replace("\\", "/")
        wrapped = f"""
const fs = require('fs');
const utils = require('{utils_path}');
{js_code}
"""
        env = os.environ.copy()
        env["TZ"] = tz
        proc = subprocess.run(
            ["node", "-e", wrapped],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Node execution failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return json.loads(proc.stdout.strip())

    def test_format_compact_message_time_cases_utc(self):
        """Verify morning, afternoon, midnight, noon, single-digit padding, and fallbacks."""
        code = """
        const res = {
            morningPadded: utils.formatCompactMessageTime("2026-06-15T09:07:03Z"),
            afternoon: utils.formatCompactMessageTime("2026-06-15T14:32:48Z"),
            midnight: utils.formatCompactMessageTime("2026-06-15T00:05:09Z"),
            noon: utils.formatCompactMessageTime("2026-06-15T12:00:00Z"),
            noonSingleDigit: utils.formatCompactMessageTime("2026-06-15T12:04:05Z"),
            singleDigitAfternoon: utils.formatCompactMessageTime("2026-06-15T13:02:08Z"),
            naiveUtcString: utils.formatCompactMessageTime("2026-06-15 14:32:48"),
            nullVal: utils.formatCompactMessageTime(null),
            undefinedVal: utils.formatCompactMessageTime(undefined),
            emptyStr: utils.formatCompactMessageTime(""),
            whitespaceStr: utils.formatCompactMessageTime("   "),
            invalidStr: utils.formatCompactMessageTime("not-a-timestamp")
        };
        console.log(JSON.stringify(res));
        """
        res = self._run_node_utils(code, tz="UTC")
        self.assertEqual(res["morningPadded"], "09:07:03 AM")
        self.assertEqual(res["afternoon"], "02:32:48 PM")
        self.assertEqual(res["midnight"], "12:05:09 AM")
        self.assertEqual(res["noon"], "12:00:00 PM")
        self.assertEqual(res["noonSingleDigit"], "12:04:05 PM")
        self.assertEqual(res["singleDigitAfternoon"], "01:02:08 PM")
        self.assertEqual(res["naiveUtcString"], "02:32:48 PM")
        self.assertEqual(res["nullVal"], "")
        self.assertEqual(res["undefinedVal"], "")
        self.assertEqual(res["emptyStr"], "")
        self.assertEqual(res["whitespaceStr"], "")
        self.assertEqual(res["invalidStr"], "")

    def test_utc_to_local_timezone_conversion(self):
        """Verify UTC timestamps convert to local time in deterministic timezones."""
        code = """
        console.log(JSON.stringify({
            morningUtc: utils.formatCompactMessageTime("2026-06-15T09:07:03Z"),
            lateUtc: utils.formatCompactMessageTime("2026-06-15T20:05:09Z")
        }));
        """
        kolkata = self._run_node_utils(code, tz="Asia/Kolkata")
        self.assertEqual(kolkata["morningUtc"], "02:37:03 PM")
        self.assertEqual(kolkata["lateUtc"], "01:35:09 AM")

        new_york = self._run_node_utils(code, tz="America/New_York")
        self.assertEqual(new_york["morningUtc"], "05:07:03 AM")
        self.assertEqual(new_york["lateUtc"], "04:05:09 PM")

    def test_other_timestamp_helpers_preserved(self):
        """Verify search, conversation list, date separator, and last-seen helpers are unchanged."""
        code = """
        const customNow = new Date("2026-06-15T18:00:00Z");
        const res = {
            msgFull: utils.formatMessageTimestamp("2026-06-15T14:32:48Z"),
            dateToday: utils.formatDateSeparator("2026-06-15T09:07:03Z", customNow),
            dateYesterday: utils.formatDateSeparator("2026-06-14T23:59:59Z", customNow),
            dateOlder: utils.formatDateSeparator("2026-05-01T10:00:00Z", customNow),
            convToday: utils.formatConversationTimestamp("2026-06-15T14:05:48Z", customNow),
            convYesterday: utils.formatConversationTimestamp("2026-06-14T14:05:48Z", customNow),
            convThisYear: utils.formatConversationTimestamp("2026-05-01T10:00:00Z", customNow),
            convPrevYear: utils.formatConversationTimestamp("2025-12-25T10:00:00Z", customNow),
            lastSeenEmpty: utils.formatLastSeen(null)
        };
        console.log(JSON.stringify(res));
        """
        res = self._run_node_utils(code, tz="UTC")
        self.assertEqual(res["msgFull"], "15/06/2026 02:32:48 PM")
        self.assertEqual(res["dateToday"], "Today")
        self.assertEqual(res["dateYesterday"], "Yesterday")
        self.assertEqual(res["dateOlder"], "01 May 2026")
        self.assertEqual(res["convToday"], "2:05 PM")
        self.assertEqual(res["convYesterday"], "Yesterday")
        self.assertEqual(res["convThisYear"], "1 May")
        self.assertEqual(res["convPrevYear"], "25 Dec 2025")
        self.assertEqual(res["lastSeenEmpty"], "Offline")

    def test_chat_add_message_renders_compact_timestamp_and_preserves_visibility(self):
        """Verify addMessage() uses formatCompactMessageTime() for .msg-time and hides until selected."""
        static_js_posix = STATIC_JS_DIR.replace("\\", "/")
        wrapped = f"""
const fs = require('fs');

class MockElement {{
    constructor(tagName) {{
        this.tagName = (tagName || '').toUpperCase();
        this.children = [];
        this._textContent = '';
        this.style = {{}};
        this.dataset = {{}};
        this.attributes = {{}};
        this.listeners = {{}};
        this.parentNode = null;
        this.scrollTop = 0;
        this.scrollHeight = 100;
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
    set className(val) {{
        this._className = val;
        this.classList._classes = new Set((val || '').split(/\\s+/).filter(Boolean));
    }}
    get className() {{ return Array.from(this.classList._classes).join(' '); }}
    setAttribute(k, v) {{ this.attributes[k] = String(v); }}
    appendChild(child) {{
        if (!child) return null;
        this.children.push(child);
        child.parentNode = this;
        return child;
    }}
    addEventListener(e, fn) {{
        this.listeners[e] = this.listeners[e] || [];
        this.listeners[e].push(fn);
    }}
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
const globalDocument = {{
    body: new MockElement('body'),
    createElement: (tag) => new MockElement(tag),
    getElementById: (id) => {{
        if (!elementsById[id]) {{
            elementsById[id] = new MockElement('div');
            elementsById[id].id = id;
        }}
        return elementsById[id];
    }},
    querySelectorAll: (sel) => elementsById['messages'] ? elementsById['messages'].querySelectorAll(sel) : [],
    querySelector: () => null,
    addEventListener: () => {{}}
}};

global.window = {{ location: {{ origin: 'http://localhost:8000', protocol: 'http:', host: 'localhost:8000' }} }};
global.document = globalDocument;
global.currentUser = 'alice';
global.currentFriend = 'bob';
global.showToast = () => {{}};

eval(fs.readFileSync('{static_js_posix}/utils.js', 'utf8'));
let chatCode = fs.readFileSync('{static_js_posix}/chat.js', 'utf8');
chatCode = chatCode.replace('setConversationSearchEnabled(false);', '// disabled');
chatCode = chatCode.replace('resetConversationSearchUI(true);', '// disabled');
eval(chatCode);

addMessage('alice', 'Alice', 'Hello', null, '2026-06-15T14:32:48Z', '101', 'sent');
const box = globalDocument.getElementById('messages');
const msgEl = box.querySelector('.msg');
const timeEl = msgEl.querySelector('.msg-time');
const initialDisplay = timeEl.style.display;
selectMessage(msgEl);
const selectedDisplay = timeEl.style.display;
const searchMeta = createSearchResultMeta({{ sender: 'bob', timestamp: '2026-06-15T14:32:48Z' }});

console.log(JSON.stringify({{
    timeText: timeEl.textContent,
    initialDisplay,
    selectedDisplay,
    searchMeta
}}));
"""
        env = os.environ.copy()
        env["TZ"] = "UTC"
        proc = subprocess.run(
            ["node", "-e", wrapped],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Node execution failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        res = json.loads(proc.stdout.strip())
        self.assertEqual(res["timeText"], "02:32:48 PM")
        self.assertEqual(res["initialDisplay"], "none")
        self.assertEqual(res["selectedDisplay"], "block")
        self.assertEqual(res["searchMeta"], "bob • 15/06/2026 02:32:48 PM")


if __name__ == "__main__":
    unittest.main()
