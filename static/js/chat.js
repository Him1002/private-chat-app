const MESSAGE_SCROLL_BOTTOM_THRESHOLD = 80;
const MESSAGE_HYDRATION_QUIET_MS = 150;
const FLOATING_DATE_FADE_MS = 1100;
const PROGRAMMATIC_SCROLL_IDLE_MS = 120;
const PROGRAMMATIC_SCROLL_MAX_MS = 800;
const MAX_BOTTOM_PIN_CATCHUP_ATTEMPTS = 5;

const messageScrollState = {
    friendUsername: null,
    hydrationMode: "none", // "none" | "initial" | "reconnect"
    hydrationSettleTimer: null,
    isUserPinnedBottom: true,
    unreadNewCount: 0,
    floatingDateKey: "",
    floatingDateLabel: "",
    dateFadeTimer: null,
    midnightRefreshTimer: null,
    scrollRafId: null,
    bottomPinRafId: null,
    pendingScrollEvalKind: "none", // "none" | "programmatic" | "user"
    bottomPinCatchupCount: 0,
    isListenersInitialized: false,
    programmaticScroll: {
        active: false,
        kind: "none", // "none" | "pin-bottom" | "jump-target" | "restore-scroll"
        token: 0,
        targetScrollTop: null,
        targetElement: null,
        isSmooth: false,
        idleTimer: null,
        maxTimer: null
    }
};

function prefersReducedMotion() {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
        return false;
    }
    try {
        return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    } catch (_) {
        return false;
    }
}

function scheduleAnimationFrame(cb) {
    if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        return { kind: "raf", id: window.requestAnimationFrame(cb) };
    }
    if (typeof setTimeout === "function") {
        return { kind: "timer", id: setTimeout(cb, 0) };
    }
    cb();
    return null;
}

function cancelScheduledAnimationFrame(handle) {
    if (!handle) return;
    if (handle.kind === "raf" && typeof window !== "undefined" && typeof window.cancelAnimationFrame === "function") {
        window.cancelAnimationFrame(handle.id);
    } else if (handle.kind === "timer" && typeof clearTimeout === "function") {
        clearTimeout(handle.id);
    }
}

function isMessagesNearBottom(box, threshold = MESSAGE_SCROLL_BOTTOM_THRESHOLD) {
    const targetBox = box || (typeof document !== "undefined" ? document.getElementById("messages") : null);
    if (!targetBox) return true;
    const scrollHeight = typeof targetBox.scrollHeight === "number" ? targetBox.scrollHeight : 0;
    const clientHeight = typeof targetBox.clientHeight === "number" ? targetBox.clientHeight : 0;
    const scrollTop = typeof targetBox.scrollTop === "number" ? targetBox.scrollTop : 0;
    if (scrollHeight <= clientHeight) return true;
    return (scrollHeight - scrollTop - clientHeight) <= threshold;
}

function clearProgrammaticScrollTimers() {
    const ps = messageScrollState.programmaticScroll;
    if (ps.idleTimer) {
        clearTimeout(ps.idleTimer);
        ps.idleTimer = null;
    }
    if (ps.maxTimer) {
        clearTimeout(ps.maxTimer);
        ps.maxTimer = null;
    }
}

function finalizeProgrammaticScroll(expectedToken) {
    const ps = messageScrollState.programmaticScroll;
    if (!ps.active) return;
    if (expectedToken !== undefined && expectedToken !== ps.token) return;

    const finishedKind = ps.kind;
    const finishedTargetTop = ps.targetScrollTop;
    const finishedWasSmooth = ps.isSmooth;
    clearProgrammaticScrollTimers();
    ps.active = false;
    ps.kind = "none";
    ps.targetScrollTop = null;
    ps.targetElement = null;
    ps.isSmooth = false;

    const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
    if (!box) return;
    if (finishedKind === "pin-bottom") {
        // Content growth during an uncancelled pin-bottom must preserve pinned intent rather than unpinning.
        const scrollHeight = typeof box.scrollHeight === "number" ? box.scrollHeight : 0;
        const clientHeight = typeof box.clientHeight === "number" ? box.clientHeight : 0;
        const scrollTop = typeof box.scrollTop === "number" ? box.scrollTop : 0;
        const hasScrollableHeight = clientHeight > 0 && scrollHeight > clientHeight;
        const grewDuringPin = finishedTargetTop === null || scrollHeight > finishedTargetTop + 1;
        const gapFromBottom = scrollHeight - scrollTop - clientHeight;
        const needsCatchup = hasScrollableHeight && (
            (grewDuringPin && gapFromBottom > 2) ||
            (finishedWasSmooth && !isMessagesNearBottom(box))
        );
        if (needsCatchup && messageScrollState.bottomPinCatchupCount < MAX_BOTTOM_PIN_CATCHUP_ATTEMPTS) {
            messageScrollState.bottomPinCatchupCount += 1;
            scheduleBottomPin();
        } else {
            messageScrollState.bottomPinCatchupCount = 0;
        }
    } else if (finishedKind === "jump-target" || finishedKind === "restore-scroll") {
        // Re-evaluate pinned intent on completion without clearing unreadNewCount
        messageScrollState.bottomPinCatchupCount = 0;
        messageScrollState.isUserPinnedBottom = isMessagesNearBottom(box);
    }
}

function beginProgrammaticScroll(kind, options = {}) {
    const ps = messageScrollState.programmaticScroll;
    clearProgrammaticScrollTimers();
    ps.token += 1;
    ps.active = true;
    ps.kind = kind || "none";
    ps.targetScrollTop = typeof options.targetScrollTop === "number" ? options.targetScrollTop : null;
    ps.targetElement = options.targetElement || null;
    ps.isSmooth = Boolean(options && options.smooth);
    messageScrollState.pendingScrollEvalKind = "programmatic";

    const tokenSnapshot = ps.token;
    if (typeof setTimeout === "function") {
        ps.idleTimer = setTimeout(() => {
            finalizeProgrammaticScroll(tokenSnapshot);
        }, PROGRAMMATIC_SCROLL_IDLE_MS);
        ps.maxTimer = setTimeout(() => {
            finalizeProgrammaticScroll(tokenSnapshot);
        }, PROGRAMMATIC_SCROLL_MAX_MS);
    }

    const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
    if (box && typeof box.addEventListener === "function" && "onscrollend" in box) {
        box.addEventListener("scrollend", () => {
            finalizeProgrammaticScroll(tokenSnapshot);
        }, { once: true });
    }
    return tokenSnapshot;
}

function refreshProgrammaticScrollIdleTimer() {
    const ps = messageScrollState.programmaticScroll;
    if (!ps.active) return;
    if (ps.idleTimer) {
        clearTimeout(ps.idleTimer);
    }
    const tokenSnapshot = ps.token;
    if (typeof setTimeout === "function") {
        ps.idleTimer = setTimeout(() => {
            finalizeProgrammaticScroll(tokenSnapshot);
        }, PROGRAMMATIC_SCROLL_IDLE_MS);
    }
}

function cancelProgrammaticScrollByUser() {
    const ps = messageScrollState.programmaticScroll;
    const hadActive = ps.active || Boolean(messageScrollState.bottomPinRafId);
    if (ps.active) {
        clearProgrammaticScrollTimers();
        ps.token += 1;
        ps.active = false;
        ps.kind = "none";
        ps.targetScrollTop = null;
        ps.targetElement = null;
        ps.isSmooth = false;
    }
    if (messageScrollState.bottomPinRafId) {
        cancelScheduledAnimationFrame(messageScrollState.bottomPinRafId);
        messageScrollState.bottomPinRafId = null;
    }
    messageScrollState.pendingScrollEvalKind = "none";
    messageScrollState.bottomPinCatchupCount = 0;
    if (hadActive && messageScrollState.hydrationMode === "initial") {
        const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
        if (box && typeof box.scrollHeight === "number" && typeof box.clientHeight === "number" && box.scrollHeight > box.clientHeight) {
            messageScrollState.hydrationMode = "none";
            if (messageScrollState.hydrationSettleTimer) {
                clearTimeout(messageScrollState.hydrationSettleTimer);
                messageScrollState.hydrationSettleTimer = null;
            }
        }
    }
}

function scrollMessagesToBottom(options = {}) {
    const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
    if (!box) return;

    if (messageScrollState.bottomPinRafId) {
        cancelScheduledAnimationFrame(messageScrollState.bottomPinRafId);
        messageScrollState.bottomPinRafId = null;
    }

    const targetTop = typeof box.scrollHeight === "number" ? box.scrollHeight : 0;
    const useSmooth = Boolean(options && options.smooth) && !prefersReducedMotion() && typeof box.scrollTo === "function";

    beginProgrammaticScroll("pin-bottom", { targetScrollTop: targetTop, smooth: useSmooth });
    messageScrollState.isUserPinnedBottom = true;

    if (useSmooth) {
        try {
            box.scrollTo({ top: targetTop, behavior: "smooth" });
        } catch (_) {
            box.scrollTop = targetTop;
        }
    } else {
        box.scrollTop = targetTop;
    }
}

function scheduleBottomPin() {
    if (!messageScrollState.isUserPinnedBottom) return;
    if (messageScrollState.bottomPinRafId) return;
    messageScrollState.bottomPinRafId = scheduleAnimationFrame(() => {
        messageScrollState.bottomPinRafId = null;
        if (!messageScrollState.isUserPinnedBottom) return;
        scrollMessagesToBottom({ smooth: false });
    });
}

function preserveBottomPinOnViewportResize() {
    if (messageScrollState.isUserPinnedBottom) {
        scheduleBottomPin();
    }
}

function formatNewMessagesBadgeCount(count) {
    if (!count || count <= 0) return "";
    return count > 99 ? "99+" : String(count);
}

function updateNewMessagesIndicator() {
    if (typeof document === "undefined") return;
    const btn = document.getElementById("new-messages-indicator");
    const badge = document.getElementById("new-messages-badge");
    if (!btn) return;

    const count = messageScrollState.unreadNewCount;
    const shouldShow = count > 0 && Boolean(currentFriend) && !messageScrollState.isUserPinnedBottom;

    if (shouldShow) {
        const badgeText = formatNewMessagesBadgeCount(count);
        if (badge) badge.textContent = badgeText;
        const noun = count === 1 ? "new message" : "new messages";
        btn.setAttribute("aria-label", `Jump to latest messages, ${badgeText} ${noun}`);
        btn.hidden = false;
        btn.removeAttribute("aria-hidden");
        if (btn.classList) btn.classList.add("is-visible");
    } else {
        if (badge) badge.textContent = "";
        btn.setAttribute("aria-label", "Jump to latest messages");
        btn.setAttribute("aria-hidden", "true");
        if (btn.classList) btn.classList.remove("is-visible");
        btn.hidden = true;
    }
}

function clearNewMessagesUnread() {
    messageScrollState.unreadNewCount = 0;
    updateNewMessagesIndicator();
}

function onExplicitMessageSendAccepted() {
    clearNewMessagesUnread();
    messageScrollState.bottomPinCatchupCount = 0;
    messageScrollState.isUserPinnedBottom = true;
    scrollMessagesToBottom({ smooth: false });
}

function getElementOffsetInMessages(el, box) {
    if (!el || !box) return 0;
    if (el.offsetParent === box && typeof el.offsetTop === "number") {
        return el.offsetTop;
    }
    if (typeof el.getBoundingClientRect === "function" && typeof box.getBoundingClientRect === "function") {
        const elRect = el.getBoundingClientRect();
        const boxRect = box.getBoundingClientRect();
        if (elRect && boxRect && typeof elRect.top === "number" && typeof boxRect.top === "number") {
            const scrollTop = typeof box.scrollTop === "number" ? box.scrollTop : 0;
            return scrollTop + (elRect.top - boxRect.top);
        }
    }
    if (typeof el.offsetTop === "number") {
        const boxTop = typeof box.offsetTop === "number" ? box.offsetTop : 0;
        return el.offsetParent === box.offsetParent ? (el.offsetTop - boxTop) : el.offsetTop;
    }
    return 0;
}

function getElementHeightInMessages(el) {
    if (!el) return 0;
    if (typeof el.offsetHeight === "number" && el.offsetHeight > 0) {
        return el.offsetHeight;
    }
    if (typeof el.getBoundingClientRect === "function") {
        const rect = el.getBoundingClientRect();
        if (rect && typeof rect.height === "number") return rect.height;
    }
    return 0;
}

function getMessagesCollection(box) {
    if (!box) return [];
    if (typeof box.getElementsByClassName === "function") {
        return box.getElementsByClassName("msg");
    }
    if (typeof box.querySelectorAll === "function") {
        return box.querySelectorAll(".msg");
    }
    return [];
}

function findTopVisibleMessage(box, topMargin = 14) {
    const msgs = getMessagesCollection(box);
    if (!msgs || msgs.length === 0) return null;

    const scrollTop = typeof box.scrollTop === "number" ? box.scrollTop : 0;
    const targetY = scrollTop + topMargin;

    let lo = 0;
    let hi = msgs.length - 1;
    let found = null;
    while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        const el = msgs[mid];
        const top = getElementOffsetInMessages(el, box);
        const height = getElementHeightInMessages(el);
        if ((top + height) > targetY) {
            found = el;
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    return found || msgs[msgs.length - 1];
}

function captureVisibleMessageAnchor(box) {
    const targetBox = box || (typeof document !== "undefined" ? document.getElementById("messages") : null);
    if (!targetBox || messageScrollState.isUserPinnedBottom) return null;
    const anchorEl = findTopVisibleMessage(targetBox, 0);
    if (!anchorEl) return null;
    const scrollTop = typeof targetBox.scrollTop === "number" ? targetBox.scrollTop : 0;
    return {
        element: anchorEl,
        viewportTopOffset: getElementOffsetInMessages(anchorEl, targetBox) - scrollTop
    };
}

function compensateScrollFromAnchor(box, anchor) {
    if (!box || !anchor || !anchor.element || messageScrollState.isUserPinnedBottom) return;
    const isAttached = typeof box.contains === "function"
        ? box.contains(anchor.element)
        : anchor.element.parentNode === box;
    if (!isAttached) return;

    const scrollTop = typeof box.scrollTop === "number" ? box.scrollTop : 0;
    const newViewportTop = getElementOffsetInMessages(anchor.element, box) - scrollTop;
    const delta = newViewportTop - anchor.viewportTopOffset;
    if (Math.abs(delta) >= 1) {
        const nextScrollTop = Math.max(0, scrollTop + delta);
        beginProgrammaticScroll("restore-scroll", { targetScrollTop: nextScrollTop });
        box.scrollTop = nextScrollTop;
    }
}

function withPreservedReadingAnchor(mutationFn) {
    const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
    if (messageScrollState.isUserPinnedBottom) {
        const result = mutationFn();
        scheduleBottomPin();
        return result;
    }
    const anchor = captureVisibleMessageAnchor(box);
    const result = mutationFn();
    compensateScrollFromAnchor(box, anchor);
    return result;
}

function parseDateKeyToLocalNoon(dateKey) {
    if (!dateKey || typeof dateKey !== "string") return null;
    const parts = dateKey.split("-");
    if (parts.length !== 3) return null;
    const y = Number(parts[0]);
    const m = Number(parts[1]);
    const d = Number(parts[2]);
    if (!Number.isFinite(y) || !Number.isFinite(m) || !Number.isFinite(d)) return null;
    return new Date(y, m - 1, d, 12, 0, 0);
}

function formatDateLabelFromMessage(msgEl) {
    if (!msgEl || !msgEl.dataset || typeof formatDateSeparator !== "function") return "";
    if (msgEl.dataset.timeMs) {
        const ms = Number(msgEl.dataset.timeMs);
        if (Number.isFinite(ms)) {
            return formatDateSeparator(ms);
        }
    }
    if (msgEl.dataset.dateKey) {
        const localDate = parseDateKeyToLocalNoon(msgEl.dataset.dateKey);
        if (localDate) return formatDateSeparator(localDate);
    }
    return "";
}

function hideFloatingDatePill() {
    if (messageScrollState.dateFadeTimer) {
        clearTimeout(messageScrollState.dateFadeTimer);
        messageScrollState.dateFadeTimer = null;
    }
    if (typeof document === "undefined") return;
    const pill = document.getElementById("floating-date-pill");
    if (pill && pill.classList) {
        pill.classList.remove("is-visible");
    }
}

function hideMessageScrollIndicators() {
    hideFloatingDatePill();
    if (messageScrollState.midnightRefreshTimer) {
        clearTimeout(messageScrollState.midnightRefreshTimer);
        messageScrollState.midnightRefreshTimer = null;
    }
    if (messageScrollState.scrollRafId) {
        cancelScheduledAnimationFrame(messageScrollState.scrollRafId);
        messageScrollState.scrollRafId = null;
    }
    if (messageScrollState.bottomPinRafId) {
        cancelScheduledAnimationFrame(messageScrollState.bottomPinRafId);
        messageScrollState.bottomPinRafId = null;
    }
    clearProgrammaticScrollTimers();
    messageScrollState.programmaticScroll.active = false;
    messageScrollState.programmaticScroll.kind = "none";
    messageScrollState.programmaticScroll.targetScrollTop = null;
    messageScrollState.programmaticScroll.targetElement = null;
    messageScrollState.programmaticScroll.isSmooth = false;
    messageScrollState.pendingScrollEvalKind = "none";
    messageScrollState.bottomPinCatchupCount = 0;
}

function updateFloatingDateIndicator(options = {}) {
    if (typeof document === "undefined") return;
    const pill = document.getElementById("floating-date-pill");
    const textEl = document.getElementById("floating-date-pill-text");
    const box = document.getElementById("messages");
    if (!pill || !textEl || !box) return;

    const showOnScroll = options.show !== false;
    const msgs = getMessagesCollection(box);
    if (!currentFriend || !msgs || msgs.length === 0) {
        messageScrollState.floatingDateKey = "";
        messageScrollState.floatingDateLabel = "";
        textEl.textContent = "";
        hideFloatingDatePill();
        return;
    }

    const scrollHeight = typeof box.scrollHeight === "number" ? box.scrollHeight : 0;
    const clientHeight = typeof box.clientHeight === "number" ? box.clientHeight : 0;
    const isScrollable = scrollHeight > clientHeight;
    if (showOnScroll && !isScrollable) {
        hideFloatingDatePill();
        return;
    }

    const topMsg = findTopVisibleMessage(box, 14);
    const nextDateKey = topMsg && topMsg.dataset ? (topMsg.dataset.dateKey || "") : "";
    const nextLabel = formatDateLabelFromMessage(topMsg);
    if (!nextLabel) {
        hideFloatingDatePill();
        return;
    }

    if (nextLabel !== messageScrollState.floatingDateLabel) {
        messageScrollState.floatingDateKey = nextDateKey;
        messageScrollState.floatingDateLabel = nextLabel;
        textEl.textContent = nextLabel;
    }

    if (showOnScroll) {
        if (pill.classList) pill.classList.add("is-visible");
        if (messageScrollState.dateFadeTimer) {
            clearTimeout(messageScrollState.dateFadeTimer);
        }
        if (typeof setTimeout === "function") {
            messageScrollState.dateFadeTimer = setTimeout(() => {
                messageScrollState.dateFadeTimer = null;
                if (pill.classList) pill.classList.remove("is-visible");
            }, FLOATING_DATE_FADE_MS);
        }
    }
}

function refreshConversationDatesAtBoundary() {
    if (typeof document === "undefined" || !currentFriend) return;
    const box = document.getElementById("messages");
    if (!box) return;

    if (typeof box.querySelectorAll === "function" && typeof formatDateSeparator === "function") {
        const separators = box.querySelectorAll(".chat-date-separator");
        for (let i = 0; i < separators.length; i++) {
            const sep = separators[i];
            const dateKey = sep && sep.dataset ? sep.dataset.dateKey : "";
            const localDate = parseDateKeyToLocalNoon(dateKey);
            if (!localDate) continue;
            const nextLabel = formatDateSeparator(localDate);
            const span = typeof sep.querySelector === "function" ? sep.querySelector("span") : (sep.children && sep.children[0]);
            if (span && nextLabel && span.textContent !== nextLabel) {
                span.textContent = nextLabel;
            }
        }
    }

    messageScrollState.floatingDateLabel = "";
    const pill = document.getElementById("floating-date-pill");
    const wasVisible = Boolean(pill && pill.classList && pill.classList.contains("is-visible"));
    updateFloatingDateIndicator({ show: wasVisible });
    scheduleMidnightDateRefresh();
}

function scheduleMidnightDateRefresh() {
    if (messageScrollState.midnightRefreshTimer) {
        clearTimeout(messageScrollState.midnightRefreshTimer);
        messageScrollState.midnightRefreshTimer = null;
    }
    if (!currentFriend || typeof setTimeout !== "function") return;

    const now = new Date();
    const nextMidnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 0, 50);
    const delayMs = Math.max(100, nextMidnight.getTime() - now.getTime());
    messageScrollState.midnightRefreshTimer = setTimeout(() => {
        messageScrollState.midnightRefreshTimer = null;
        refreshConversationDatesAtBoundary();
    }, delayMs);
}

function finishHistoryHydration() {
    if (messageScrollState.hydrationSettleTimer) {
        clearTimeout(messageScrollState.hydrationSettleTimer);
        messageScrollState.hydrationSettleTimer = null;
    }
    const prevMode = messageScrollState.hydrationMode;
    messageScrollState.hydrationMode = "none";
    if (prevMode === "initial" && messageScrollState.isUserPinnedBottom) {
        scheduleBottomPin();
    }
}

function touchHistoryHydrationQuietTimer() {
    if (messageScrollState.hydrationMode === "none") return;
    if (messageScrollState.hydrationSettleTimer) {
        clearTimeout(messageScrollState.hydrationSettleTimer);
    }
    if (typeof setTimeout === "function") {
        messageScrollState.hydrationSettleTimer = setTimeout(() => {
            finishHistoryHydration();
        }, MESSAGE_HYDRATION_QUIET_MS);
    }
}

function beginMessageHistoryHydration(friendUsername, mode = "initial") {
    if (!friendUsername) return;
    if (messageScrollState.hydrationSettleTimer) {
        clearTimeout(messageScrollState.hydrationSettleTimer);
        messageScrollState.hydrationSettleTimer = null;
    }

    messageScrollState.friendUsername = friendUsername;
    messageScrollState.hydrationMode = mode;

    if (mode === "initial") {
        clearProgrammaticScrollTimers();
        messageScrollState.programmaticScroll.token += 1;
        messageScrollState.programmaticScroll.active = false;
        messageScrollState.programmaticScroll.kind = "none";
        messageScrollState.programmaticScroll.targetScrollTop = null;
        messageScrollState.programmaticScroll.targetElement = null;
        messageScrollState.programmaticScroll.isSmooth = false;
        if (messageScrollState.scrollRafId) {
            cancelScheduledAnimationFrame(messageScrollState.scrollRafId);
            messageScrollState.scrollRafId = null;
        }
        if (messageScrollState.bottomPinRafId) {
            cancelScheduledAnimationFrame(messageScrollState.bottomPinRafId);
            messageScrollState.bottomPinRafId = null;
        }
        messageScrollState.pendingScrollEvalKind = "none";
        messageScrollState.bottomPinCatchupCount = 0;
        messageScrollState.isUserPinnedBottom = true;
        messageScrollState.floatingDateKey = "";
        messageScrollState.floatingDateLabel = "";
        const pillText = typeof document !== "undefined" ? document.getElementById("floating-date-pill-text") : null;
        if (pillText) pillText.textContent = "";
        hideFloatingDatePill();
        clearNewMessagesUnread();
        scheduleMidnightDateRefresh();
    }

    touchHistoryHydrationQuietTimer();
}

function resetMessageScrollState() {
    if (messageScrollState.hydrationSettleTimer) {
        clearTimeout(messageScrollState.hydrationSettleTimer);
        messageScrollState.hydrationSettleTimer = null;
    }
    hideMessageScrollIndicators();
    messageScrollState.friendUsername = null;
    messageScrollState.hydrationMode = "none";
    messageScrollState.isUserPinnedBottom = true;
    messageScrollState.floatingDateKey = "";
    messageScrollState.floatingDateLabel = "";
    const pillText = typeof document !== "undefined" ? document.getElementById("floating-date-pill-text") : null;
    if (pillText) pillText.textContent = "";
    clearNewMessagesUnread();
}

function handleMessagesScroll() {
    const ps = messageScrollState.programmaticScroll;
    if (ps.active) {
        refreshProgrammaticScrollIdleTimer();
        if (messageScrollState.pendingScrollEvalKind === "none") {
            messageScrollState.pendingScrollEvalKind = "programmatic";
        }
    } else if (messageScrollState.bottomPinRafId) {
        if (messageScrollState.pendingScrollEvalKind === "none") {
            messageScrollState.pendingScrollEvalKind = "programmatic";
        }
    } else {
        messageScrollState.pendingScrollEvalKind = "user";
    }

    if (messageScrollState.scrollRafId) return;
    messageScrollState.scrollRafId = scheduleAnimationFrame(() => {
        messageScrollState.scrollRafId = null;
        const box = typeof document !== "undefined" ? document.getElementById("messages") : null;
        if (!box) return;

        const evalKind = messageScrollState.pendingScrollEvalKind;
        messageScrollState.pendingScrollEvalKind = "none";
        if (!messageScrollState.programmaticScroll.active && evalKind === "user") {
            const nearBottom = isMessagesNearBottom(box);
            messageScrollState.isUserPinnedBottom = nearBottom;
            if (nearBottom) {
                if (messageScrollState.unreadNewCount > 0) {
                    clearNewMessagesUnread();
                }
            } else if (messageScrollState.bottomPinRafId) {
                cancelScheduledAnimationFrame(messageScrollState.bottomPinRafId);
                messageScrollState.bottomPinRafId = null;
            }
        }
        updateFloatingDateIndicator({ show: true });
    });
}

function isScrollNavigationKey(key) {
    return key === "ArrowUp" || key === "ArrowDown" || key === "PageUp" || key === "PageDown" || key === "Home" || key === "End" || key === " ";
}

function isEditableFocusElement(el) {
    if (!el || !el.tagName) return false;
    const tag = String(el.tagName).toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
}

function initMessageScrollListeners() {
    if (messageScrollState.isListenersInitialized || typeof document === "undefined") return;
    const box = document.getElementById("messages");
    const newMsgBtn = document.getElementById("new-messages-indicator");

    if (box && typeof box.addEventListener === "function") {
        box.addEventListener("scroll", handleMessagesScroll, { passive: true });
        ["touchstart", "touchmove", "wheel", "pointerdown", "mousedown"].forEach((evt) => {
            box.addEventListener(evt, cancelProgrammaticScrollByUser, { passive: true });
        });
        box.addEventListener("keydown", (event) => {
            if (event && isScrollNavigationKey(event.key)) {
                cancelProgrammaticScrollByUser();
            }
        });
    }

    if (typeof document.addEventListener === "function") {
        document.addEventListener("keydown", (event) => {
            if (!currentFriend || !event || !isScrollNavigationKey(event.key)) return;
            if (isEditableFocusElement(document.activeElement)) return;
            cancelProgrammaticScrollByUser();
        });
        document.addEventListener("visibilitychange", () => {
            if (document.visibilityState === "visible" && currentFriend) {
                refreshConversationDatesAtBoundary();
            }
        });
    }

    if (newMsgBtn && typeof newMsgBtn.addEventListener === "function") {
        newMsgBtn.addEventListener("click", () => {
            clearNewMessagesUnread();
            scrollMessagesToBottom({ smooth: true });
        });
    }

    messageScrollState.isListenersInitialized = true;
}

let activeMessageEdit = null;
let activeReplyTarget = null;
let activeConversationSearchQuery = "";
let activeConversationSearchRequestId = 0;
let savedListScrollTop = 0;
let searchPreOpenScrollTop = null;
let isComposerComposing = false;
let lastComposerCompositionEndAt = 0;
let isComposerSending = false;
let editSubmitResetTimer = null;
let savedComposerSelection = { start: 0, end: 0 };
let isComposerListenersInitialized = false;
let mobileBaselineViewportHeight = 0;
let mobileLastViewportWidth = 0;
let lastMeasuredKeyboardHeight = null;
let emojiPickerOpenState = false;
let isEmojiHandoffPending = false;
let emojiHandoffTargetHeight = 0;
let emojiHandoffTimer = null;
const COMPOSER_TEXTAREA_MAX_HEIGHT = 128;

function isComposerCompositionActive() {
    if (isComposerComposing) return true;
    if (lastComposerCompositionEndAt > 0 && (Date.now() - lastComposerCompositionEndAt) < 50) {
        return true;
    }
    return false;
}

function saveComposerSelection() {
    const input = document.getElementById("msg-input");
    if (!input) return savedComposerSelection;
    const len = typeof input.value === "string" ? input.value.length : 0;
    const rawStart = typeof input.selectionStart === "number" ? input.selectionStart : len;
    const rawEnd = typeof input.selectionEnd === "number" ? input.selectionEnd : rawStart;
    const start = Math.max(0, Math.min(len, rawStart));
    const end = Math.max(start, Math.min(len, rawEnd));
    savedComposerSelection = { start, end };
    return savedComposerSelection;
}

function getSavedComposerSelection() {
    const input = document.getElementById("msg-input");
    const len = input && typeof input.value === "string" ? input.value.length : 0;
    const start = Math.max(0, Math.min(len, savedComposerSelection.start || 0));
    const end = Math.max(start, Math.min(len, savedComposerSelection.end || start));
    return { start, end };
}

function isComposerEmojiOpenAllowed() {
    const input = document.getElementById("msg-input");
    return Boolean(currentFriend && input && !input.disabled);
}

function shouldRestoreComposerFocusAfterEmoji(wasFocusedBeforeOpen) {
    if (typeof isMobileComposerEnvironment === "function" && isMobileComposerEnvironment()) {
        return false;
    }
    return Boolean(wasFocusedBeforeOpen);
}

function getCurrentVisualViewportHeight() {
    if (typeof window === "undefined") return 0;
    if (window.visualViewport && typeof window.visualViewport.height === "number" && window.visualViewport.height > 0) {
        return window.visualViewport.height;
    }
    return typeof window.innerHeight === "number" ? window.innerHeight : 0;
}

function isMobileEmojiDockLayout() {
    if (typeof window === "undefined") return false;
    return window.innerWidth <= 768;
}

function updateMobileViewportMetrics() {
    if (!isMobileEmojiDockLayout()) return { vvHeight: 0, keyboardDelta: 0, keyboardOpen: false };
    const vvHeight = getCurrentVisualViewportHeight();
    if (vvHeight <= 0) return { vvHeight: 0, keyboardDelta: 0, keyboardOpen: false };

    const currentWidth = typeof window.innerWidth === "number" ? window.innerWidth : 0;
    if (mobileLastViewportWidth && currentWidth && Math.abs(currentWidth - mobileLastViewportWidth) > 10) {
        mobileBaselineViewportHeight = vvHeight;
        lastMeasuredKeyboardHeight = null;
    }
    mobileLastViewportWidth = currentWidth;

    if (vvHeight > mobileBaselineViewportHeight) {
        mobileBaselineViewportHeight = vvHeight;
    }
    if (mobileBaselineViewportHeight <= 0) {
        mobileBaselineViewportHeight = vvHeight;
    }

    const keyboardDelta = Math.max(0, Math.round(mobileBaselineViewportHeight - vvHeight));
    const keyboardOpen = keyboardDelta > 120;
    if (keyboardOpen) {
        const clampedKb = Math.max(180, Math.min(keyboardDelta, Math.floor(mobileBaselineViewportHeight * 0.58)));
        lastMeasuredKeyboardHeight = clampedKb;
    }
    return { vvHeight, keyboardDelta, keyboardOpen };
}

function getComposerStackHeight() {
    if (typeof document === "undefined") return 56;
    const ids = [
        "edit-mode-banner",
        "reply-mode-banner",
        "media-preview-tray",
        "voice-record-bar",
        "voice-preview-tray"
    ];
    let total = 0;
    ids.forEach((id) => {
        const el = document.getElementById(id);
        if (el && el.style && el.style.display && el.style.display !== "none" && typeof el.getBoundingClientRect === "function") {
            const h = el.getBoundingClientRect().height;
            if (h > 0) total += h;
        }
    });
    const inputArea = typeof document.querySelector === "function" ? document.querySelector(".input-area") : null;
    if (inputArea && typeof inputArea.getBoundingClientRect === "function") {
        const h = inputArea.getBoundingClientRect().height;
        total += h > 0 ? h : 56;
    } else {
        total += 56;
    }
    return total;
}

function clearEmojiHandoff() {
    isEmojiHandoffPending = false;
    emojiHandoffTargetHeight = 0;
    if (emojiHandoffTimer) {
        clearTimeout(emojiHandoffTimer);
        emojiHandoffTimer = null;
    }
    if (typeof document !== "undefined") {
        const host = document.getElementById("emoji-picker-host");
        if (host && host.classList) {
            host.classList.remove("is-handoff");
        }
        if (host && host.style && !emojiPickerOpenState && typeof host.style.removeProperty === "function") {
            host.style.removeProperty("--emoji-picker-dock-height");
        }
    }
}

function beginEmojiToKeyboardHandoff(dockHeight) {
    if (!isMobileEmojiDockLayout()) return;
    const height = Math.max(0, Math.round(dockHeight || getCurrentEmojiDockHeight()));
    if (height <= 0) return;

    if (emojiHandoffTimer) {
        clearTimeout(emojiHandoffTimer);
        emojiHandoffTimer = null;
    }
    isEmojiHandoffPending = true;
    emojiHandoffTargetHeight = height;

    const host = typeof document !== "undefined" ? document.getElementById("emoji-picker-host") : null;
    if (host && host.classList && host.style) {
        host.classList.add("is-handoff");
        host.style.setProperty("--emoji-picker-dock-height", `${height}px`);
    }

    emojiHandoffTimer = setTimeout(() => {
        clearEmojiHandoff();
        updateEmojiPickerBounds();
    }, 320);
}

function getCurrentEmojiDockHeight() {
    if (typeof document === "undefined") return 0;
    const host = document.getElementById("emoji-picker-host");
    if (!host) return 0;
    if (host.style && typeof host.style.getPropertyValue === "function") {
        const raw = parseFloat(host.style.getPropertyValue("--emoji-picker-dock-height"));
        if (!Number.isNaN(raw) && raw > 0) return raw;
    }
    if (typeof host.getBoundingClientRect === "function") {
        const rect = host.getBoundingClientRect();
        if (rect && rect.height > 0) return rect.height;
    }
    return lastMeasuredKeyboardHeight || 260;
}

function setEmojiPickerOpenState(isOpen) {
    emojiPickerOpenState = Boolean(isOpen);
    if (emojiPickerOpenState) {
        clearEmojiHandoff();
    }
    if (typeof document !== "undefined") {
        const host = document.getElementById("emoji-picker-host");
        if (host && host.classList) {
            host.classList.toggle("is-open", emojiPickerOpenState);
        }
        const chatArea = typeof document.querySelector === "function" ? document.querySelector(".chat-area") : null;
        if (chatArea && chatArea.classList) {
            chatArea.classList.toggle("emoji-picker-open", emojiPickerOpenState);
        }
        const trigger = document.getElementById("emoji-btn");
        if (trigger && typeof trigger.setAttribute === "function") {
            trigger.setAttribute("aria-expanded", emojiPickerOpenState ? "true" : "false");
        }
    }
    updateEmojiPickerBounds();
    preserveBottomPinOnViewportResize();
}

function insertEmojiAtComposerCursor(emoji) {
    const input = document.getElementById("msg-input");
    if (!input || !emoji) return null;
    const currentValue = typeof input.value === "string" ? input.value : "";
    let start;
    let end;
    if (typeof document !== "undefined" && document.activeElement === input && typeof input.selectionStart === "number") {
        const len = currentValue.length;
        start = Math.max(0, Math.min(len, input.selectionStart));
        end = Math.max(start, Math.min(len, typeof input.selectionEnd === "number" ? input.selectionEnd : start));
    } else {
        const saved = getSavedComposerSelection();
        start = saved.start;
        end = saved.end;
    }

    const nextValue = currentValue.slice(0, start) + emoji + currentValue.slice(end);
    const nextCaret = start + emoji.length;
    input.value = nextValue;
    savedComposerSelection = { start: nextCaret, end: nextCaret };

    // Update selection offsets without forcing focus/soft-keyboard when blurred
    if (typeof document !== "undefined" && document.activeElement === input && typeof input.setSelectionRange === "function") {
        try {
            input.setSelectionRange(nextCaret, nextCaret);
        } catch (_) {}
    } else {
        try {
            input.selectionStart = nextCaret;
            input.selectionEnd = nextCaret;
        } catch (_) {}
    }

    handleInput();
    return { value: nextValue, caret: nextCaret };
}

function updateEmojiPickerBounds() {
    if (typeof document === "undefined") return;
    const host = document.getElementById("emoji-picker-host");
    const chatArea = typeof document.querySelector === "function" ? document.querySelector(".chat-area") : null;
    if (!host || !host.style || typeof host.style.setProperty !== "function") return;

    const isMobile = isMobileEmojiDockLayout();
    if (!isMobile) {
        if (chatArea && chatArea.style && typeof chatArea.style.removeProperty === "function") {
            chatArea.style.removeProperty("--chat-viewport-height");
        }
        if (host.classList) {
            host.classList.remove("is-handoff");
        }
        if (typeof host.style.removeProperty === "function") {
            host.style.removeProperty("--emoji-picker-dock-height");
        }
        const defaultCap = 380;
        const hostRect = typeof host.getBoundingClientRect === "function" ? host.getBoundingClientRect() : null;
        if (!hostRect || hostRect.top <= 0) {
            host.style.setProperty("--emoji-picker-max-height", `${defaultCap}px`);
            return;
        }
        const header = document.querySelector(".chat-area .chat-header");
        const headerBottom = header && typeof header.getBoundingClientRect === "function"
            ? header.getBoundingClientRect().bottom
            : 0;
        const available = Math.max(150, Math.floor(hostRect.top - headerBottom - 8));
        host.style.setProperty("--emoji-picker-max-height", `${Math.min(available, defaultCap)}px`);
        return;
    }

    const { vvHeight, keyboardDelta, keyboardOpen } = updateMobileViewportMetrics();

    if (chatArea && chatArea.style) {
        if (vvHeight > 0 && (keyboardOpen || emojiPickerOpenState || isEmojiHandoffPending)) {
            chatArea.style.setProperty("--chat-viewport-height", `${Math.round(vvHeight)}px`);
        } else if (typeof chatArea.style.removeProperty === "function") {
            chatArea.style.removeProperty("--chat-viewport-height");
        }
    }

    if (isEmojiHandoffPending) {
        const remaining = Math.max(0, emojiHandoffTargetHeight - keyboardDelta);
        if (remaining <= 4) {
            clearEmojiHandoff();
        } else {
            host.style.setProperty("--emoji-picker-dock-height", `${remaining}px`);
            return;
        }
    }

    const effectiveHeight = vvHeight > 0 ? vvHeight : 640;
    const header = document.querySelector(".chat-area .chat-header");
    const headerHeight = header && typeof header.getBoundingClientRect === "function" && header.getBoundingClientRect().height > 0
        ? header.getBoundingClientRect().height
        : 90;
    const composerHeight = getComposerStackHeight();
    const minMessagesRoom = keyboardOpen ? 56 : 112;
    const maxAvailable = Math.max(140, Math.floor(effectiveHeight - headerHeight - composerHeight - minMessagesRoom));

    let targetDockHeight;
    if (keyboardOpen) {
        targetDockHeight = Math.min(216, maxAvailable);
    } else if (typeof lastMeasuredKeyboardHeight === "number" && lastMeasuredKeyboardHeight > 0) {
        targetDockHeight = Math.min(lastMeasuredKeyboardHeight, maxAvailable);
    } else {
        const proportional = Math.round(Math.min(264, Math.max(200, effectiveHeight * 0.38)));
        targetDockHeight = Math.min(proportional, maxAvailable);
    }

    host.style.setProperty("--emoji-picker-max-height", `${targetDockHeight}px`);
    if (emojiPickerOpenState) {
        host.style.setProperty("--emoji-picker-dock-height", `${targetDockHeight}px`);
    } else if (!isEmojiHandoffPending && typeof host.style.removeProperty === "function") {
        host.style.removeProperty("--emoji-picker-dock-height");
    }
}

function getComposerTextareaMaxHeight(input) {
    if (typeof window !== "undefined" && typeof window.getComputedStyle === "function") {
        try {
            const maxH = parseFloat(window.getComputedStyle(input).maxHeight);
            if (!Number.isNaN(maxH) && maxH > 0) return maxH;
        } catch (_) {}
    }
    return COMPOSER_TEXTAREA_MAX_HEIGHT;
}

function resizeComposerInput() {
    const input = document.getElementById("msg-input");
    if (!input || !input.style) return;
    if (!input.value) {
        input.style.height = "";
        input.style.overflowY = "hidden";
        return;
    }
    input.style.height = "auto";
    const maxHeight = getComposerTextareaMaxHeight(input);
    const scrollHeight = typeof input.scrollHeight === "number" ? input.scrollHeight : 0;
    if (scrollHeight > 0) {
        const nextHeight = Math.min(scrollHeight, maxHeight);
        input.style.height = `${nextHeight}px`;
        input.style.overflowY = scrollHeight > maxHeight ? "auto" : "hidden";
    } else {
        input.style.height = "";
        input.style.overflowY = "hidden";
    }
}

function syncComposerState() {
    const input = document.getElementById("msg-input");
    const sendBtn = document.getElementById("send-btn");
    const inputArea = (typeof document.querySelector === "function") ? document.querySelector(".input-area") : null;
    if (!input) return;

    const hasActiveChat = Boolean(currentFriend) && !input.disabled;
    const hasValidText = typeof input.value === "string" && input.value.trim().length > 0;
    const isEditSubmitting = Boolean(activeMessageEdit && activeMessageEdit.isSubmitting);

    if (sendBtn) {
        sendBtn.disabled = !hasActiveChat || !hasValidText || isComposerSending || isEditSubmitting;
    }

    if (inputArea && inputArea.classList && typeof inputArea.classList.toggle === "function") {
        const recordBar = document.getElementById("voice-record-bar");
        const previewTray = document.getElementById("voice-preview-tray");
        const voiceActive =
            (typeof voiceUploadState !== "undefined" && voiceUploadState !== "idle") ||
            Boolean(recordBar && recordBar.style && recordBar.style.display && recordBar.style.display !== "none") ||
            Boolean(previewTray && previewTray.style && previewTray.style.display && previewTray.style.display !== "none");
        inputArea.classList.toggle("is-typing", hasActiveChat && hasValidText && !voiceActive);
    }
}

function initComposerListeners() {
    if (isComposerListenersInitialized) return;
    const input = document.getElementById("msg-input");
    if (!input || typeof input.addEventListener !== "function") return;

    input.addEventListener("compositionstart", () => {
        isComposerComposing = true;
    });
    input.addEventListener("compositionend", () => {
        isComposerComposing = false;
        lastComposerCompositionEndAt = Date.now();
        saveComposerSelection();
    });
    const switchFromEmojiPickerToInput = () => {
        if (typeof window !== "undefined" && typeof window.isEmojiPickerOpen === "function" && window.isEmojiPickerOpen()) {
            if (isMobileEmojiDockLayout()) {
                beginEmojiToKeyboardHandoff(getCurrentEmojiDockHeight());
            }
            if (typeof window.closeEmojiPicker === "function") {
                window.closeEmojiPicker();
            }
        }
    };
    input.addEventListener("pointerdown", switchFromEmojiPickerToInput);
    input.addEventListener("focus", switchFromEmojiPickerToInput);
    ["keyup", "mouseup", "click", "select", "blur"].forEach((evt) => {
        input.addEventListener(evt, saveComposerSelection);
    });
    isComposerListenersInitialized = true;
}

function isConversationSearchOverlayOpen() {
    const overlay = document.getElementById("chat-search-overlay");
    return Boolean(overlay && overlay.style.display !== "none");
}

function openConversationSearchOverlay() {
    if (!currentFriend) {
        if (typeof showToast === "function") {
            showToast("Select a conversation to search", "normal");
        }
        return;
    }

    closeChatMenu();

    const overlay = document.getElementById("chat-search-overlay");
    if (!overlay) return;

    const messagesEl = document.getElementById("messages");
    if (messagesEl) {
        searchPreOpenScrollTop = messagesEl.scrollTop;
    }

    overlay.style.display = "flex";
    setConversationSearchEnabled(true);
    resetConversationSearchUI(true);

    const searchInput = document.getElementById("chat-search-input");
    if (searchInput) {
        window.setTimeout(() => {
            try {
                searchInput.focus({ preventScroll: true });
            } catch (_) {
                try {
                    searchInput.focus();
                } catch (_) {}
            }
        }, 50);
    }
}

function ensureViewportScrollReset() {
    if (typeof resetViewportScroll === "function") {
        resetViewportScroll();
    } else if (typeof window !== "undefined" && typeof window.resetViewportScroll === "function") {
        window.resetViewportScroll();
    } else {
        if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
            window.scrollTo(0, 0);
        }
        if (typeof document !== "undefined") {
            if (document.documentElement) document.documentElement.scrollTop = 0;
            if (document.body) document.body.scrollTop = 0;
        }
    }
}

function closeConversationSearchOverlay(selectedResult = false) {
    const overlay = document.getElementById("chat-search-overlay");
    if (!overlay) return;

    if (overlay.style.display === "none") return;

    // Explicitly blur any focused input to command the mobile soft keyboard to dismiss
    const searchInput = document.getElementById("chat-search-input");
    if (searchInput) {
        try {
            searchInput.blur();
        } catch (_) {}
    }
    if (document.activeElement && typeof document.activeElement.blur === "function") {
        try {
            document.activeElement.blur();
        } catch (_) {}
    }

    overlay.style.display = "none";
    resetConversationSearchUI(true);

    // Invalidate pending search responses
    activeConversationSearchRequestId += 1;

    // If not selecting a result, restore captured scroll position
    if (!selectedResult && typeof searchPreOpenScrollTop === "number") {
        const messagesEl = document.getElementById("messages");
        if (messagesEl) {
            beginProgrammaticScroll("restore-scroll", { targetScrollTop: searchPreOpenScrollTop });
            messagesEl.scrollTop = searchPreOpenScrollTop;
        }
    }
    searchPreOpenScrollTop = null;

    // Return focus sensibly to header action when dismissed without selection
    // NOTE: When selectedResult is true, DO NOT focus msg-input, as that summons/keeps the
    // soft keyboard open on mobile and displaces the viewport.
    if (!selectedResult) {
        const menuBtn = document.getElementById("btn-chat-menu");
        if (menuBtn) {
            try {
                menuBtn.focus({ preventScroll: true });
            } catch (_) {
                try {
                    menuBtn.focus();
                } catch (_) {}
            }
        }
    }

    ensureViewportScrollReset();
}

function closeChatMenu() {
    const dropdown = document.getElementById("chat-header-menu-dropdown");
    const menuBtn = document.getElementById("btn-chat-menu");
    if (dropdown) {
        dropdown.style.display = "none";
    }
    if (menuBtn) {
        menuBtn.setAttribute("aria-expanded", "false");
    }
}

function toggleChatMenu(event) {
    if (event) {
        event.stopPropagation();
    }
    const dropdown = document.getElementById("chat-header-menu-dropdown");
    const menuBtn = document.getElementById("btn-chat-menu");
    if (!dropdown) return;

    const isClosed = dropdown.style.display === "none" || dropdown.style.display === "";
    if (isClosed) {
        dropdown.style.display = "block";
        if (menuBtn) menuBtn.setAttribute("aria-expanded", "true");
    } else {
        dropdown.style.display = "none";
        if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
    }
}

function handleSearchInConversationClick(event) {
    if (event) {
        event.stopPropagation();
    }
    closeChatMenu();
    openConversationSearchOverlay();
}

document.addEventListener("click", (e) => {
    const wrap = e.target.closest(".chat-header-menu-wrap");
    if (!wrap) {
        closeChatMenu();
    }
    if (e.target && e.target.id === "chat-search-overlay") {
        closeConversationSearchOverlay(false);
    }
});

document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
        // 0. Fullscreen image lightbox (topmost modal layer)
        const lightboxModal = document.getElementById("image-lightbox-modal");
        if (lightboxModal && lightboxModal.style.display && lightboxModal.style.display !== "none") {
            closeImageLightbox();
            return;
        }

        // 1. Conversation search overlay (highest workspace priority)
        if (typeof isConversationSearchOverlayOpen === "function" && isConversationSearchOverlayOpen()) {
            closeConversationSearchOverlay(false);
            return;
        }

        // 2. Chat header dropdown menu
        const dropdown = document.getElementById("chat-header-menu-dropdown");
        if (dropdown && dropdown.style.display === "block") {
            closeChatMenu();
            return;
        }

        // 2b. Emoji picker
        if (typeof window !== "undefined" && typeof window.isEmojiPickerOpen === "function" && window.isEmojiPickerOpen()) {
            if (typeof window.closeEmojiPicker === "function") {
                window.closeEmojiPicker();
            }
            return;
        }

        // 3. Reaction picker (if open in DOM)
        const picker = document.querySelector(".reaction-picker");
        if (picker && document.body.contains(picker)) {
            closeReactionPicker();
            return;
        }

        // 4. Message floating action menu (if open in DOM)
        const actionMenu = document.querySelector(".message-action-menu");
        if (actionMenu && document.body.contains(actionMenu)) {
            closeMessageActionMenu();
            return;
        }

        // 5. Selected message state
        const selected = document.querySelector(".msg.selected");
        if (selected) {
            selectMessage(null);
            return;
        }
    }
});

if (typeof window !== "undefined" && window.visualViewport) {
    window.visualViewport.addEventListener("resize", () => {
        updateEmojiPickerBounds();
        preserveBottomPinOnViewportResize();
        if (!isEmojiHandoffPending) {
            ensureViewportScrollReset();
        } else if (window.scrollY !== 0 || window.scrollX !== 0) {
            ensureViewportScrollReset();
        }
    });
    window.visualViewport.addEventListener("scroll", () => {
        if (!isEmojiHandoffPending) {
            ensureViewportScrollReset();
        }
    });
}

const REACTION_EMOJIS = ["👍", "❤️", "😂", "😮", "😢", "😡", "🔥", "👏", "🎉", "💯"];

function closeReactionPicker() {
    const picker = document.querySelector(".reaction-picker");
    if (picker) picker.remove();
}

function openReactionPicker(messageEl) {
    closeReactionPicker();
    closeMessageActionMenu();

    const messageId = messageEl.dataset.messageId;
    if (!messageId) return;

    const picker = document.createElement("div");
    picker.className = "reaction-picker";

    REACTION_EMOJIS.forEach((emoji) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "reaction-picker-emoji";
        btn.textContent = emoji;
        btn.addEventListener("click", (e) => {
            e.stopPropagation();
            sendSocketPayload({
                type: "reaction_add",
                message_id: messageId,
                emoji: emoji,
            });
            closeReactionPicker();
        });
        picker.appendChild(btn);
    });

    // Position the picker near the message
    const msgRect = messageEl.getBoundingClientRect();
    const isMe = messageEl.classList.contains("me");
    picker.style.position = "fixed";
    picker.style.zIndex = "2100";

    // Temporarily add to DOM to measure
    picker.style.visibility = "hidden";
    document.body.appendChild(picker);
    const pickerRect = picker.getBoundingClientRect();
    picker.style.visibility = "";

    let left = isMe ? msgRect.right - pickerRect.width : msgRect.left;
    let top = msgRect.top - pickerRect.height - 6;
    if (top < 8) top = msgRect.bottom + 6;
    left = Math.max(8, Math.min(left, window.innerWidth - pickerRect.width - 8));

    picker.style.left = `${left}px`;
    picker.style.top = `${top}px`;
}

function renderMessageReactions(messageEl, reactions, options = {}) {
    if (!messageEl) return;

    const preserveScroll = Boolean(options && options.preserveScroll);
    const applyMutation = () => {
        let container = messageEl.querySelector(".msg-reactions");

        if (!reactions || reactions.length === 0) {
            if (container) container.remove();
            return;
        }

        if (!container) {
            container = document.createElement("div");
            container.className = "msg-reactions";
            messageEl.appendChild(container);
        }

        container.innerHTML = "";

        reactions.forEach((r) => {
            const chip = document.createElement("button");
            chip.type = "button";
            chip.className = "reaction-chip";

            const isActive = Array.isArray(r.usernames) && r.usernames.includes(currentUser);
            if (isActive) chip.classList.add("active");

            chip.textContent = `${r.emoji} ${r.count}`;
            chip.title = (r.usernames || []).join(", ");

            chip.addEventListener("click", (e) => {
                e.stopPropagation();
                if (isActive) {
                    sendSocketPayload({
                        type: "reaction_remove",
                        message_id: messageEl.dataset.messageId,
                        emoji: r.emoji,
                    });
                } else {
                    sendSocketPayload({
                        type: "reaction_add",
                        message_id: messageEl.dataset.messageId,
                        emoji: r.emoji,
                    });
                }
            });

            container.appendChild(chip);
        });
    };

    if (preserveScroll) {
        withPreservedReadingAnchor(applyMutation);
    } else {
        applyMutation();
    }
}

function updateMessageReactions(messageId, reactions) {
    if (!messageId) return;
    const safeId = String(messageId).replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeId) return;
    // Select all messages with this ID (handles potential duplicate optimistic UI nodes)
    const messageEls = document.querySelectorAll(`.msg[data-message-id="${safeId}"]`);
    if (messageEls.length === 0) {
        console.warn("Message element not found for reactions:", messageId);
        return;
    }
    messageEls.forEach((messageEl) => {
        renderMessageReactions(messageEl, reactions, { preserveScroll: true });
    });
}

function setConversationSearchEnabled(enabled) {
    if (!enabled && typeof closeConversationSearchOverlay === "function") {
        closeConversationSearchOverlay(true);
    }
    const searchInput = document.getElementById("chat-search-input");
    const clearButton = document.getElementById("chat-search-clear");
    if (searchInput) {
        searchInput.disabled = !enabled;
        if (!enabled) {
            searchInput.value = "";
        }
    }
    if (clearButton) {
        clearButton.disabled = !enabled;
    }
}

function resetConversationSearchUI(clearInput = true) {
    activeConversationSearchQuery = "";
    activeConversationSearchRequestId += 1;

    const resultsEl = document.getElementById("chat-search-results");
    if (resultsEl) {
        resultsEl.innerHTML = "";
        resultsEl.style.display = "none";
    }

    if (clearInput) {
        const searchInput = document.getElementById("chat-search-input");
        if (searchInput) {
            searchInput.value = "";
        }
    }
}

function createSearchResultMeta(message) {
    const senderLabel = message.sender === currentUser ? "You" : message.sender;
    const timeLabel = formatMessageTimestamp(message.timestamp);
    return timeLabel ? `${senderLabel} • ${timeLabel}` : senderLabel;
}

function jumpToMessageById(messageId) {
    if (!messageId) return;
    const safeId = String(messageId).replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeId) return;
    const target = document.querySelector(`.msg[data-message-id="${safeId}"]`);
    if (!target) {
        showToast("Message not available in this chat", "normal");
        return;
    }

    const useSmooth = !prefersReducedMotion();
    const box = document.getElementById("messages");
    if (box) {
        beginProgrammaticScroll("jump-target", { targetElement: target });
    }
    target.scrollIntoView({ behavior: useSmooth ? "smooth" : "auto", block: "center" });
    selectMessage(target);
    target.classList.add("search-match-flash");
    window.setTimeout(() => target.classList.remove("search-match-flash"), 1500);

    ensureViewportScrollReset();
    window.setTimeout(() => ensureViewportScrollReset(), 100);
    window.setTimeout(() => ensureViewportScrollReset(), 350);
}

function renderConversationSearchResults(results, query) {
    const resultsEl = document.getElementById("chat-search-results");
    if (!resultsEl) return;

    resultsEl.innerHTML = "";
    const normalizedQuery = (query || "").trim();
    if (!normalizedQuery) {
        resultsEl.style.display = "none";
        return;
    }

    resultsEl.style.display = "block";

    if (!Array.isArray(results) || results.length === 0) {
        const emptyState = document.createElement("div");
        emptyState.className = "chat-search-empty";
        emptyState.innerText = `No messages found for "${normalizedQuery}"`;
        resultsEl.appendChild(emptyState);
        return;
    }

    results.forEach((message) => {
        const itemButton = document.createElement("button");
        itemButton.type = "button";
        itemButton.className = "chat-search-result-item";
        itemButton.dataset.messageId = String(message.id || "");

        const meta = document.createElement("div");
        meta.className = "chat-search-result-meta";
        meta.innerText = createSearchResultMeta(message);

        const content = document.createElement("div");
        content.className = "chat-search-result-content";
        content.innerText = message.content || "";

        itemButton.appendChild(meta);
        itemButton.appendChild(content);
        itemButton.addEventListener("click", () => {
            const messageId = message.id;
            const searchInput = document.getElementById("chat-search-input");
            if (searchInput) {
                try {
                    searchInput.blur();
                } catch (_) {}
            }
            if (document.activeElement && typeof document.activeElement.blur === "function") {
                try {
                    document.activeElement.blur();
                } catch (_) {}
            }
            closeConversationSearchOverlay(true);
            ensureViewportScrollReset();

            window.requestAnimationFrame(() => {
                jumpToMessageById(messageId);
                ensureViewportScrollReset();
            });
        });

        resultsEl.appendChild(itemButton);
    });
}

async function searchConversationMessages(query) {
    if (!currentFriend) {
        resetConversationSearchUI(false);
        return;
    }

    const normalizedQuery = (query || "").trim();
    activeConversationSearchQuery = normalizedQuery;
    const requestId = ++activeConversationSearchRequestId;

    if (!normalizedQuery) {
        renderConversationSearchResults([], "");
        return;
    }

    try {
        const response = await fetch(
            `/chat/${encodeURIComponent(currentFriend)}/search?query=${encodeURIComponent(normalizedQuery)}`,
            {
                headers: {
                    "Authorization": `Bearer ${token}`,
                },
            }
        );

        if (requestId !== activeConversationSearchRequestId) return;

        if (!response.ok) {
            renderConversationSearchResults([], normalizedQuery);
            return;
        }

        const results = await response.json();
        renderConversationSearchResults(results, normalizedQuery);
    } catch (error) {
        if (requestId !== activeConversationSearchRequestId) return;
        showToast("Unable to search messages", "error");
    }
}

function handleConversationSearchInput(event) {
    const query = event.target ? event.target.value : "";
    searchConversationMessages(query);
}

function clearConversationSearch() {
    resetConversationSearchUI(true);
    const searchInput = document.getElementById("chat-search-input");
    if (searchInput) {
        searchInput.value = "";
        try {
            searchInput.focus();
        } catch (_) {}
    }
}

function startChat(friend, element) {
    //console.log("Friend Object Data:", friend);
    const listEl = document.getElementById("list-area");
    if (listEl) {
        savedListScrollTop = listEl.scrollTop;
    }
    closeChatMenu();
    clearEmojiHandoff();
    if (typeof window !== "undefined" && typeof window.closeEmojiPicker === "function") {
        window.closeEmojiPicker();
    }
    setEmojiPickerOpenState(false);
    if (typeof closeConversationSearchOverlay === "function") {
        closeConversationSearchOverlay(true);
    }

    isComposerSending = false;
    cancelMessageEdit(true);
    cancelReplyMode(true);
    resetConversationSearchUI(true);
    if (typeof navigateToSection === 'function') {
        navigateToSection('chats');
    } else {
        if (typeof AppState !== 'undefined') {
            AppState.currentSection = 'chats';
        }
        if (typeof currentSection !== 'undefined') {
            currentSection = 'chats';
        }
        if (typeof updateNavigationUI === 'function') {
            updateNavigationUI('chats');
        }
    }
    currentFriend = friend.username;
    friend.unread_count = 0;
    if (typeof updateSidebarUnread === "function") {
        updateSidebarUnread(friend.username, 0);
    }

    // UI Updates
    document.querySelectorAll(".item").forEach(el => el.classList.remove("active"));
    if (element) element.classList.add("active");

    document.getElementById("chat-title").innerText = friend.display_name || friend.username;
    if (typeof CallUI !== "undefined" && typeof CallUI.onChatSelected === "function") {
        CallUI.onChatSelected(friend);
    }
    const statusEl = document.getElementById("chat-status");

    // ✓ Using the exact 'is_online' property from your database/server
    if (friend.is_online) {
        statusEl.innerText = "Online";
        statusEl.className = "status online";
        statusEl.style.color = "#2ecc71"; // Green
    } else {
        statusEl.innerText = formatLastSeen(friend.last_seen);
        statusEl.className = "status offline";
        statusEl.style.color = "#888"; // Gray
    }
    statusEl.style.display = ""; // Reset display

    //document.getElementById("chat-status").innerText = formatLastSeen(friend.last_seen);

    // 🔐 CRITICAL: Wipe the "Welcome Screen" or old messages before loading new ones
    if (typeof document !== "undefined" && document.fullscreenElement) {
        if (document.exitFullscreen) {
            document.exitFullscreen().catch(() => {});
        } else if (document.webkitExitFullscreen) {
            document.webkitExitFullscreen();
        }
    }
    const messagesBox = document.getElementById("messages");
    if (messagesBox) {
        messagesBox.innerHTML = "";
        delete messagesBox.dataset.lastDateKey;
    }

    const msgInput = document.getElementById("msg-input");
    if (msgInput) msgInput.disabled = false;
    syncComposerState();
    resizeComposerInput();
    setConversationSearchEnabled(true);

    beginMessageHistoryHydration(currentFriend, "initial");
    connectWebSocket();
    sendSocketPayload({ type: "join", room: currentFriend });

    //console.log("💥 [STEP 3] Received typing signal from:", data.sender);



    // Mobile Logic
    if (window.innerWidth <= 768) {
        document.body.classList.add("view-chat");
        document.body.classList.remove("view-list");
    }
}

function showTyping(sender) {
    if (sender === currentUser) return;

    const indicator = document.getElementById("typing-indicator");
    const statusEl = document.getElementById("chat-status");

    if (indicator) {
        indicator.innerText = `${sender} is typing...`;
        indicator.style.display = "block";
        if (statusEl) statusEl.style.display = "none";

        // Clear old timer if exists
        if (window.typingTimeout) clearTimeout(window.typingTimeout);

        // Hide after 3 seconds of silence
        window.typingTimeout = setTimeout(() => {
            indicator.style.display = "none";
            if (statusEl) statusEl.style.display = "";
        }, 3000); // 3000ms
    } else {
        console.error("✘ [STEP 3 FAILED] Could not find #typing-indicator div in HTML");
    }
}

function handleInput() {
    saveComposerSelection();
    resizeComposerInput();
    syncComposerState();

    // 2. ✓ SEND TYPING SIGNAL
    // Only send if we have a friend selected and socket is open
    if (currentFriend) {
        console.log("📝 [STEP 1] Sending typing signal to:", currentFriend);

        sendSocketPayload({
            type: "typing",
            room: currentFriend // Tells server who to notify
        });
    } else if (ws) {
        console.warn("⚠️ [STEP 1 FAILED] Cannot send. Friend selected:", currentFriend, "WS State:", ws.readyState);
    }
}
function send() {
    const input = document.getElementById("msg-input");
    if (!input || !currentFriend || input.disabled) return;

    if (activeMessageEdit) {
        if (activeMessageEdit.isSubmitting) return;
        const updatedText = input.value.trim();
        if (!updatedText) {
            showToast("Message text cannot be empty", "normal");
            syncComposerState();
            return;
        }

        activeMessageEdit.isSubmitting = true;
        syncComposerState();
        const sent = sendSocketPayload({
            type: "message_edit",
            room: currentFriend,
            message_id: activeMessageEdit.messageId,
            text: updatedText,
        });
        if (!sent) {
            activeMessageEdit.isSubmitting = false;
            syncComposerState();
            showToast("Reconnecting chat...", "normal");
            return;
        }
        if (editSubmitResetTimer) clearTimeout(editSubmitResetTimer);
        const submittedMessageId = activeMessageEdit.messageId;
        editSubmitResetTimer = setTimeout(() => {
            if (activeMessageEdit && String(activeMessageEdit.messageId) === String(submittedMessageId)) {
                activeMessageEdit.isSubmitting = false;
                syncComposerState();
            }
        }, 5000);
        return;
    }

    if (isComposerSending) return;
    if (!input.value || input.value.trim() === "") {
        syncComposerState();
        return;
    }
    const payload = { type: "chat", room: currentFriend, text: input.value };
    if (activeReplyTarget) {
        payload.reply_to_message_id = activeReplyTarget.messageId;
    }

    isComposerSending = true;
    syncComposerState();
    try {
        const sent = sendSocketPayload(payload);
        if (!sent) {
            showToast("Reconnecting chat...", "normal");
            return;
        }
        input.value = "";
        savedComposerSelection = { start: 0, end: 0 };
        cancelReplyMode(true);
        onExplicitMessageSendAccepted();
    } finally {
        isComposerSending = false;
        resizeComposerInput();
        syncComposerState();
    }
}

function updateComposerForEditMode() {
    const input = document.getElementById("msg-input");
    const sendBtn = document.getElementById("send-btn");
    const banner = document.getElementById("edit-mode-banner");

    if (!input || !sendBtn || !banner) return;

    if (activeMessageEdit) {
        banner.style.display = "flex";
        sendBtn.innerText = "✔";
        sendBtn.title = "Save edit";
        sendBtn.setAttribute("aria-label", "Save edit");
        input.placeholder = "Edit message...";
    } else {
        banner.style.display = "none";
        sendBtn.innerHTML = "&#10148;";
        sendBtn.title = "Send message";
        sendBtn.setAttribute("aria-label", "Send message");
        input.placeholder = "Message...";
    }
}

function isMessageDeleted(messageEl) {
    if (!messageEl) return false;
    return messageEl.dataset.isDeleted === "true" || Boolean(messageEl.dataset.deletedAt);
}

function canEditMessage(messageEl) {
    if (!messageEl || !messageEl.classList.contains("me") || isMessageDeleted(messageEl)) return false;
    if (messageEl.dataset.voiceUrl || messageEl.dataset.fileUrl || messageEl.dataset.videoUrl || messageEl.dataset.imageUrl || messageEl.dataset.mediaType === "voice" || messageEl.dataset.mediaType === "file") {
        return false;
    }
    const messageText = (messageEl.dataset.text || "").trim();
    return Boolean(messageText);
}

function canDeleteMessage(messageEl) {
    if (!messageEl || !messageEl.classList.contains("me")) return false;
    return !isMessageDeleted(messageEl);
}

function applyDeletedState(messageEl, deletedAt) {
    if (!messageEl) return;

    const deletedText = "This message was deleted";
    messageEl.dataset.isDeleted = "true";
    messageEl.dataset.deletedAt = deletedAt || messageEl.dataset.deletedAt || "";
    messageEl.dataset.text = deletedText;

    const imageEl = messageEl.querySelector("img");
    if (imageEl) imageEl.remove();

    const imageFallbackEl = messageEl.querySelector(".msg-image-fallback");
    if (imageFallbackEl) imageFallbackEl.remove();

    const videoEl = messageEl.querySelector("video");
    if (videoEl) videoEl.remove();

    const voiceEl = messageEl.querySelector(".msg-voice-card");
    if (voiceEl) {
        const audio = voiceEl.querySelector("audio");
        if (audio) { audio.pause(); audio.src = ""; }
        voiceEl.remove();
    }

    const fileEl = messageEl.querySelector(".msg-file-card");
    if (fileEl) fileEl.remove();

    const ytCard = messageEl.querySelector(".msg-youtube-card");
    if (ytCard) {
        if (typeof document !== "undefined" && (document.fullscreenElement === ytCard || document.webkitFullscreenElement === ytCard)) {
            if (document.exitFullscreen) {
                document.exitFullscreen().catch(() => {});
            } else if (document.webkitExitFullscreen) {
                document.webkitExitFullscreen();
            }
        }
        const iframe = ytCard.querySelector("iframe");
        if (iframe) iframe.src = "";
        ytCard.remove();
    }

    const editedEl = messageEl.querySelector(".msg-edited");
    if (editedEl) editedEl.remove();

    let textEl = messageEl.querySelector(".msg-text");
    if (!textEl) {
        textEl = document.createElement("span");
        textEl.className = "msg-text";
        const timeEl = messageEl.querySelector(".msg-time");
        if (timeEl) {
            messageEl.insertBefore(textEl, timeEl);
        } else {
            messageEl.appendChild(textEl);
        }
    }
    textEl.textContent = deletedText;
}

function updateDeletedMessage(messageId, deletedText, deletedAt) {
    if (!messageId) return;

    const messageEl = document.querySelector(`.msg[data-message-id="${messageId}"]`);
    if (!messageEl) return;

    withPreservedReadingAnchor(() => {
        applyDeletedState(messageEl, deletedAt);
    });
    if (activeMessageEdit && String(activeMessageEdit.messageId) === String(messageId)) {
        cancelMessageEdit(true);
    }
}

function enterMessageEditMode(messageEl) {
    if (!canEditMessage(messageEl)) {
        showToast("Only your text messages can be edited", "normal");
        return;
    }

    cancelReplyMode(true);

    const input = document.getElementById("msg-input");
    const messageText = messageEl.dataset.text || "";
    const messageId = messageEl.dataset.messageId;
    if (!input || !messageId) return;

    if (editSubmitResetTimer) {
        clearTimeout(editSubmitResetTimer);
        editSubmitResetTimer = null;
    }
    const preEditDraft = activeMessageEdit
        ? (activeMessageEdit.preEditDraft || "")
        : (typeof input.value === "string" ? input.value : "");

    activeMessageEdit = {
        messageId,
        originalText: messageText,
        preEditDraft,
        isSubmitting: false,
    };

    input.value = messageText;
    updateComposerForEditMode();
    resizeComposerInput();
    syncComposerState();
    if (typeof input.focus === "function") input.focus();
    if (typeof input.setSelectionRange === "function") {
        input.setSelectionRange(input.value.length, input.value.length);
    }
    saveComposerSelection();
}

function cancelMessageEdit(silent = false) {
    if (!activeMessageEdit) return;

    const restoredDraft = activeMessageEdit.preEditDraft || "";
    if (editSubmitResetTimer) {
        clearTimeout(editSubmitResetTimer);
        editSubmitResetTimer = null;
    }
    activeMessageEdit = null;
    updateComposerForEditMode();

    const input = document.getElementById("msg-input");
    if (input) {
        input.value = restoredDraft;
        savedComposerSelection = { start: restoredDraft.length, end: restoredDraft.length };
        if (typeof input.setSelectionRange === "function") {
            try {
                input.setSelectionRange(restoredDraft.length, restoredDraft.length);
            } catch (_) {}
        }
    }
    resizeComposerInput();
    syncComposerState();

    if (!silent) {
        showToast("Edit canceled", "normal");
    }
}

function enterReplyMode(messageEl) {
    if (!messageEl) return;
    const messageId = messageEl.dataset.messageId;
    if (!messageId) return;

    cancelMessageEdit(true);

    const isDeleted = isMessageDeleted(messageEl);
    const senderName = messageEl.querySelector(".sender-name");
    const sender = messageEl.classList.contains("me") ? "You" : (senderName ? senderName.textContent : "");
    let mediaPlaceholder = "";
    if (messageEl.dataset.voiceUrl || messageEl.dataset.mediaType === "voice") {
        mediaPlaceholder = "🎙️ Voice message";
    } else if (messageEl.dataset.fileUrl || messageEl.dataset.mediaType === "file") {
        mediaPlaceholder = `📎 ${messageEl.dataset.fileName || "File"}`;
    } else if (messageEl.dataset.videoUrl) {
        mediaPlaceholder = "🎥 Video";
    } else if (messageEl.dataset.imageUrl) {
        const urlLower = messageEl.dataset.imageUrl.toLowerCase();
        mediaPlaceholder = (urlLower.endsWith(".mp4") || urlLower.endsWith(".webm")) ? "🎥 Video" : "📷 Photo";
    }
    let content = isDeleted ? "This message was deleted" : (messageEl.dataset.text || mediaPlaceholder);
    if (!isDeleted && (messageEl.dataset.voiceUrl || messageEl.dataset.mediaType === "voice")) {
        content = mediaPlaceholder;
    } else if (!isDeleted && (messageEl.dataset.fileUrl || messageEl.dataset.mediaType === "file")) {
        content = mediaPlaceholder;
    }

    activeReplyTarget = {
        messageId,
        sender,
        content,
    };

    updateComposerForReplyMode();
    const input = document.getElementById("msg-input");
    if (input) input.focus();
}

function cancelReplyMode(silent = false) {
    if (!activeReplyTarget) return;
    activeReplyTarget = null;
    updateComposerForReplyMode();
}

function updateComposerForReplyMode() {
    const banner = document.getElementById("reply-mode-banner");
    if (!banner) return;

    if (activeReplyTarget) {
        const senderEl = banner.querySelector(".reply-banner-sender");
        const contentEl = banner.querySelector(".reply-banner-content");
        if (senderEl) senderEl.textContent = activeReplyTarget.sender;
        if (contentEl) contentEl.textContent = activeReplyTarget.content;
        banner.style.display = "flex";
    } else {
        banner.style.display = "none";
    }
}

function applyEditedIndicator(messageEl, editedAt) {
    if (!messageEl) return;

    const normalizedEditedAt = editedAt || "";
    messageEl.dataset.editedAt = normalizedEditedAt;

    let editedEl = messageEl.querySelector(".msg-edited");
    if (!normalizedEditedAt) {
        if (editedEl) editedEl.remove();
        return;
    }

    if (!editedEl) {
        editedEl = document.createElement("span");
        editedEl.className = "msg-edited";
        editedEl.textContent = "(edited)";
        const timeEl = messageEl.querySelector(".msg-time");
        if (timeEl) {
            messageEl.insertBefore(editedEl, timeEl);
        } else {
            messageEl.appendChild(editedEl);
        }
    }
}

function applyMessageText(messageEl, text) {
    if (!messageEl) return;
    const normalizedText = text || "";
    messageEl.dataset.text = normalizedText;

    let textEl = messageEl.querySelector(".msg-text");
    if (!normalizedText) {
        if (textEl) textEl.remove();
        const existingCard = messageEl.querySelector(".msg-youtube-card");
        if (existingCard) {
            const iframe = existingCard.querySelector("iframe");
            if (iframe) iframe.src = "";
            existingCard.remove();
        }
        return;
    }

    if (!textEl) {
        textEl = document.createElement("span");
        textEl.className = "msg-text";
        const imageEl = messageEl.querySelector("img") || messageEl.querySelector(".msg-image-fallback");
        const editedEl = messageEl.querySelector(".msg-edited");
        const timeEl = messageEl.querySelector(".msg-time");
        if (imageEl) {
            imageEl.insertAdjacentElement("afterend", textEl);
        } else if (editedEl) {
            messageEl.insertBefore(textEl, editedEl);
        } else if (timeEl) {
            messageEl.insertBefore(textEl, timeEl);
        } else {
            messageEl.appendChild(textEl);
        }
    }

    textEl.textContent = normalizedText;

    const existingCard = messageEl.querySelector(".msg-youtube-card");
    const nextYtData = (typeof parseYouTubeVideo === "function") ? parseYouTubeVideo(normalizedText) : null;

    if (nextYtData) {
        if (existingCard) {
            if (existingCard.dataset.videoId !== nextYtData.videoId || existingCard.dataset.isShort !== String(nextYtData.isShort)) {
                if (typeof document !== "undefined" && (document.fullscreenElement === existingCard || document.webkitFullscreenElement === existingCard)) {
                    if (document.exitFullscreen) {
                        document.exitFullscreen().catch(() => {});
                    } else if (document.webkitExitFullscreen) {
                        document.webkitExitFullscreen();
                    }
                }
                const newCard = renderYouTubePreviewCard(nextYtData);
                if (newCard) {
                    const iframe = existingCard.querySelector("iframe");
                    if (iframe) iframe.src = "";
                    existingCard.replaceWith(newCard);
                }
            }
        } else {
            const newCard = renderYouTubePreviewCard(nextYtData);
            if (newCard) {
                const editedEl = messageEl.querySelector(".msg-edited");
                const timeEl = messageEl.querySelector(".msg-time");
                const triggerEl = messageEl.querySelector(".msg-menu-trigger");
                const ref = editedEl || timeEl || triggerEl;
                if (ref) {
                    messageEl.insertBefore(newCard, ref);
                } else {
                    messageEl.appendChild(newCard);
                }
            }
        }
    } else if (existingCard) {
        if (typeof document !== "undefined" && (document.fullscreenElement === existingCard || document.webkitFullscreenElement === existingCard)) {
            if (document.exitFullscreen) {
                document.exitFullscreen().catch(() => {});
            } else if (document.webkitExitFullscreen) {
                document.webkitExitFullscreen();
            }
        }
        const iframe = existingCard.querySelector("iframe");
        if (iframe) iframe.src = "";
        existingCard.remove();
    }
}

function updateMessageContent(messageId, text, editedAt) {
    if (!messageId) return;

    const messageEl = document.querySelector(`.msg[data-message-id="${messageId}"]`);
    if (!messageEl) {
        if (!window.pendingMessageEdits) {
            window.pendingMessageEdits = {};
        }
        window.pendingMessageEdits[String(messageId)] = { text, editedAt };
        return;
    }

    withPreservedReadingAnchor(() => {
        applyMessageText(messageEl, text);
        applyEditedIndicator(messageEl, editedAt);
    });

    if (activeMessageEdit && String(activeMessageEdit.messageId) === String(messageId)) {
        if (editSubmitResetTimer) {
            clearTimeout(editSubmitResetTimer);
            editSubmitResetTimer = null;
        }
        activeMessageEdit = null;
        updateComposerForEditMode();
        const input = document.getElementById("msg-input");
        if (input) input.value = "";
        savedComposerSelection = { start: 0, end: 0 };
        resizeComposerInput();
        syncComposerState();
        showToast("Message updated", "normal");
    }
}

function closeMessageActionMenu() {
    const menu = document.querySelector(".message-action-menu");
    if (menu) menu.remove();
    document.querySelectorAll(".msg-menu-trigger").forEach((trigger) => {
        trigger.setAttribute("aria-expanded", "false");
    });
}

function openMessageActionMenu(messageEl, triggerEl) {
    closeMessageActionMenu();
    const canEdit = canEditMessage(messageEl);
    const canDelete = canDeleteMessage(messageEl);

    const menu = document.createElement("div");
    menu.className = "message-action-menu";
    menu.innerHTML = `
        <button type="button" class="message-action-item" data-action="copy">Copy Message</button>
        <button type="button" class="message-action-item" data-action="reply">Reply</button>
        <button type="button" class="message-action-item" data-action="react">React</button>
        <button type="button" class="message-action-item${canEdit ? "" : " disabled"}" data-action="edit"${canEdit ? "" : " disabled"}>Edit</button>
        <button type="button" class="message-action-item${canDelete ? "" : " disabled"}" data-action="delete"${canDelete ? "" : " disabled"}>Delete</button>
        <button type="button" class="message-action-item close" data-action="close">Close</button>
    `;

    const messageRect = messageEl.getBoundingClientRect();
    const triggerRect = triggerEl.getBoundingClientRect();
    const menuWidth = 180;
    const menuHeight = 220;
    const left = Math.min(window.innerWidth - menuWidth - 12, triggerRect.right - 18);
    const top = Math.min(window.innerHeight - menuHeight - 12, messageRect.top + 8);

    menu.style.position = "fixed";
    menu.style.left = `${Math.max(12, left)}px`;
    menu.style.top = `${Math.max(12, top)}px`;
    menu.style.zIndex = "2000";

    menu.addEventListener("click", (event) => {
        const button = event.target.closest(".message-action-item");
        if (!button) return;

        const action = button.dataset.action;
        const selectedText = messageEl.dataset.text || "";

        if (action === "copy") {
            const copyValue = selectedText || (messageEl.dataset.imageUrl || "");
            if (copyValue && navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(copyValue).catch(() => {
                    showToast("Copy unavailable", "normal");
                });
            } else {
                showToast("Copy unavailable", "normal");
            }
        } else if (action === "reply") {
            closeMessageActionMenu();
            enterReplyMode(messageEl);
            return;
        } else if (action === "edit") {
            if (!canEditMessage(messageEl)) {
                showToast("Only your text messages can be edited", "normal");
                closeMessageActionMenu();
                return;
            }
            closeMessageActionMenu();
            enterMessageEditMode(messageEl);
            return;
        } else if (action === "delete") {
            if (!canDeleteMessage(messageEl)) {
                showToast("Only your messages can be deleted", "normal");
                closeMessageActionMenu();
                return;
            }

            closeMessageActionMenu();
            const sent = sendSocketPayload({
                type: "message_delete",
                room: currentFriend,
                message_id: messageEl.dataset.messageId,
            });
            if (!sent) {
                showToast("Reconnecting chat...", "normal");
            }
            return;
        } else if (action === "close") {
            closeMessageActionMenu();
            return;
        } else if (action === "react") {
            event.stopPropagation();
            openReactionPicker(messageEl);
            return;
        }

        closeMessageActionMenu();
    });

    document.body.appendChild(menu);
    triggerEl.setAttribute("aria-expanded", "true");
}

function selectMessage(messageEl) {
    const allMessages = document.querySelectorAll(".msg");
    allMessages.forEach((msg) => {
        const isSelected = msg === messageEl;
        msg.classList.toggle("selected", isSelected);
        const time = msg.querySelector(".msg-time");
        const trigger = msg.querySelector(".msg-menu-trigger");
        if (time) time.style.display = isSelected ? "block" : "none";
        if (trigger) trigger.style.display = isSelected ? "inline-flex" : "none";
    });

    if (!messageEl) {
        closeMessageActionMenu();
        return;
    }

    closeMessageActionMenu();
}

function normalizeMessageStatus(status, isRead) {
    if (status === "read") return "read";
    if (status === "delivered") return "delivered";
    if (isRead) return "read";
    return "sent";
}

function getMessageTickLabel(status) {
    if (status === "read" || status === "delivered") return "✓✓";
    return "✓";
}

function applyMessageStatus(messageEl, status, readAt) {
    if (!messageEl) return;

    const nextStatus = normalizeMessageStatus(status, false);
    messageEl.dataset.status = nextStatus;
    if (readAt) {
        messageEl.dataset.readAt = readAt;
    }

    const statusEl = messageEl.querySelector(".msg-status");
    if (!statusEl) return;

    statusEl.textContent = getMessageTickLabel(nextStatus);
    statusEl.classList.remove("sent", "delivered", "read");
    statusEl.classList.add(nextStatus);
}

function updateMessageStatus(messageId, status, readAt) {
    if (!messageId) return;
    const messageEl = document.querySelector(`.msg[data-message-id="${messageId}"]`);
    if (messageEl) {
        applyMessageStatus(messageEl, status, readAt);
        return;
    }

    if (!window.pendingMessageStatuses) {
        window.pendingMessageStatuses = {};
    }
    window.pendingMessageStatuses[String(messageId)] = { status, readAt };
}

function updateMessagesRead(messageIds, readAt) {
    if (!Array.isArray(messageIds)) return;
    messageIds.forEach((messageId) => {
        updateMessageStatus(messageId, "read", readAt);
    });
}

function buildReplyPreviewElement(replyTo) {
    if (!replyTo) return null;
    const rawSender = replyTo.sender || "Unknown";
    const displayName = replyTo.sender_display_name || rawSender;
    const sender = rawSender === currentUser ? "You" : displayName;
    const content = replyTo.content || "📷 Photo";
    const replyId = replyTo.id ? String(replyTo.id) : "";

    const previewDiv = document.createElement("div");
    previewDiv.className = "msg-reply-preview";
    if (replyId) {
        previewDiv.dataset.replyId = replyId;
    }

    const senderSpan = document.createElement("span");
    senderSpan.className = "msg-reply-sender";
    senderSpan.textContent = sender;

    const contentSpan = document.createElement("span");
    contentSpan.className = "msg-reply-content";
    contentSpan.textContent = content;

    previewDiv.appendChild(senderSpan);
    previewDiv.appendChild(contentSpan);
    return previewDiv;
}

const LIGHTBOX_MIN_SCALE = 1;
const LIGHTBOX_MAX_SCALE = 4;

const lightboxZoomState = {
    scale: LIGHTBOX_MIN_SCALE,
    translateX: 0,
    translateY: 0,
    boundModal: null,
    isDragging: false,
    dragStartX: 0,
    dragStartY: 0,
    dragOriginX: 0,
    dragOriginY: 0,
    dragMoved: false,
    suppressNextBackdropClick: false,
    activeTouchMode: "none", // "none" | "pan" | "pinch"
    pinchStartDist: 0,
    pinchStartScale: LIGHTBOX_MIN_SCALE,
    pinchStartTx: 0,
    pinchStartTy: 0,
    pinchStartPx: 0,
    pinchStartPy: 0,
};

function clampLightboxScale(scale) {
    if (typeof scale !== "number" || isNaN(scale)) return LIGHTBOX_MIN_SCALE;
    return Math.max(LIGHTBOX_MIN_SCALE, Math.min(LIGHTBOX_MAX_SCALE, scale));
}

function clampLightboxPan(tx, ty, scale, img, modal) {
    if (!scale || scale <= LIGHTBOX_MIN_SCALE) {
        return { x: 0, y: 0 };
    }
    const baseW = img ? (img.clientWidth || img.offsetWidth || 0) : 0;
    const baseH = img ? (img.clientHeight || img.offsetHeight || 0) : 0;
    const winW = typeof window !== "undefined" ? (window.innerWidth || 0) : 0;
    const winH = typeof window !== "undefined" ? (window.innerHeight || 0) : 0;
    const vw = modal ? (modal.clientWidth || winW) : winW;
    const vh = modal ? (modal.clientHeight || winH) : winH;
    if (!baseW || !baseH || !vw || !vh) {
        return { x: 0, y: 0 };
    }
    const maxTx = Math.max(0, (baseW * scale - vw) / 2);
    const maxTy = Math.max(0, (baseH * scale - vh) / 2);
    return {
        x: Math.max(-maxTx, Math.min(maxTx, tx)),
        y: Math.max(-maxTy, Math.min(maxTy, ty)),
    };
}

function applyLightboxTransform() {
    const img = document.getElementById("lightbox-img");
    if (!img) return;
    if (lightboxZoomState.scale <= LIGHTBOX_MIN_SCALE) {
        lightboxZoomState.scale = LIGHTBOX_MIN_SCALE;
        lightboxZoomState.translateX = 0;
        lightboxZoomState.translateY = 0;
        img.style.transform = "translate3d(0px, 0px, 0) scale(1)";
        img.classList.remove("is-zoomed");
        img.classList.remove("is-dragging");
        return;
    }
    const tx = Math.round(lightboxZoomState.translateX * 100) / 100;
    const ty = Math.round(lightboxZoomState.translateY * 100) / 100;
    const sc = Math.round(lightboxZoomState.scale * 1000) / 1000;
    img.style.transform = `translate3d(${tx}px, ${ty}px, 0) scale(${sc})`;
    img.classList.add("is-zoomed");
    if (lightboxZoomState.isDragging) {
        img.classList.add("is-dragging");
    } else {
        img.classList.remove("is-dragging");
    }
}

function getLightboxImageRestCenter(img) {
    if (!img || typeof img.getBoundingClientRect !== "function") {
        return { x: 0, y: 0 };
    }
    const rect = img.getBoundingClientRect();
    return {
        x: rect.left + rect.width / 2 - lightboxZoomState.translateX,
        y: rect.top + rect.height / 2 - lightboxZoomState.translateY,
    };
}

function setLightboxZoomAtPoint(targetScale, clientX, clientY) {
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    if (!modal || !img) return;

    const prevScale = lightboxZoomState.scale;
    const nextScale = clampLightboxScale(targetScale);
    if (nextScale <= LIGHTBOX_MIN_SCALE) {
        lightboxZoomState.scale = LIGHTBOX_MIN_SCALE;
        lightboxZoomState.translateX = 0;
        lightboxZoomState.translateY = 0;
        applyLightboxTransform();
        return;
    }

    const restCenter = getLightboxImageRestCenter(img);
    const px = (typeof clientX === "number" ? clientX : restCenter.x) - restCenter.x;
    const py = (typeof clientY === "number" ? clientY : restCenter.y) - restCenter.y;
    const localX = (px - lightboxZoomState.translateX) / prevScale;
    const localY = (py - lightboxZoomState.translateY) / prevScale;
    const rawTx = px - localX * nextScale;
    const rawTy = py - localY * nextScale;
    const clamped = clampLightboxPan(rawTx, rawTy, nextScale, img, modal);

    lightboxZoomState.scale = nextScale;
    lightboxZoomState.translateX = clamped.x;
    lightboxZoomState.translateY = clamped.y;
    applyLightboxTransform();
}

function suppressBackdropClickBriefly() {
    lightboxZoomState.suppressNextBackdropClick = true;
    if (typeof setTimeout === "function") {
        setTimeout(() => {
            lightboxZoomState.suppressNextBackdropClick = false;
        }, 0);
    }
}

function endLightboxMouseDrag() {
    if (!lightboxZoomState.isDragging) return;
    lightboxZoomState.isDragging = false;
    if (lightboxZoomState.dragMoved) {
        suppressBackdropClickBriefly();
    }
    lightboxZoomState.dragMoved = false;
    if (typeof window !== "undefined") {
        window.removeEventListener("mousemove", handleLightboxMouseMove);
        window.removeEventListener("mouseup", endLightboxMouseDrag);
        window.removeEventListener("blur", endLightboxMouseDrag);
    }
    applyLightboxTransform();
}

function resetLightboxZoom() {
    endLightboxMouseDrag();
    lightboxZoomState.scale = LIGHTBOX_MIN_SCALE;
    lightboxZoomState.translateX = 0;
    lightboxZoomState.translateY = 0;
    lightboxZoomState.activeTouchMode = "none";
    lightboxZoomState.pinchStartDist = 0;
    lightboxZoomState.dragMoved = false;
    lightboxZoomState.suppressNextBackdropClick = false;
    applyLightboxTransform();
}

function isLightboxCloseTarget(target) {
    return Boolean(
        target && (
            target.id === "lightbox-close-btn" ||
            (typeof target.closest === "function" && target.closest("#lightbox-close-btn"))
        )
    );
}

function handleLightboxWheel(event) {
    const modal = document.getElementById("image-lightbox-modal");
    if (!modal || modal.style.display === "none" || !modal.style.display) return;
    event.preventDefault();
    const rawDelta = event.deltaMode === 1 ? event.deltaY * 16 : event.deltaY;
    const clampedDelta = Math.max(-120, Math.min(120, rawDelta || 0));
    const factor = Math.exp(-clampedDelta * 0.0022);
    setLightboxZoomAtPoint(lightboxZoomState.scale * factor, event.clientX, event.clientY);
}

function handleLightboxMouseDown(event) {
    if (!event || event.button !== 0 || isLightboxCloseTarget(event.target)) return;
    if (lightboxZoomState.scale <= LIGHTBOX_MIN_SCALE) return;
    const img = document.getElementById("lightbox-img");
    if (!img) return;
    event.preventDefault();
    lightboxZoomState.isDragging = true;
    lightboxZoomState.dragStartX = event.clientX;
    lightboxZoomState.dragStartY = event.clientY;
    lightboxZoomState.dragOriginX = lightboxZoomState.translateX;
    lightboxZoomState.dragOriginY = lightboxZoomState.translateY;
    lightboxZoomState.dragMoved = false;
    if (typeof window !== "undefined") {
        window.addEventListener("mousemove", handleLightboxMouseMove);
        window.addEventListener("mouseup", endLightboxMouseDrag);
        window.addEventListener("blur", endLightboxMouseDrag);
    }
    applyLightboxTransform();
}

function handleLightboxMouseMove(event) {
    if (!lightboxZoomState.isDragging) return;
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    const dx = event.clientX - lightboxZoomState.dragStartX;
    const dy = event.clientY - lightboxZoomState.dragStartY;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
        lightboxZoomState.dragMoved = true;
    }
    const clamped = clampLightboxPan(
        lightboxZoomState.dragOriginX + dx,
        lightboxZoomState.dragOriginY + dy,
        lightboxZoomState.scale,
        img,
        modal
    );
    lightboxZoomState.translateX = clamped.x;
    lightboxZoomState.translateY = clamped.y;
    applyLightboxTransform();
}

function getTouchDistance(t1, t2) {
    const dx = t2.clientX - t1.clientX;
    const dy = t2.clientY - t1.clientY;
    return Math.hypot(dx, dy);
}

function handleLightboxTouchStart(event) {
    if (!event || !event.touches || isLightboxCloseTarget(event.target)) return;
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    if (!modal || !img || modal.style.display === "none") return;

    if (event.touches.length === 2) {
        event.preventDefault();
        const t1 = event.touches[0];
        const t2 = event.touches[1];
        const dist = getTouchDistance(t1, t2);
        const midX = (t1.clientX + t2.clientX) / 2;
        const midY = (t1.clientY + t2.clientY) / 2;
        const restCenter = getLightboxImageRestCenter(img);

        lightboxZoomState.activeTouchMode = "pinch";
        lightboxZoomState.pinchStartDist = dist > 0 ? dist : 1;
        lightboxZoomState.pinchStartScale = lightboxZoomState.scale;
        lightboxZoomState.pinchStartTx = lightboxZoomState.translateX;
        lightboxZoomState.pinchStartTy = lightboxZoomState.translateY;
        lightboxZoomState.pinchStartPx = midX - restCenter.x;
        lightboxZoomState.pinchStartPy = midY - restCenter.y;
        lightboxZoomState.dragMoved = true;
        return;
    }

    if (event.touches.length === 1 && lightboxZoomState.scale > LIGHTBOX_MIN_SCALE) {
        lightboxZoomState.activeTouchMode = "pan";
        lightboxZoomState.dragStartX = event.touches[0].clientX;
        lightboxZoomState.dragStartY = event.touches[0].clientY;
        lightboxZoomState.dragOriginX = lightboxZoomState.translateX;
        lightboxZoomState.dragOriginY = lightboxZoomState.translateY;
        lightboxZoomState.dragMoved = false;
    } else {
        lightboxZoomState.activeTouchMode = "none";
    }
}

function handleLightboxTouchMove(event) {
    if (!event || !event.touches) return;
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    if (!modal || !img || modal.style.display === "none") return;

    if (event.touches.length === 2) {
        event.preventDefault();
        const t1 = event.touches[0];
        const t2 = event.touches[1];
        const dist = getTouchDistance(t1, t2);
        const midX = (t1.clientX + t2.clientX) / 2;
        const midY = (t1.clientY + t2.clientY) / 2;
        const restCenter = getLightboxImageRestCenter(img);

        if (lightboxZoomState.activeTouchMode !== "pinch") {
            lightboxZoomState.activeTouchMode = "pinch";
            lightboxZoomState.pinchStartDist = dist > 0 ? dist : 1;
            lightboxZoomState.pinchStartScale = lightboxZoomState.scale;
            lightboxZoomState.pinchStartTx = lightboxZoomState.translateX;
            lightboxZoomState.pinchStartTy = lightboxZoomState.translateY;
            lightboxZoomState.pinchStartPx = midX - restCenter.x;
            lightboxZoomState.pinchStartPy = midY - restCenter.y;
        }

        const nextScale = clampLightboxScale(
            lightboxZoomState.pinchStartScale * (dist / lightboxZoomState.pinchStartDist)
        );
        if (nextScale <= LIGHTBOX_MIN_SCALE) {
            lightboxZoomState.scale = LIGHTBOX_MIN_SCALE;
            lightboxZoomState.translateX = 0;
            lightboxZoomState.translateY = 0;
            applyLightboxTransform();
            return;
        }

        const localX = (lightboxZoomState.pinchStartPx - lightboxZoomState.pinchStartTx) / lightboxZoomState.pinchStartScale;
        const localY = (lightboxZoomState.pinchStartPy - lightboxZoomState.pinchStartTy) / lightboxZoomState.pinchStartScale;
        const currentPx = midX - restCenter.x;
        const currentPy = midY - restCenter.y;
        const rawTx = currentPx - localX * nextScale;
        const rawTy = currentPy - localY * nextScale;
        const clamped = clampLightboxPan(rawTx, rawTy, nextScale, img, modal);

        lightboxZoomState.scale = nextScale;
        lightboxZoomState.translateX = clamped.x;
        lightboxZoomState.translateY = clamped.y;
        lightboxZoomState.dragMoved = true;
        applyLightboxTransform();
        return;
    }

    if (event.touches.length === 1 && lightboxZoomState.activeTouchMode === "pan" && lightboxZoomState.scale > LIGHTBOX_MIN_SCALE) {
        event.preventDefault();
        const dx = event.touches[0].clientX - lightboxZoomState.dragStartX;
        const dy = event.touches[0].clientY - lightboxZoomState.dragStartY;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
            lightboxZoomState.dragMoved = true;
        }
        const clamped = clampLightboxPan(
            lightboxZoomState.dragOriginX + dx,
            lightboxZoomState.dragOriginY + dy,
            lightboxZoomState.scale,
            img,
            modal
        );
        lightboxZoomState.translateX = clamped.x;
        lightboxZoomState.translateY = clamped.y;
        applyLightboxTransform();
    }
}

function handleLightboxTouchEnd(event) {
    if (!event || !event.touches) return;
    if (lightboxZoomState.dragMoved) {
        suppressBackdropClickBriefly();
    }
    if (event.touches.length === 1 && lightboxZoomState.scale > LIGHTBOX_MIN_SCALE) {
        // Transition smoothly from 2-finger pinch to 1-finger pan without jump
        lightboxZoomState.activeTouchMode = "pan";
        lightboxZoomState.dragStartX = event.touches[0].clientX;
        lightboxZoomState.dragStartY = event.touches[0].clientY;
        lightboxZoomState.dragOriginX = lightboxZoomState.translateX;
        lightboxZoomState.dragOriginY = lightboxZoomState.translateY;
        lightboxZoomState.dragMoved = false;
    } else if (event.touches.length === 0) {
        lightboxZoomState.activeTouchMode = "none";
        lightboxZoomState.pinchStartDist = 0;
        lightboxZoomState.dragMoved = false;
        if (lightboxZoomState.scale <= LIGHTBOX_MIN_SCALE) {
            resetLightboxZoom();
        }
    }
}

function initLightboxZoomListeners(modal) {
    if (!modal || lightboxZoomState.boundModal === modal) return;
    lightboxZoomState.boundModal = modal;
    modal.addEventListener("wheel", handleLightboxWheel, { passive: false });
    modal.addEventListener("mousedown", handleLightboxMouseDown);
    modal.addEventListener("touchstart", handleLightboxTouchStart, { passive: false });
    modal.addEventListener("touchmove", handleLightboxTouchMove, { passive: false });
    modal.addEventListener("touchend", handleLightboxTouchEnd);
    modal.addEventListener("touchcancel", handleLightboxTouchEnd);
}

function openImageLightbox(src) {
    if (!src) return;
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    if (!modal || !img) return;

    initLightboxZoomListeners(modal);
    resetLightboxZoom();
    img.src = src;
    modal.style.display = "flex";

    window.removeEventListener("keydown", handleLightboxKeyDown);
    window.addEventListener("keydown", handleLightboxKeyDown);
}

function closeImageLightbox() {
    const modal = document.getElementById("image-lightbox-modal");
    const img = document.getElementById("lightbox-img");
    if (!modal) return;

    resetLightboxZoom();
    modal.style.display = "none";
    if (img) img.src = "";
    window.removeEventListener("keydown", handleLightboxKeyDown);
}

function handleLightboxBackdropClick(event) {
    if (lightboxZoomState.suppressNextBackdropClick) {
        lightboxZoomState.suppressNextBackdropClick = false;
        return;
    }
    if (event && event.target && event.target.id === "image-lightbox-modal") {
        closeImageLightbox();
    }
}

function handleLightboxKeyDown(event) {
    if (event && event.key === "Escape") {
        closeImageLightbox();
    }
}

function createImageUnavailableFallback() {
    const fallback = document.createElement("div");
    fallback.className = "msg-image-fallback";
    fallback.setAttribute("role", "status");

    const iconSpan = document.createElement("span");
    iconSpan.className = "msg-image-fallback-icon";
    iconSpan.setAttribute("aria-hidden", "true");
    iconSpan.innerHTML = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><circle cx="8.5" cy="8.5" r="1.5"></circle><polyline points="21 15 16 10 5 21"></polyline><line x1="2" y1="2" x2="22" y2="22"></line></svg>';

    const labelSpan = document.createElement("span");
    labelSpan.className = "msg-image-fallback-text";
    labelSpan.textContent = "Image unavailable";

    fallback.appendChild(iconSpan);
    fallback.appendChild(labelSpan);
    return fallback;
}

function isVoiceUrl(url) {
    if (!url || typeof url !== "string") return false;
    const clean = url.split("?")[0].toLowerCase();
    const base = clean.split("/").pop();
    if (base.startsWith("voice_") || base.includes("voice")) return true;
    const voiceExts = [".ogg", ".mp3", ".wav", ".m4a", ".aac"];
    return voiceExts.some(ext => clean.endsWith(ext));
}

const VOICE_PLAY_ICON_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"></polygon></svg>';
const VOICE_PAUSE_ICON_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="4" width="4" height="16" rx="1"></rect><rect x="14" y="4" width="4" height="16" rx="1"></rect></svg>';
const VOICE_DOWNLOAD_ICON_SVG = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>';
const VOICE_WAVEFORM_HEIGHTS = [8, 12, 17, 11, 19, 14, 9, 16, 20, 13, 10, 18, 15, 9, 17, 20, 14, 11, 16, 12, 18, 10, 13, 8];

function setVoicePlayButtonState(btn, isPlaying) {
    if (!btn) return;
    btn.innerHTML = isPlaying ? VOICE_PAUSE_ICON_SVG : VOICE_PLAY_ICON_SVG;
    if (isPlaying) {
        btn.classList.add("playing");
        btn.setAttribute("aria-pressed", "true");
        btn.setAttribute("aria-label", "Pause voice message");
        btn.title = "Pause voice message";
    } else {
        btn.classList.remove("playing");
        btn.setAttribute("aria-pressed", "false");
        btn.setAttribute("aria-label", "Play voice message");
        btn.title = "Play voice message";
    }
}

function stopAllPlayingAudios() {
    document.querySelectorAll(".msg-voice-audio").forEach(audio => {
        if (!audio.paused) {
            audio.pause();
        }
    });
    document.querySelectorAll(".msg-voice-play-btn").forEach(btn => {
        setVoicePlayButtonState(btn, false);
    });
    const previewAudio = document.getElementById("voice-preview-audio");
    if (previewAudio && !previewAudio.paused) {
        previewAudio.pause();
    }
    const previewPlayBtn = document.getElementById("voice-preview-play-btn");
    if (previewPlayBtn) {
        previewPlayBtn.textContent = "▶";
        previewPlayBtn.classList.remove("playing");
    }
}

function isDocumentUrl(url) {
    if (!url || typeof url !== "string") return false;
    const clean = url.split("?")[0].toLowerCase();
    const docExts = [".pdf", ".txt", ".csv", ".json", ".docx", ".xlsx", ".pptx"];
    return docExts.some(ext => clean.endsWith(ext));
}

async function openSecureDocument(url) {
    const validated = sanitizeMediaUrl(url);
    if (!validated) return;
    if (typeof secureMediaCache !== "undefined" && secureMediaCache.has(validated)) {
        window.open(secureMediaCache.get(validated), "_blank", "noopener,noreferrer");
        return;
    }
    const newWin = window.open("", "_blank");
    if (newWin) {
        try {
            newWin.opener = null;
            newWin.document.title = "Loading document...";
        } catch (_) {}
    }
    try {
        const blobUrl = await fetchSecureMediaBlobUrl(validated);
        if (blobUrl) {
            if (newWin) {
                newWin.location.href = blobUrl;
            } else {
                window.open(blobUrl, "_blank", "noopener,noreferrer");
            }
        } else {
            if (newWin) newWin.close();
            showToast("Failed to open document", "normal");
        }
    } catch (err) {
        if (newWin) newWin.close();
        showToast("Error opening document", "normal");
    }
}

async function downloadSecureFile(url, fileName) {
    const validated = sanitizeMediaUrl(url);
    if (!validated) return;
    const downloadUrl = validated.includes("?") ? `${validated}&download=1` : `${validated}?download=1`;
    try {
        const authToken = (typeof token !== "undefined" && token) ? token : (typeof AppState !== "undefined" && AppState.token ? AppState.token : "");
        const headers = {};
        if (authToken) {
            headers["Authorization"] = `Bearer ${authToken}`;
        }
        const res = await fetch(downloadUrl, { headers });
        if (!res.ok) {
            showToast("Failed to download file", "normal");
            return;
        }
        const blob = await res.blob();
        const blobUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = fileName || "download";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
    } catch (err) {
        showToast("Error downloading file", "normal");
    }
}

function isFullscreenSupported() {
    return Boolean(
        typeof document !== "undefined" && (
            document.fullscreenEnabled ||
            document.webkitFullscreenEnabled ||
            document.mozFullScreenEnabled ||
            document.msFullscreenEnabled ||
            (document.documentElement && (document.documentElement.requestFullscreen || document.documentElement.webkitRequestFullscreen))
        )
    );
}

function toggleCardFullscreen(card) {
    if (!card || typeof document === "undefined") return;
    const isFullscreen = document.fullscreenElement === card ||
                         document.webkitFullscreenElement === card ||
                         document.mozFullScreenElement === card ||
                         document.msFullscreenElement === card;
    if (isFullscreen) {
        if (document.exitFullscreen) {
            document.exitFullscreen().catch(() => {});
        } else if (document.webkitExitFullscreen) {
            document.webkitExitFullscreen();
        } else if (document.mozCancelFullScreen) {
            document.mozCancelFullScreen();
        } else if (document.msExitFullscreen) {
            document.msExitFullscreen();
        }
    } else {
        if (card.requestFullscreen) {
            card.requestFullscreen().catch(() => {});
        } else if (card.webkitRequestFullscreen) {
            card.webkitRequestFullscreen();
        } else if (card.mozRequestFullScreen) {
            card.mozRequestFullScreen();
        } else if (card.msRequestFullscreen) {
            card.msRequestFullscreen();
        }
    }
}

function renderYouTubePreviewCard(ytData) {
    if (!ytData || !ytData.videoId) return null;

    const card = document.createElement("div");
    card.className = `msg-media-embed msg-youtube-card${ytData.isShort ? " is-short" : ""}`;
    card.dataset.videoId = ytData.videoId;
    card.dataset.isShort = ytData.isShort ? "true" : "false";

    const topBar = document.createElement("div");
    topBar.className = "msg-youtube-topbar";

    const badge = document.createElement("span");
    badge.className = "msg-youtube-badge";
    badge.textContent = ytData.isShort ? "⚡ Shorts" : "▶ YouTube";
    topBar.appendChild(badge);

    const actionsWrap = document.createElement("div");
    actionsWrap.className = "msg-youtube-actions";

    if (isFullscreenSupported()) {
        const fsBtn = document.createElement("button");
        fsBtn.type = "button";
        fsBtn.className = "msg-youtube-fs-btn";
        fsBtn.title = "Fullscreen";
        fsBtn.setAttribute("aria-label", "Toggle Fullscreen");
        fsBtn.textContent = "⛶";
        fsBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            toggleCardFullscreen(card);
        });
        actionsWrap.appendChild(fsBtn);

        const onFsChange = () => {
            const isFs = typeof document !== "undefined" && (
                document.fullscreenElement === card ||
                document.webkitFullscreenElement === card ||
                document.mozFullScreenElement === card ||
                document.msFullscreenElement === card
            );
            fsBtn.textContent = isFs ? "✕" : "⛶";
            fsBtn.title = isFs ? "Exit Fullscreen" : "Fullscreen";
            fsBtn.setAttribute("aria-label", isFs ? "Exit Fullscreen" : "Fullscreen");
        };
        card.addEventListener("fullscreenchange", onFsChange);
        card.addEventListener("webkitfullscreenchange", onFsChange);
        card.addEventListener("mozfullscreenchange", onFsChange);
        card.addEventListener("MSFullscreenChange", onFsChange);
    }

    const extLink = document.createElement("a");
    extLink.className = "msg-youtube-ext-link";
    extLink.href = ytData.watchUrl;
    extLink.target = "_blank";
    extLink.rel = "noopener noreferrer";
    extLink.title = "Open in YouTube";
    extLink.setAttribute("aria-label", "Open in YouTube");
    extLink.textContent = "Open ↗";
    extLink.addEventListener("click", (e) => {
        e.stopPropagation();
    });
    actionsWrap.appendChild(extLink);
    topBar.appendChild(actionsWrap);
    card.appendChild(topBar);

    const thumb = document.createElement("img");
    thumb.className = "msg-youtube-thumb";
    thumb.src = ytData.thumbnailUrl;
    thumb.alt = ytData.isShort ? "YouTube Shorts preview" : "YouTube video preview";
    thumb.loading = "lazy";

    const fallback = document.createElement("div");
    fallback.className = "msg-youtube-fallback";
    fallback.style.display = "none";
    const fallbackText = document.createElement("span");
    fallbackText.textContent = "YouTube Preview Unavailable";
    fallback.appendChild(fallbackText);

    let hasFallenBackToHq = false;
    thumb.onerror = () => {
        if (ytData.isShort && !hasFallenBackToHq) {
            hasFallenBackToHq = true;
            thumb.src = `https://i.ytimg.com/vi/${ytData.videoId}/hqdefault.jpg`;
            return;
        }
        thumb.style.display = "none";
        fallback.style.display = "flex";
    };

    card.appendChild(thumb);
    card.appendChild(fallback);

    const playBtn = document.createElement("button");
    playBtn.type = "button";
    playBtn.className = "msg-youtube-play-btn";
    playBtn.setAttribute("aria-label", "Load Video");

    const playIcon = document.createElement("span");
    playIcon.className = "msg-youtube-play-icon";
    playIcon.textContent = "▶";

    const playText = document.createElement("span");
    playText.className = "msg-youtube-play-text";
    playText.textContent = "Load Video";

    playBtn.appendChild(playIcon);
    playBtn.appendChild(playText);
    card.appendChild(playBtn);

    const loadIframe = (e) => {
        if (e) e.stopPropagation();
        if (card.querySelector("iframe")) return;

        const iframe = document.createElement("iframe");
        iframe.className = "msg-youtube-iframe";
        iframe.src = ytData.embedUrl;
        iframe.title = ytData.isShort ? "YouTube Shorts player" : "YouTube video player";
        iframe.setAttribute("allow", "accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share; fullscreen");
        iframe.setAttribute("allowfullscreen", "");
        iframe.setAttribute("webkitallowfullscreen", "true");
        iframe.setAttribute("mozallowfullscreen", "true");
        iframe.setAttribute("sandbox", "allow-scripts allow-same-origin allow-presentation allow-popups allow-forms");

        thumb.style.display = "none";
        fallback.style.display = "none";
        playBtn.style.display = "none";

        card.appendChild(iframe);
        card.classList.add("has-iframe");
    };

    card.addEventListener("click", (e) => {
        e.stopPropagation();
        loadIframe(e);
    });

    return card;
}

function getMessageStatusRank(status) {
    if (status === "read") return 2;
    if (status === "delivered") return 1;
    return 0;
}

function findExistingMessageElementById(box, messageId) {
    if (!box || messageId === null || messageId === undefined) return null;
    const rawId = String(messageId).trim();
    if (!rawId) return null;
    const safeId = rawId.replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeId) return null;
    if (typeof box.querySelector === "function") {
        try {
            const direct = box.querySelector(`.msg[data-message-id="${safeId}"]`);
            if (direct) return direct;
        } catch (_) {}
    }
    const msgs = getMessagesCollection(box);
    for (let i = 0; i < msgs.length; i++) {
        const el = msgs[i];
        if (el && el.dataset && String(el.dataset.messageId) === rawId) {
            return el;
        }
    }
    return null;
}

function reconcileExistingMessageElement(existingEl, sender, text, status, readAt, editedAt, isDeleted, deletedAt, reactions) {
    if (!existingEl) return;
    const isMe = sender === currentUser;
    const deleted = Boolean(isDeleted || text === "This message was deleted");

    withPreservedReadingAnchor(() => {
        if (isMe) {
            const currentStatus = normalizeMessageStatus(existingEl.dataset.status, false);
            const incomingStatus = normalizeMessageStatus(status, status === "read");
            if (getMessageStatusRank(incomingStatus) >= getMessageStatusRank(currentStatus)) {
                applyMessageStatus(existingEl, incomingStatus, readAt);
            } else if (readAt && !existingEl.dataset.readAt) {
                existingEl.dataset.readAt = readAt;
            }
        }

        if (deleted) {
            if (existingEl.dataset.isDeleted !== "true") {
                applyDeletedState(existingEl, deletedAt);
            }
        } else {
            const nextEditedAt = editedAt || "";
            const prevEditedAt = existingEl.dataset.editedAt || "";
            const mediaType = existingEl.dataset.mediaType || "text";
            const nextText = text || "";
            const textChanged = (mediaType === "text" || Boolean(nextEditedAt)) && nextText !== (existingEl.dataset.text || "");
            if (nextEditedAt !== prevEditedAt || textChanged) {
                applyMessageText(existingEl, nextText);
                applyEditedIndicator(existingEl, nextEditedAt);
            }
        }

        if (Array.isArray(reactions)) {
            renderMessageReactions(existingEl, reactions);
        }
    });

    if (messageScrollState.hydrationMode !== "none") {
        touchHistoryHydrationQuietTimer();
    }
}

function addMessage(sender, senderDisplayName, text, imageUrl, timestamp, messageId, status, readAt, editedAt, isDeleted = false, deletedAt = "", reactions = null, replyTo = null, videoUrl = null, fileUrl = null, fileName = null, fileSize = null, mediaType = null, voiceUrl = null) {
    const box = document.getElementById("messages");
    const isMe = sender === currentUser;
    const deleted = Boolean(isDeleted || text === "This message was deleted");
    const safeText = deleted ? "This message was deleted" : (text || "");

    const existingEl = findExistingMessageElementById(box, messageId);
    if (existingEl) {
        reconcileExistingMessageElement(existingEl, sender, text, status, readAt, editedAt, isDeleted, deletedAt, reactions);
        return;
    }

    const wasNearBottom = isMessagesNearBottom(box);

    // 0. Parse timestamp and determine local-calendar date key
    const currentDate = (typeof parseUtcTimestamp === "function") ? parseUtcTimestamp(timestamp) : null;
    const currentTimeMs = currentDate ? currentDate.getTime() : null;
    const currentDateKey = currentDate
        ? `${currentDate.getFullYear()}-${String(currentDate.getMonth() + 1).padStart(2, "0")}-${String(currentDate.getDate()).padStart(2, "0")}`
        : "";

    // 0b. Insert Date Separator if calendar date changed
    if (box && currentDateKey && box.dataset.lastDateKey !== currentDateKey && typeof document !== "undefined" && document.body) {
        const existingSeparator = (typeof box.querySelector === "function")
            ? box.querySelector(`.chat-date-separator[data-date-key="${currentDateKey}"]`)
            : null;
        if (!existingSeparator) {
            const separator = document.createElement("div");
            separator.className = "chat-date-separator";
            separator.dataset.dateKey = currentDateKey;

            const pill = document.createElement("span");
            const dateLabel = (typeof formatDateSeparator === "function")
                ? formatDateSeparator(timestamp)
                : currentDateKey;
            pill.textContent = dateLabel; // Safe DOM text insertion via textContent
            separator.appendChild(pill);

            box.appendChild(separator);
        }
        box.dataset.lastDateKey = currentDateKey;
    }

    // 0c. Grouping determination against previous actual .msg element
    let groupingState = "group-standalone";
    if (box) {
        const existingMsgs = (typeof box.querySelectorAll === "function")
            ? box.querySelectorAll(".msg")
            : (box.children || []).filter(c => c.classList && c.classList.contains("msg"));
        const prevMsg = existingMsgs && existingMsgs.length > 0 ? existingMsgs[existingMsgs.length - 1] : null;

        if (prevMsg) {
            const prevSender = prevMsg.dataset ? prevMsg.dataset.sender : null;
            const prevDateKey = prevMsg.dataset ? prevMsg.dataset.dateKey : null;
            const prevTimeMs = prevMsg.dataset && prevMsg.dataset.timeMs ? Number(prevMsg.dataset.timeMs) : null;

            const isSameSender = (prevSender === sender);
            const isSameDate = (prevDateKey === currentDateKey);
            // Require chronological order: currentTimeMs >= prevTimeMs. No Math.abs!
            const isChronological = (currentTimeMs !== null && prevTimeMs !== null && currentTimeMs >= prevTimeMs);
            const isWithin5Min = isChronological && ((currentTimeMs - prevTimeMs) <= 5 * 60 * 1000);

            if (isSameSender && isSameDate && isWithin5Min) {
                if (prevMsg.classList && prevMsg.classList.contains("group-standalone")) {
                    prevMsg.classList.remove("group-standalone");
                    prevMsg.classList.add("group-first");
                } else if (prevMsg.classList && prevMsg.classList.contains("group-last")) {
                    prevMsg.classList.remove("group-last");
                    prevMsg.classList.add("group-middle");
                }
                groupingState = "group-last";
            } else {
                groupingState = "group-standalone";
            }
        }
    }

    // Resolve media: voice, document, video, or image
    const rawMedia = voiceUrl || fileUrl || videoUrl || imageUrl || "";
    const isVoice = (mediaType === "voice") || Boolean(voiceUrl) || (rawMedia && isVoiceUrl(rawMedia));
    const isDoc = !isVoice && ((mediaType === "file") || Boolean(fileUrl) || (rawMedia && isDocumentUrl(rawMedia)));
    const isVideo = !isVoice && !isDoc && (mediaType === "video" || Boolean(videoUrl) || (rawMedia && (rawMedia.toLowerCase().endsWith(".mp4") || rawMedia.toLowerCase().endsWith(".webm"))));
    const isImg = !isVoice && !isDoc && !isVideo && (mediaType === "image" || Boolean(imageUrl) || (rawMedia && !rawMedia.toLowerCase().endsWith(".mp4") && !rawMedia.toLowerCase().endsWith(".webm")));

    const safeVoiceUrl = deleted ? "" : (isVoice ? rawMedia : "");
    const safeVideoUrl = deleted ? "" : (isVideo ? rawMedia : "");
    const safeImageUrl = deleted ? "" : (isImg ? rawMedia : "");
    const safeFileUrl = deleted ? "" : (isDoc ? rawMedia : "");
    const safeFileName = deleted ? "" : (fileName || (isDoc ? (text || "Document") : ""));
    const safeFileSize = deleted ? null : fileSize;

    const div = document.createElement("div");
    div.className = `msg ${isMe ? "me" : "friend"} ${groupingState}`;
    div.dataset.messageId = messageId || "";
    div.dataset.sender = sender || "";
    div.dataset.dateKey = currentDateKey;
    if (currentTimeMs !== null) {
        div.dataset.timeMs = String(currentTimeMs);
    }
    div.dataset.text = safeText;
    div.dataset.imageUrl = safeImageUrl;
    div.dataset.videoUrl = safeVideoUrl;
    div.dataset.fileUrl = safeFileUrl;
    div.dataset.voiceUrl = safeVoiceUrl;
    div.dataset.fileName = safeFileName;
    div.dataset.mediaType = isVoice ? "voice" : (isDoc ? "file" : (isVideo ? "video" : (isImg ? "image" : "text")));
    div.dataset.status = normalizeMessageStatus(status, status === "read");
    div.dataset.editedAt = editedAt || "";
    div.dataset.isDeleted = deleted ? "true" : "false";
    if (deletedAt) {
        div.dataset.deletedAt = deletedAt;
    }
    if (readAt) {
        div.dataset.readAt = readAt;
    }

    // 1. Sender name for friend messages
    if (!isMe) {
        const displayName = senderDisplayName || sender || "";
        const nameEl = document.createElement("span");
        nameEl.className = "sender-name";
        nameEl.textContent = displayName;
        div.appendChild(nameEl);
    }

    // 2. Reply preview (constructed via safe DOM API)
    if (replyTo) {
        const replyPreviewEl = buildReplyPreviewElement(replyTo);
        if (replyPreviewEl) {
            replyPreviewEl.addEventListener("click", (event) => {
                event.stopPropagation();
                const replyId = replyPreviewEl.dataset.replyId;
                if (replyId) jumpToMessageById(replyId);
            });
            div.appendChild(replyPreviewEl);
        }
    }

    // 3. Media voice / image / video / document with secure authenticated loading
    const validatedImageUrl = sanitizeMediaUrl(safeImageUrl);
    const validatedVideoUrl = sanitizeMediaUrl(safeVideoUrl);
    const validatedFileUrl = sanitizeMediaUrl(safeFileUrl);
    const validatedVoiceUrl = sanitizeMediaUrl(safeVoiceUrl);

    if (!deleted && validatedVoiceUrl) {
        const voiceCard = document.createElement("div");
        voiceCard.className = "msg-voice-card";

        const playBtn = document.createElement("button");
        playBtn.type = "button";
        playBtn.className = "msg-voice-play-btn";
        setVoicePlayButtonState(playBtn, false);

        const waveWrap = document.createElement("div");
        waveWrap.className = "msg-voice-wave-wrap";

        const progressTrack = document.createElement("div");
        progressTrack.className = "msg-voice-progress-track msg-voice-wave-track";
        progressTrack.setAttribute("role", "slider");
        progressTrack.setAttribute("tabindex", "0");
        progressTrack.setAttribute("aria-label", "Voice message playback position");
        progressTrack.setAttribute("aria-valuemin", "0");
        progressTrack.setAttribute("aria-valuemax", "100");
        progressTrack.setAttribute("aria-valuenow", "0");

        const waveBars = [];
        for (let i = 0; i < VOICE_WAVEFORM_HEIGHTS.length; i++) {
            const bar = document.createElement("span");
            bar.className = "msg-voice-bar";
            bar.style.height = `${VOICE_WAVEFORM_HEIGHTS[i]}px`;
            bar.setAttribute("aria-hidden", "true");
            progressTrack.appendChild(bar);
            waveBars.push(bar);
        }

        let lastActiveBars = -1;
        let lastAriaValue = -1;
        const updateWaveformProgress = (ratio) => {
            const clamped = Math.max(0, Math.min(1, ratio || 0));
            const activeBars = clamped >= 0.999
                ? waveBars.length
                : Math.floor(clamped * waveBars.length);
            if (activeBars !== lastActiveBars) {
                lastActiveBars = activeBars;
                for (let i = 0; i < waveBars.length; i++) {
                    if (i < activeBars) {
                        waveBars[i].classList.add("active");
                    } else {
                        waveBars[i].classList.remove("active");
                    }
                }
            }
            const ariaVal = Math.round(clamped * 100);
            if (ariaVal !== lastAriaValue) {
                lastAriaValue = ariaVal;
                progressTrack.setAttribute("aria-valuenow", String(ariaVal));
            }
        };
        updateWaveformProgress(0);

        const metaRow = document.createElement("div");
        metaRow.className = "msg-voice-meta-row";

        const timeSpan = document.createElement("span");
        timeSpan.className = "msg-voice-time";
        timeSpan.textContent = "0:00";

        const labelSpan = document.createElement("span");
        labelSpan.className = "msg-voice-label";
        labelSpan.textContent = "Voice note";

        metaRow.appendChild(timeSpan);
        metaRow.appendChild(labelSpan);

        waveWrap.appendChild(progressTrack);
        waveWrap.appendChild(metaRow);

        const actionsDiv = document.createElement("div");
        actionsDiv.className = "msg-voice-actions";

        const downloadBtn = document.createElement("button");
        downloadBtn.type = "button";
        downloadBtn.className = "msg-voice-btn download";
        downloadBtn.innerHTML = VOICE_DOWNLOAD_ICON_SVG;
        downloadBtn.title = "Download voice message";
        downloadBtn.setAttribute("aria-label", "Download voice message");
        downloadBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            const ext = validatedVoiceUrl.split("?")[0].split(".").pop() || "webm";
            downloadSecureFile(validatedVoiceUrl, `voice_message.${ext}`);
        });
        actionsDiv.appendChild(downloadBtn);

        const audio = document.createElement("audio");
        audio.className = "msg-voice-audio";
        audio.preload = "metadata";
        audio.style.display = "none";

        let audioLoaded = false;
        const ensureAudioSource = async () => {
            if (audioLoaded && audio.src) return true;
            if (typeof secureMediaCache !== "undefined" && secureMediaCache.has(validatedVoiceUrl)) {
                audio.src = secureMediaCache.get(validatedVoiceUrl);
                audioLoaded = true;
                return true;
            }
            if (typeof fetchSecureMediaBlobUrl === "function") {
                playBtn.classList.add("loading");
                try {
                    const blobUrl = await fetchSecureMediaBlobUrl(validatedVoiceUrl);
                    playBtn.classList.remove("loading");
                    if (blobUrl) {
                        audio.src = blobUrl;
                        audioLoaded = true;
                        return true;
                    }
                    showToast("Failed to load voice message", "normal");
                    return false;
                } catch (e) {
                    playBtn.classList.remove("loading");
                    showToast("Failed to load voice message", "normal");
                    return false;
                }
            }
            audio.src = validatedVoiceUrl;
            audioLoaded = true;
            return true;
        };

        playBtn.addEventListener("click", async (e) => {
            e.stopPropagation();
            if (audio.paused) {
                stopAllPlayingAudios();
                const ready = await ensureAudioSource();
                if (ready) {
                    audio.play().catch(err => {
                        console.error("Voice playback error:", err);
                        setVoicePlayButtonState(playBtn, false);
                        showToast("Unable to play voice message", "normal");
                    });
                }
            } else {
                audio.pause();
            }
        });

        progressTrack.addEventListener("click", async (e) => {
            e.stopPropagation();
            const ready = await ensureAudioSource();
            if (!ready) return;
            const rect = progressTrack.getBoundingClientRect();
            if (!rect || rect.width <= 0) return;
            const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
            if (audio.duration && !isNaN(audio.duration)) {
                audio.currentTime = ratio * audio.duration;
                updateWaveformProgress(ratio);
            }
        });

        progressTrack.addEventListener("keydown", async (e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
            e.preventDefault();
            e.stopPropagation();
            const ready = await ensureAudioSource();
            if (!ready || !audio.duration || isNaN(audio.duration)) return;
            const step = e.key === "ArrowRight" ? 5 : -5;
            audio.currentTime = Math.max(0, Math.min(audio.duration, audio.currentTime + step));
            updateWaveformProgress(audio.currentTime / audio.duration);
        });

        audio.onplay = () => {
            setVoicePlayButtonState(playBtn, true);
        };

        audio.onpause = () => {
            setVoicePlayButtonState(playBtn, false);
        };

        audio.ontimeupdate = () => {
            if (!audio.duration || isNaN(audio.duration)) return;
            const ratio = audio.currentTime / audio.duration;
            updateWaveformProgress(ratio);
            timeSpan.textContent = `${formatDuration(audio.currentTime)} / ${formatDuration(audio.duration)}`;
        };

        audio.onloadedmetadata = () => {
            if (audio.duration && !isNaN(audio.duration)) {
                timeSpan.textContent = formatDuration(audio.duration);
            }
        };

        audio.onerror = () => {
            playBtn.classList.remove("loading");
            setVoicePlayButtonState(playBtn, false);
            showToast("Failed to play voice message", "normal");
        };

        audio.onended = () => {
            setVoicePlayButtonState(playBtn, false);
            updateWaveformProgress(0);
            if (audio.duration && !isNaN(audio.duration)) {
                timeSpan.textContent = formatDuration(audio.duration);
            }
            audio.currentTime = 0;
        };

        voiceCard.appendChild(playBtn);
        voiceCard.appendChild(waveWrap);
        voiceCard.appendChild(actionsDiv);
        voiceCard.appendChild(audio);
        div.appendChild(voiceCard);
    } else if (!deleted && validatedImageUrl) {
        const imgEl = document.createElement("img");
        imgEl.alt = "message image";
        imgEl.className = "msg-image loading";
        div.appendChild(imgEl);

        const showImageFallback = () => {
            const swapToFallback = () => {
                const fallback = createImageUnavailableFallback();
                if (typeof imgEl.replaceWith === "function") {
                    imgEl.replaceWith(fallback);
                } else if (imgEl.parentNode) {
                    imgEl.remove();
                    div.appendChild(fallback);
                }
            };
            if (imgEl.parentNode) {
                withPreservedReadingAnchor(swapToFallback);
            } else {
                swapToFallback();
            }
        };

        const bindImageSrc = (srcUrl) => {
            if (!srcUrl) {
                showImageFallback();
                return;
            }
            imgEl.addEventListener("load", () => {
                withPreservedReadingAnchor(() => {
                    imgEl.classList.remove("loading");
                });
            }, { once: true });
            imgEl.addEventListener("error", () => {
                showImageFallback();
            }, { once: true });
            imgEl.src = srcUrl;
            if (imgEl.complete && imgEl.naturalWidth > 0) {
                withPreservedReadingAnchor(() => {
                    imgEl.classList.remove("loading");
                });
            }
        };

        if (typeof fetchSecureMediaBlobUrl === "function") {
            fetchSecureMediaBlobUrl(validatedImageUrl).then((blobUrl) => {
                bindImageSrc(blobUrl);
            }).catch(() => {
                showImageFallback();
            });
        } else {
            bindImageSrc(validatedImageUrl);
        }

        imgEl.addEventListener("click", (e) => {
            e.stopPropagation();
            if (imgEl.src) {
                openImageLightbox(imgEl.src);
            }
        });
    } else if (!deleted && validatedVideoUrl) {
        const videoEl = document.createElement("video");
        videoEl.className = "msg-video loading";
        videoEl.controls = true;
        videoEl.playsInline = true;
        videoEl.preload = "metadata";
        div.appendChild(videoEl);

        const bindVideoSrc = (srcUrl) => {
            if (!srcUrl) {
                videoEl.classList.remove("loading");
                return;
            }
            videoEl.addEventListener("loadedmetadata", () => {
                withPreservedReadingAnchor(() => {
                    videoEl.classList.remove("loading");
                });
            }, { once: true });
            videoEl.addEventListener("error", () => {
                withPreservedReadingAnchor(() => {
                    videoEl.classList.remove("loading");
                });
            }, { once: true });
            videoEl.src = srcUrl;
            if (videoEl.readyState >= 1) {
                withPreservedReadingAnchor(() => {
                    videoEl.classList.remove("loading");
                });
            }
        };

        if (typeof secureMediaCache !== "undefined" && secureMediaCache.has(validatedVideoUrl)) {
            bindVideoSrc(secureMediaCache.get(validatedVideoUrl));
        } else if (typeof fetchSecureMediaBlobUrl === "function") {
            let fetched = false;
            const loadVideo = () => {
                if (fetched) return;
                fetched = true;
                fetchSecureMediaBlobUrl(validatedVideoUrl).then((blobUrl) => {
                    bindVideoSrc(blobUrl);
                }).catch(() => {
                    videoEl.classList.remove("loading");
                });
            };

            // Use IntersectionObserver so video only loads when scrolled into view
            if ("IntersectionObserver" in window) {
                const observer = new IntersectionObserver((entries) => {
                    entries.forEach((entry) => {
                        if (entry.isIntersecting) {
                            loadVideo();
                            observer.disconnect();
                        }
                    });
                }, { rootMargin: "200px" });
                observer.observe(videoEl);
            } else {
                loadVideo();
            }

            // Also load immediately if clicked before observer triggers
            videoEl.addEventListener("play", loadVideo, { once: true });
        } else {
            bindVideoSrc(validatedVideoUrl);
        }
    } else if (!deleted && validatedFileUrl) {
        const fileCard = document.createElement("div");
        fileCard.className = "msg-file-card";
        const docLookupInput = (safeFileName && safeFileName.includes("."))
            ? safeFileName
            : (validatedFileUrl || safeFileName);
        const typeDetails = (typeof getMessageDocTypeDetails === "function")
            ? getMessageDocTypeDetails(docLookupInput)
            : ((typeof getDocTypeDetails === "function")
                ? getDocTypeDetails(docLookupInput)
                : { typeKey: "file", icon: "📎", badge: "FILE", canOpen: false });

        const iconContainer = document.createElement("div");
        iconContainer.className = `msg-file-icon msg-file-icon-box type-${typeDetails.typeKey || "file"}`;

        if (typeDetails.svg) {
            const iconGlyph = document.createElement("span");
            iconGlyph.className = "msg-file-icon-glyph";
            iconGlyph.setAttribute("aria-hidden", "true");
            iconGlyph.innerHTML = typeDetails.svg;
            iconContainer.appendChild(iconGlyph);
        } else {
            const iconEmoji = document.createElement("span");
            iconEmoji.className = "msg-file-icon-emoji";
            iconEmoji.textContent = typeDetails.icon || "📎";
            iconContainer.appendChild(iconEmoji);
        }

        const iconBadge = document.createElement("span");
        iconBadge.className = "msg-file-icon-badge";
        iconBadge.textContent = typeDetails.badge;
        iconContainer.appendChild(iconBadge);
        fileCard.appendChild(iconContainer);

        const infoContainer = document.createElement("div");
        infoContainer.className = "msg-file-info";

        const nameEl = document.createElement("span");
        nameEl.className = "msg-file-name";
        nameEl.textContent = safeFileName || "Document";
        nameEl.title = safeFileName || "Document";

        const metaEl = document.createElement("span");
        metaEl.className = "msg-file-meta";
        const sizeText = safeFileSize ? formatFileSize(safeFileSize) : "";
        metaEl.textContent = sizeText ? `${typeDetails.badge} • ${sizeText}` : typeDetails.badge;

        infoContainer.appendChild(nameEl);
        infoContainer.appendChild(metaEl);
        fileCard.appendChild(infoContainer);

        const actionsContainer = document.createElement("div");
        actionsContainer.className = "msg-file-actions";

        if (typeDetails.canOpen) {
            const openBtn = document.createElement("button");
            openBtn.type = "button";
            openBtn.className = "msg-file-btn open";
            openBtn.textContent = "Open";
            openBtn.title = "Open document in new tab";
            openBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                openSecureDocument(validatedFileUrl);
            });
            actionsContainer.appendChild(openBtn);
        }

        const downloadBtn = document.createElement("button");
        downloadBtn.type = "button";
        downloadBtn.className = "msg-file-btn download";
        downloadBtn.textContent = "Download";
        downloadBtn.title = "Download file";
        downloadBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            downloadSecureFile(validatedFileUrl, safeFileName);
        });
        actionsContainer.appendChild(downloadBtn);

        fileCard.appendChild(actionsContainer);
        div.appendChild(fileCard);
    }

    // 4. Message text
    if (safeText) {
        const isDocDuplicateText = isDoc && !deleted && (safeText === safeFileName || safeText === safeFileUrl);
        const isVoiceDuplicateText = isVoice && !deleted && (safeText === "🎙️ Voice message" || safeText === safeVoiceUrl || safeText.trim() === "");
        if (!isDocDuplicateText && !isVoiceDuplicateText) {
            const textEl = document.createElement("span");
            textEl.className = "msg-text";
            textEl.textContent = safeText;
            div.appendChild(textEl);
        }
    }

    // 4b. Rich External Media Embeds (YouTube Videos & Shorts)
    if (!deleted && safeText && typeof parseYouTubeVideo === "function") {
        const ytData = parseYouTubeVideo(safeText);
        if (ytData) {
            const ytCard = renderYouTubePreviewCard(ytData);
            if (ytCard) {
                div.appendChild(ytCard);
            }
        }
    }

    // 5. Edited indicator
    if (!deleted && editedAt) {
        const editedEl = document.createElement("span");
        editedEl.className = "msg-edited";
        editedEl.textContent = "(edited)";
        div.appendChild(editedEl);
    }

    // 6. Timestamp
    const timeLabel = (typeof formatCompactMessageTime === "function")
        ? formatCompactMessageTime(timestamp)
        : ((typeof formatMessageTimestamp === "function") ? formatMessageTimestamp(timestamp) : "");
    if (timeLabel) {
        const timeEl = document.createElement("span");
        timeEl.className = "msg-time";
        timeEl.style.display = "none";
        timeEl.textContent = timeLabel;
        div.appendChild(timeEl);
    }

    // 7. Status ticks for sender
    if (isMe) {
        const statusEl = document.createElement("span");
        statusEl.className = "msg-status";
        div.appendChild(statusEl);
    }

    // 8. Action menu trigger button
    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "msg-menu-trigger";
    trigger.style.display = "none";
    trigger.setAttribute("aria-label", "Open message actions");
    trigger.textContent = "...";
    trigger.addEventListener("click", (event) => {
        event.stopPropagation();
        openMessageActionMenu(div, trigger);
    });
    div.appendChild(trigger);

    div.addEventListener("click", (event) => {
        if (event.target.closest(".msg-menu-trigger") || event.target.closest(".message-action-menu") || event.target.closest(".message-action-item") || event.target.closest(".msg-reply-preview") || event.target.closest(".msg-youtube-card")) {
            return;
        }
        selectMessage(div);
    });

    box.appendChild(div);
    if (deleted) {
        applyDeletedState(div, deletedAt);
    }
    if (isMe) {
        applyMessageStatus(div, div.dataset.status, readAt);
        if (window.pendingMessageStatuses) {
            const pendingStatus = window.pendingMessageStatuses[String(messageId)];
            if (pendingStatus) {
                applyMessageStatus(div, pendingStatus.status, pendingStatus.readAt);
                delete window.pendingMessageStatuses[String(messageId)];
            }
        }
    }
    if (window.pendingMessageEdits) {
        const pendingEdit = window.pendingMessageEdits[String(messageId)];
        if (pendingEdit) {
            applyMessageText(div, pendingEdit.text);
            applyEditedIndicator(div, pendingEdit.editedAt);
            delete window.pendingMessageEdits[String(messageId)];
        }
    }
    // Render reactions if present before applying scroll decision
    if (reactions && Array.isArray(reactions) && reactions.length > 0) {
        renderMessageReactions(div, reactions);
    }

    if (!box) return;

    if (messageScrollState.hydrationMode === "initial") {
        touchHistoryHydrationQuietTimer();
        if (messageScrollState.isUserPinnedBottom) {
            scheduleBottomPin();
        }
        return;
    }

    if (messageScrollState.hydrationMode === "reconnect") {
        touchHistoryHydrationQuietTimer();
        if (messageScrollState.isUserPinnedBottom || wasNearBottom) {
            messageScrollState.isUserPinnedBottom = true;
            scheduleBottomPin();
        } else if (!isMe) {
            messageScrollState.unreadNewCount += 1;
            updateNewMessagesIndicator();
        }
        return;
    }

    if (isMe) {
        if (messageScrollState.isUserPinnedBottom || wasNearBottom) {
            messageScrollState.isUserPinnedBottom = true;
            scheduleBottomPin();
        }
        return;
    }

    if (messageScrollState.isUserPinnedBottom || wasNearBottom) {
        messageScrollState.isUserPinnedBottom = true;
        scheduleBottomPin();
    } else {
        messageScrollState.unreadNewCount += 1;
        updateNewMessagesIndicator();
    }
}

document.addEventListener("click", (event) => {
    const clickedMessage = event.target.closest(".msg");
    const clickedTrigger = event.target.closest(".msg-menu-trigger");
    const clickedMenu = event.target.closest(".message-action-menu");
    const clickedPicker = event.target.closest(".reaction-picker");
    const clickedReactionChip = event.target.closest(".reaction-chip");

    // Close picker if clicking outside of it
    if (!clickedPicker) {
        closeReactionPicker();
    }

    if (!clickedMenu && !clickedTrigger && !clickedMessage && !clickedPicker && !clickedReactionChip) {
        const selected = document.querySelector(".msg.selected");
        if (selected) {
            selectMessage(null);
        }
    }
});

setConversationSearchEnabled(false);
resetConversationSearchUI(true);

if (typeof document !== "undefined") {
    if (document.readyState === "loading" && typeof document.addEventListener === "function") {
        document.addEventListener("DOMContentLoaded", initComposerListeners);
        document.addEventListener("DOMContentLoaded", initMessageScrollListeners);
    } else {
        initComposerListeners();
        initMessageScrollListeners();
    }
}

window.toggleChatMenu = toggleChatMenu;
window.closeChatMenu = closeChatMenu;
window.handleSearchInConversationClick = handleSearchInConversationClick;
window.openConversationSearchOverlay = openConversationSearchOverlay;
window.closeConversationSearchOverlay = closeConversationSearchOverlay;
window.isConversationSearchOverlayOpen = isConversationSearchOverlayOpen;
window.getActiveConversationSearchRequestId = () => activeConversationSearchRequestId;
window.ensureViewportScrollReset = ensureViewportScrollReset;
window.savedListScrollTop = savedListScrollTop;
window.isComposerCompositionActive = isComposerCompositionActive;
window.saveComposerSelection = saveComposerSelection;
window.getSavedComposerSelection = getSavedComposerSelection;
window.insertEmojiAtComposerCursor = insertEmojiAtComposerCursor;
window.shouldRestoreComposerFocusAfterEmoji = shouldRestoreComposerFocusAfterEmoji;
window.isComposerEmojiOpenAllowed = isComposerEmojiOpenAllowed;
window.updateEmojiPickerBounds = updateEmojiPickerBounds;
window.setEmojiPickerOpenState = setEmojiPickerOpenState;
window.beginEmojiToKeyboardHandoff = beginEmojiToKeyboardHandoff;
window.clearEmojiHandoff = clearEmojiHandoff;
window.getCurrentEmojiDockHeight = getCurrentEmojiDockHeight;
window.isMobileEmojiDockLayout = isMobileEmojiDockLayout;
window.resizeComposerInput = resizeComposerInput;
window.syncComposerState = syncComposerState;
window.initComposerListeners = initComposerListeners;
window.messageScrollState = messageScrollState;
window.isMessagesNearBottom = isMessagesNearBottom;
window.scrollMessagesToBottom = scrollMessagesToBottom;
window.scheduleBottomPin = scheduleBottomPin;
window.preserveBottomPinOnViewportResize = preserveBottomPinOnViewportResize;
window.beginMessageHistoryHydration = beginMessageHistoryHydration;
window.onExplicitMessageSendAccepted = onExplicitMessageSendAccepted;
window.reconcileExistingMessageElement = reconcileExistingMessageElement;
window.getElementOffsetInMessages = getElementOffsetInMessages;
window.findTopVisibleMessage = findTopVisibleMessage;
window.captureVisibleMessageAnchor = captureVisibleMessageAnchor;
window.compensateScrollFromAnchor = compensateScrollFromAnchor;
window.withPreservedReadingAnchor = withPreservedReadingAnchor;
window.updateFloatingDateIndicator = updateFloatingDateIndicator;
window.hideFloatingDatePill = hideFloatingDatePill;
window.hideMessageScrollIndicators = hideMessageScrollIndicators;
window.refreshConversationDatesAtBoundary = refreshConversationDatesAtBoundary;
window.scheduleMidnightDateRefresh = scheduleMidnightDateRefresh;
window.updateNewMessagesIndicator = updateNewMessagesIndicator;
window.clearNewMessagesUnread = clearNewMessagesUnread;
window.initMessageScrollListeners = initMessageScrollListeners;
window.resetMessageScrollState = resetMessageScrollState;
window.beginProgrammaticScroll = beginProgrammaticScroll;
window.finalizeProgrammaticScroll = finalizeProgrammaticScroll;
window.cancelProgrammaticScrollByUser = cancelProgrammaticScrollByUser;
