function parseUtcTimestamp(input) {
    if (!input) return null;
    if (input instanceof Date) return Number.isNaN(input.getTime()) ? null : input;
    if (typeof input === "number") {
        const d = new Date(input);
        return Number.isNaN(d.getTime()) ? null : d;
    }
    if (typeof input !== "string") return null;
    const str = input.trim();
    if (!str) return null;

    let normalized = str;
    const hasTime = /[T\s]\d{2}:\d{2}/.test(str);
    if (hasTime) {
        const hasTimezone = /[zZ]$/.test(str) || /[+-]\d{2}(?::?\d{2})?$/.test(str);
        if (!hasTimezone) {
            normalized = str.replace(/\s+/, "T") + "Z";
        }
    }
    const d = new Date(normalized);
    return Number.isNaN(d.getTime()) ? null : d;
}

function showToast(msg, type = "normal") {
    const container = document.getElementById("toast-container");
    const div = document.createElement("div");
    div.className = `toast ${type}`;
    div.innerText = msg;
    container.appendChild(div);
    
    // Trigger animation
    setTimeout(() => div.classList.add("show"), 10);
    setTimeout(() => {
        div.classList.remove("show");
        setTimeout(() => div.remove(), 300);
    }, 3000);
}

function formatLastSeen(isoStr) {
    if (!isoStr) return "Offline";
    const date = parseUtcTimestamp(isoStr);
    if (!date) return "Offline";
    const now = new Date();
    const diffSeconds = Math.floor((now - date) / 1000);
    if (diffSeconds < 60) return "Online";
    if (diffSeconds < 3600) return `${Math.floor(diffSeconds / 60)}m ago`;
    if (diffSeconds < 86400) return `${Math.floor(diffSeconds / 3600)}h ago`;
    return `${Math.floor(diffSeconds / 86400)}d ago`;
}

function formatMessageTimestamp(timestamp) {
    const date = parseUtcTimestamp(timestamp);
    if (!date) return "";

    const day = String(date.getDate()).padStart(2, "0");
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const year = date.getFullYear();

    let hours = date.getHours();
    const minutes = String(date.getMinutes()).padStart(2, "0");
    const seconds = String(date.getSeconds()).padStart(2, "0");
    const meridiem = hours >= 12 ? "PM" : "AM";
    hours = hours % 12;
    hours = hours ? hours : 12;

    return `${day}/${month}/${year} ${String(hours).padStart(2, "0")}:${minutes}:${seconds} ${meridiem}`;
}

function formatCompactMessageTime(timestamp) {
    const date = parseUtcTimestamp(timestamp);
    if (!date) return "";

    let hours = date.getHours();
    const minutes = String(date.getMinutes()).padStart(2, "0");
    const seconds = String(date.getSeconds()).padStart(2, "0");
    const meridiem = hours >= 12 ? "PM" : "AM";
    hours = hours % 12 || 12;

    return `${String(hours).padStart(2, "0")}:${minutes}:${seconds} ${meridiem}`;
}

function formatDateSeparator(isoStr, customNow) {
    const date = parseUtcTimestamp(isoStr);
    if (!date) return "";

    const now = customNow instanceof Date && !Number.isNaN(customNow.getTime()) ? customNow : new Date();

    const isToday = date.getFullYear() === now.getFullYear() &&
                    date.getMonth() === now.getMonth() &&
                    date.getDate() === now.getDate();
    if (isToday) return "Today";

    const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
    const isYesterday = date.getFullYear() === yesterday.getFullYear() &&
                        date.getMonth() === yesterday.getMonth() &&
                        date.getDate() === yesterday.getDate();
    if (isYesterday) return "Yesterday";

    const months = [
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December"
    ];
    const day = String(date.getDate()).padStart(2, "0");
    const monthStr = months[date.getMonth()];
    const year = date.getFullYear();

    return `${day} ${monthStr} ${year}`;
}

function formatConversationTimestamp(isoStr, customNow) {
    const date = parseUtcTimestamp(isoStr);
    if (!date) return "";

    const now = customNow instanceof Date && !Number.isNaN(customNow.getTime()) ? customNow : new Date();
    const isToday = date.getFullYear() === now.getFullYear() &&
                    date.getMonth() === now.getMonth() &&
                    date.getDate() === now.getDate();

    if (isToday) {
        let hours = date.getHours();
        const minutes = String(date.getMinutes()).padStart(2, "0");
        const ampm = hours >= 12 ? "PM" : "AM";
        hours = hours % 12 || 12;
        return `${hours}:${minutes} ${ampm}`;
    }

    const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
    const isYesterday = date.getFullYear() === yesterday.getFullYear() &&
                        date.getMonth() === yesterday.getMonth() &&
                        date.getDate() === yesterday.getDate();

    if (isYesterday) {
        return "Yesterday";
    }

    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const day = date.getDate();
    const monthStr = months[date.getMonth()];
    if (date.getFullYear() === now.getFullYear()) {
        return `${day} ${monthStr}`;
    }
    return `${day} ${monthStr} ${date.getFullYear()}`;
}

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function sanitizeMediaUrl(url) {
    if (!url || typeof url !== "string") return "";
    const trimmed = url.trim();
    if (!trimmed) return "";

    const lower = trimmed.toLowerCase();
    if (
        lower.startsWith("javascript:") ||
        lower.startsWith("data:") ||
        lower.startsWith("vbscript:") ||
        lower.startsWith("//")
    ) {
        return "";
    }

    if (trimmed.startsWith("/uploads/") || trimmed.startsWith("uploads/") || trimmed.startsWith("/")) {
        return trimmed;
    }

    try {
        const base = (typeof window !== "undefined" && window.location && window.location.origin)
            ? window.location.origin
            : "http://localhost";
        const parsed = new URL(trimmed, base);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
            return trimmed;
        }
    } catch (_) {
        return "";
    }

    return "";
}

function isMobileComposerEnvironment() {
    if (typeof window === "undefined") return false;
    if (typeof window.matchMedia === "function") {
        try {
            if (window.matchMedia("(pointer: coarse)").matches) return true;
            if (window.matchMedia("(hover: none)").matches && window.innerWidth <= 1024) return true;
        } catch (_) {}
    }
    if (
        typeof navigator !== "undefined" &&
        typeof navigator.maxTouchPoints === "number" &&
        navigator.maxTouchPoints > 0 &&
        window.innerWidth <= 1024
    ) {
        return true;
    }
    return false;
}

function handleEnter(e) {
    if (!e) return;
    const isEnterKey = e.key === "Enter" || e.keyCode === 13;
    if (!isEnterKey) return;

    const isComposing =
        Boolean(e.isComposing) ||
        e.keyCode === 229 ||
        e.which === 229 ||
        (typeof isComposerCompositionActive === "function" && isComposerCompositionActive());
    if (isComposing) return;

    if (e.shiftKey || e.ctrlKey || e.altKey || e.metaKey) return;
    if (isMobileComposerEnvironment()) return;

    if (typeof e.preventDefault === "function") {
        e.preventDefault();
    }
    if (typeof send === "function") {
        send();
    }
}

const secureMediaCache = new Map();
const pendingMediaRequests = new Map();

function formatFileSize(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

function seedSecureMediaCache(url, objectUrl) {
    if (url && objectUrl) {
        secureMediaCache.set(url, objectUrl);
    }
}

function revokeSecureMediaCache() {
    for (const objectUrl of secureMediaCache.values()) {
        if (objectUrl && typeof objectUrl === "string" && objectUrl.startsWith("blob:")) {
            try {
                URL.revokeObjectURL(objectUrl);
            } catch (_) {}
        }
    }
    secureMediaCache.clear();
    pendingMediaRequests.clear();
}

async function fetchSecureMediaBlobUrl(url) {
    const validated = sanitizeMediaUrl(url);
    if (!validated) return null;

    // External URLs (e.g. DiceBear), data:, or blob: URLs pass through directly
    if (
        validated.startsWith("http://") ||
        validated.startsWith("https://") ||
        validated.startsWith("blob:") ||
        validated.startsWith("data:")
    ) {
        return validated;
    }

    if (secureMediaCache.has(validated)) {
        return secureMediaCache.get(validated);
    }

    if (pendingMediaRequests.has(validated)) {
        return pendingMediaRequests.get(validated);
    }

    const fetchPromise = (async () => {
        try {
            const authToken = (typeof token !== "undefined" && token) ? token : (typeof AppState !== "undefined" && AppState.token ? AppState.token : "");
            const headers = {};
            if (authToken) {
                headers["Authorization"] = `Bearer ${authToken}`;
            }
            const res = await fetch(validated, { headers });
            if (!res.ok) {
                return null;
            }
            const blob = await res.blob();
            const objectUrl = URL.createObjectURL(blob);
            secureMediaCache.set(validated, objectUrl);
            return objectUrl;
        } catch (_) {
            return null;
        } finally {
            pendingMediaRequests.delete(validated);
        }
    })();

    pendingMediaRequests.set(validated, fetchPromise);
    return fetchPromise;
}

function getDocTypeDetails(filename) {
    const ext = (filename || "").slice((filename || "").lastIndexOf(".")).toLowerCase();
    switch (ext) {
        case ".pdf":
            return { icon: "📕", badge: "PDF", canOpen: true };
        case ".txt":
            return { icon: "📄", badge: "TXT", canOpen: true };
        case ".csv":
            return { icon: "📊", badge: "CSV", canOpen: true };
        case ".json":
            return { icon: "📋", badge: "JSON", canOpen: true };
        case ".docx":
            return { icon: "📘", badge: "DOCX", canOpen: false };
        case ".xlsx":
            return { icon: "📗", badge: "XLSX", canOpen: false };
        case ".pptx":
            return { icon: "📙", badge: "PPTX", canOpen: false };
        default:
            return { icon: "📎", badge: "FILE", canOpen: false };
    }
}

const DOC_SVG_ICONS = {
    doc: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line></svg>',
    sheet: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><line x1="3" y1="9" x2="21" y2="9"></line><line x1="3" y1="15" x2="21" y2="15"></line><line x1="9" y1="3" x2="9" y2="21"></line></svg>',
    slides: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>',
    code: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><polyline points="10 13 8 15 10 17"></polyline><polyline points="14 13 16 15 14 17"></polyline></svg>',
    file: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>',
};

function getMessageDocTypeDetails(filename) {
    const clean = (filename || "").split("?")[0];
    const dotIdx = clean.lastIndexOf(".");
    const ext = dotIdx !== -1 ? clean.slice(dotIdx).toLowerCase() : "";
    switch (ext) {
        case ".pdf":
            return { typeKey: "pdf", badge: "PDF", canOpen: true, svg: DOC_SVG_ICONS.doc };
        case ".txt":
            return { typeKey: "txt", badge: "TXT", canOpen: true, svg: DOC_SVG_ICONS.doc };
        case ".csv":
            return { typeKey: "csv", badge: "CSV", canOpen: true, svg: DOC_SVG_ICONS.sheet };
        case ".json":
            return { typeKey: "json", badge: "JSON", canOpen: true, svg: DOC_SVG_ICONS.code };
        case ".docx":
            return { typeKey: "docx", badge: "DOCX", canOpen: false, svg: DOC_SVG_ICONS.doc };
        case ".xlsx":
            return { typeKey: "xlsx", badge: "XLSX", canOpen: false, svg: DOC_SVG_ICONS.sheet };
        case ".pptx":
            return { typeKey: "pptx", badge: "PPTX", canOpen: false, svg: DOC_SVG_ICONS.slides };
        default:
            return { typeKey: "file", badge: "FILE", canOpen: false, svg: DOC_SVG_ICONS.file };
    }
}

const YOUTUBE_ALLOWED_HOSTS = new Set([
    "youtube.com",
    "www.youtube.com",
    "m.youtube.com",
    "youtu.be",
    "www.youtu.be",
    "youtube-nocookie.com",
    "www.youtube-nocookie.com"
]);
const YOUTUBE_VIDEO_ID_REGEX = /^[A-Za-z0-9_-]{11}$/;

function parseYouTubeTimestamp(timeParam) {
    if (!timeParam || typeof timeParam !== "string") return null;
    const clean = timeParam.trim().toLowerCase();
    if (/^\d+$/.test(clean)) return parseInt(clean, 10);
    const match = clean.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?$/);
    if (!match) return null;
    const hours = parseInt(match[1] || "0", 10);
    const minutes = parseInt(match[2] || "0", 10);
    const seconds = parseInt(match[3] || "0", 10);
    const total = hours * 3600 + minutes * 60 + seconds;
    return total > 0 ? total : null;
}

function parseYouTubeVideo(text) {
    if (!text || typeof text !== "string") return null;
    const urlRegex = /(?:https?:\/\/[^\s<>"'`]+|(?:\b(?:www\.|m\.)?youtube(?:-nocookie)?\.com\/[^\s<>"'`]+|\byoutu\.be\/[^\s<>"'`]+))/gi;
    const matches = text.match(urlRegex);
    if (!matches) return null;

    for (const rawMatch of matches) {
        const cleanUrl = rawMatch.replace(/[.,!?:;)\]"']+$/, "");
        if (!cleanUrl) continue;

        let candidateUrl = cleanUrl;
        if (!/^https?:\/\//i.test(candidateUrl)) {
            candidateUrl = "https://" + candidateUrl;
        }

        let urlObj;
        try {
            urlObj = new URL(candidateUrl);
        } catch (_) {
            continue;
        }

        if (urlObj.protocol !== "http:" && urlObj.protocol !== "https:") {
            continue;
        }

        const hostname = urlObj.hostname.toLowerCase();
        if (!YOUTUBE_ALLOWED_HOSTS.has(hostname)) {
            continue;
        }

        let candidateId = "";
        let isShort = false;
        const parts = urlObj.pathname.split("/").filter(Boolean);

        if (hostname === "youtu.be" || hostname === "www.youtu.be") {
            candidateId = parts[0] || "";
            isShort = false;
        } else {
            if (parts[0] === "shorts") {
                candidateId = parts[1] || "";
                isShort = true;
            } else if (parts[0] === "embed") {
                candidateId = parts[1] || "";
                isShort = false;
            } else if (parts[0] === "watch" || urlObj.pathname === "/watch") {
                candidateId = urlObj.searchParams.get("v") || "";
                isShort = false;
            }
        }

        if (!candidateId || !YOUTUBE_VIDEO_ID_REGEX.test(candidateId)) {
            continue;
        }

        const rawTime = urlObj.searchParams.get("t") || urlObj.searchParams.get("start");
        const startSec = parseYouTubeTimestamp(rawTime);
        const startParam = startSec ? `&start=${startSec}` : "";

        return {
            videoId: candidateId,
            isShort: isShort,
            url: candidateUrl,
            embedUrl: `https://www.youtube-nocookie.com/embed/${candidateId}?autoplay=1&rel=0${startParam}`,
            thumbnailUrl: isShort
                ? `https://i.ytimg.com/vi/${candidateId}/oardefault.jpg`
                : `https://i.ytimg.com/vi/${candidateId}/hqdefault.jpg`,
            watchUrl: isShort
                ? `https://www.youtube.com/shorts/${candidateId}`
                : `https://www.youtube.com/watch?v=${candidateId}${startSec ? `&t=${startSec}s` : ""}`
        };
    }

    return null;
}

function resetViewportScroll() {
    if (typeof window !== "undefined") {
        if (typeof window.scrollTo === "function" && (window.scrollY !== 0 || window.scrollX !== 0)) {
            window.scrollTo(0, 0);
        }
    }
    if (typeof document !== "undefined") {
        if (document.documentElement && (document.documentElement.scrollTop !== 0 || document.documentElement.scrollLeft !== 0)) {
            document.documentElement.scrollTop = 0;
            document.documentElement.scrollLeft = 0;
        }
        if (document.body && (document.body.scrollTop !== 0 || document.body.scrollLeft !== 0)) {
            document.body.scrollTop = 0;
            document.body.scrollLeft = 0;
        }
    }
}

if (typeof window !== "undefined") {
    window.parseUtcTimestamp = parseUtcTimestamp;
    window.formatConversationTimestamp = formatConversationTimestamp;
    window.formatCompactMessageTime = formatCompactMessageTime;
    window.formatDateSeparator = formatDateSeparator;
    window.resetViewportScroll = resetViewportScroll;
    window.getMessageDocTypeDetails = getMessageDocTypeDetails;
    window.isMobileComposerEnvironment = isMobileComposerEnvironment;
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        parseUtcTimestamp,
        escapeHtml,
        sanitizeMediaUrl,
        formatMessageTimestamp,
        formatCompactMessageTime,
        formatConversationTimestamp,
        formatDateSeparator,
        formatLastSeen,
        showToast,
        isMobileComposerEnvironment,
        handleEnter,
        formatFileSize,
        seedSecureMediaCache,
        revokeSecureMediaCache,
        fetchSecureMediaBlobUrl,
        getDocTypeDetails,
        getMessageDocTypeDetails,
        parseYouTubeVideo,
        parseYouTubeTimestamp,
        resetViewportScroll
    };
}


