let isInitialSidebarLoad = true;

function resetSidebarInitialLoadState() {
    isInitialSidebarLoad = true;
}

function renderConversationSkeletons(container) {
    if (!container) return;
    container.innerHTML = "";
    for (let i = 0; i < 5; i++) {
        const skel = document.createElement("div");
        skel.className = "conversation-skeleton-item";
        skel.setAttribute("aria-hidden", "true");

        const avatarWrap = document.createElement("div");
        avatarWrap.className = "skeleton-avatar";

        const info = document.createElement("div");
        info.className = "skeleton-info";

        const topRow = document.createElement("div");
        topRow.className = "skeleton-row-top";
        const nameLine = document.createElement("div");
        nameLine.className = "skeleton-line skeleton-name";
        const timeLine = document.createElement("div");
        timeLine.className = "skeleton-line skeleton-time";
        topRow.appendChild(nameLine);
        topRow.appendChild(timeLine);

        const bottomRow = document.createElement("div");
        bottomRow.className = "skeleton-row-bottom";
        const prevLine = document.createElement("div");
        prevLine.className = "skeleton-line skeleton-preview";
        bottomRow.appendChild(prevLine);

        info.appendChild(topRow);
        info.appendChild(bottomRow);

        skel.appendChild(avatarWrap);
        skel.appendChild(info);
        container.appendChild(skel);
    }
}

function renderConversationEmptyState(container) {
    if (!container) return;
    container.innerHTML = "";

    const wrap = document.createElement("div");
    wrap.className = "conversation-empty-state";

    const iconDiv = document.createElement("div");
    iconDiv.className = "conversation-empty-icon";
    iconDiv.setAttribute("aria-hidden", "true");
    iconDiv.innerHTML = `
        <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"></path>
        </svg>
    `;

    const titleDiv = document.createElement("div");
    titleDiv.className = "conversation-empty-title";
    titleDiv.textContent = "Your conversations will appear here";

    const descDiv = document.createElement("div");
    descDiv.className = "conversation-empty-desc";
    descDiv.textContent = "Start messaging by finding friends in the People section.";

    wrap.appendChild(iconDiv);
    wrap.appendChild(titleDiv);
    wrap.appendChild(descDiv);
    container.appendChild(wrap);
}

function switchTab(tabName) {
    currentTab = tabName;
    if (typeof AppState !== 'undefined') {
        AppState.currentTab = tabName;
    }
    
    // Update UI Tabs
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    const tabBtn = document.getElementById(`tab-${tabName}`);
    if (tabBtn) tabBtn.classList.add('active');

    // Show/Hide Search
    const searchBox = document.getElementById("search-container");
    if (searchBox) {
        if (tabName === 'people') {
            searchBox.style.display = 'block';
        } else {
            searchBox.style.display = 'none';
        }
    }

    // Keep primary navigation in sync when switching between 'chats' and 'people'
    if (tabName === 'chats' || tabName === 'people') {
        if (typeof AppState !== 'undefined') {
            AppState.currentSection = tabName;
        }
        if (typeof currentSection !== 'undefined') {
            currentSection = tabName;
        }
        if (typeof updateNavigationUI === 'function') {
            updateNavigationUI(tabName);
        }
    }

    // Reload the list
    loadSidebar();
}

async function loadSidebar() {
    if (!token) return;

    // Show skeletons on initial list load only, and only if container is currently empty
    const list = document.getElementById("list-area");
    if (isInitialSidebarLoad && currentTab === 'chats' && list && (!list.children || list.children.length === 0)) {
        renderConversationSkeletons(list);
    }

    // Capture active session generation and username before dispatching async network requests
    const capturedGeneration = typeof getSessionGeneration === 'function'
        ? getSessionGeneration()
        : (typeof AppState !== 'undefined' && typeof AppState.sessionGeneration === 'number' ? AppState.sessionGeneration : 0);
    const capturedUser = typeof currentUser !== 'undefined'
        ? currentUser
        : (typeof AppState !== 'undefined' ? AppState.currentUser : null);

    // fetch data
    const [reqRes, friendRes, convRes] = await Promise.all([
        fetch("/friends/requests", {headers: {"Authorization": `Bearer ${token}`}}),
        fetch("/friends", {headers: {"Authorization": `Bearer ${token}`}}),
        fetch("/conversations", {headers: {"Authorization": `Bearer ${token}`}})
    ]);

    // Session generation guard: discard stale responses if session changed or user logged out during fetch
    if (typeof isSessionValid === 'function') {
        if (!isSessionValid(capturedGeneration, capturedUser)) {
            return;
        }
    } else {
        const activeUser = typeof currentUser !== 'undefined' ? currentUser : (typeof AppState !== 'undefined' ? AppState.currentUser : null);
        if (!token || activeUser !== capturedUser) {
            return;
        }
    }

    if (!reqRes.ok || !friendRes.ok) return;

    const requests = await reqRes.json();
    const friends = await friendRes.json();

    // Final verification before committing to memory and rendering UI
    if (typeof isSessionValid === 'function' && !isSessionValid(capturedGeneration, capturedUser)) {
        return;
    }

    const convMap = {};
    if (convRes && convRes.ok) {
        const conversations = await convRes.json();
        if (Array.isArray(conversations)) {
            conversations.forEach(c => {
                convMap[c.username] = c;
            });
        }
    }

    friends.forEach(f => {
        const conv = convMap[f.username];
        f.unread_count = (currentFriend === f.username) ? 0 : ((conv && typeof conv.unread_count === "number") ? conv.unread_count : 0);
        f.last_message = conv ? conv.last_message : null;
        f.last_message_time = conv ? conv.last_message_time : null;
    });

    window.cachedFriends = friends;
    if (typeof updateHomeStats === 'function') {
        updateHomeStats();
    }

    const selectedFriend = friends.find(f => f.username === currentFriend);
    if (selectedFriend) updateChatStatus(selectedFriend);

    if (!list) return;

    // === RENDER LOGIC BASED ON TAB ===
    
    if (currentTab === 'chats') {
        if (friends.length === 0) {
            renderConversationEmptyState(list);
            isInitialSidebarLoad = false;
            return;
        }

        // Check if existing items in #list-area can be updated in-place
        const existingItems = list.querySelectorAll(".item.conversation-item");
        const canUpdateInPlace = !isInitialSidebarLoad &&
            existingItems.length === friends.length &&
            Array.from(existingItems).every((item, idx) => item.dataset.username === friends[idx].username);

        if (canUpdateInPlace) {
            friends.forEach(f => updateConversationRowInPlace(list, f));
        } else {
            const prevScrollTop = list.scrollTop;
            list.innerHTML = "";
            friends.forEach(f => renderConversationItem(list, f));
            list.scrollTop = prevScrollTop;
        }
        isInitialSidebarLoad = false;

    } else if (currentTab === 'people') {
        const prevScrollTop = list.scrollTop;
        list.innerHTML = "";

        // 1. Friend Requests
        if (requests.length > 0) {
            const reqTitle = document.createElement("div");
            reqTitle.className = "section-title";
            reqTitle.textContent = `Requests (${requests.length})`;
            list.appendChild(reqTitle);
            requests.forEach(r => renderFriendRequestItem(list, r));
        }

        // 2. All Friends (Directory)
        const contactsTitle = document.createElement("div");
        contactsTitle.className = "section-title";
        contactsTitle.textContent = "Your Contacts";
        list.appendChild(contactsTitle);
        friends.forEach(f => renderFriendItem(list, f));
        list.scrollTop = prevScrollTop;
    }
}

function renderFriendRequestItem(container, r) {
    const div = document.createElement("div");
    div.className = "item friend-request-item";

    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.style.background = "#d9534f";
    avatar.style.border = "none";
    avatar.textContent = "!";

    const info = document.createElement("div");
    info.className = "info";
    const nameSpan = document.createElement("span");
    nameSpan.className = "name";
    nameSpan.textContent = r.username || "";
    info.appendChild(nameSpan);

    const acceptBtn = document.createElement("button");
    acceptBtn.className = "action-btn";
    acceptBtn.style.background = "#28a745";
    acceptBtn.textContent = "Accept";
    acceptBtn.addEventListener("click", () => acceptRequest(r.request_id));

    div.appendChild(avatar);
    div.appendChild(info);
    div.appendChild(acceptBtn);
    container.appendChild(div);
    return div;
}

function renderSearchResultItem(container, item) {
    const div = document.createElement("div");
    div.className = "item search-result-item";

    const avatarDiv = document.createElement("div");
    avatarDiv.className = "avatar";
    const sanitizedPic = sanitizeMediaUrl(item.profile_picture);
    if (sanitizedPic) {
        const img = document.createElement("img");
        img.alt = "";
        img.style.width = "100%";
        img.style.height = "100%";
        img.style.objectFit = "cover";
        img.style.borderRadius = "50%";
        avatarDiv.appendChild(img);
        if (sanitizedPic.startsWith("http://") || sanitizedPic.startsWith("https://") || sanitizedPic.startsWith("blob:") || sanitizedPic.startsWith("data:")) {
            img.src = sanitizedPic;
        } else if (typeof fetchSecureMediaBlobUrl === "function") {
            fetchSecureMediaBlobUrl(sanitizedPic).then(blobUrl => {
                if (blobUrl) img.src = blobUrl;
            });
        } else {
            img.src = sanitizedPic;
        }
    } else {
        const initial = (item.username && item.username.length > 0) ? item.username[0].toUpperCase() : "?";
        avatarDiv.textContent = initial;
    }

    const infoDiv = document.createElement("div");
    infoDiv.className = "info";
    const nameSpan = document.createElement("span");
    nameSpan.className = "name";
    nameSpan.textContent = item.display_name || item.username || "";
    infoDiv.appendChild(nameSpan);

    if (item.about) {
        const aboutSpan = document.createElement("span");
        aboutSpan.className = "status";
        aboutSpan.style.opacity = "0.7";
        aboutSpan.style.fontSize = "11px";
        aboutSpan.textContent = item.about;
        infoDiv.appendChild(aboutSpan);
    }

    div.appendChild(avatarDiv);
    div.appendChild(infoDiv);

    if (item.status === "none") {
        const addBtn = document.createElement("button");
        addBtn.className = "action-btn";
        addBtn.textContent = "Add";
        addBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            addFriend(item.username);
        });
        div.appendChild(addBtn);
    } else if (item.status === "pending") {
        const sentSpan = document.createElement("span");
        sentSpan.className = "status";
        sentSpan.textContent = "Sent";
        div.appendChild(sentSpan);
    } else {
        const friendSpan = document.createElement("span");
        friendSpan.className = "status";
        friendSpan.textContent = "Friend";
        div.appendChild(friendSpan);
        div.onclick = () => {
            startChat({
                username: item.username,
                display_name: item.display_name,
                profile_picture: item.profile_picture,
                is_online: item.is_online || false
            }, div);
        };
    }

    container.appendChild(div);
    return div;
}

async function handleSearch(e) {
    const query = e.target.value;
    if (!query) return loadSidebar(); 

    const capturedGeneration = typeof getSessionGeneration === 'function' ? getSessionGeneration() : 0;
    const capturedUser = typeof currentUser !== 'undefined' ? currentUser : null;

    const res = await fetch(`/search?query=${query}`, {headers: {"Authorization": `Bearer ${token}`}});
    if (typeof isSessionValid === 'function' && !isSessionValid(capturedGeneration, capturedUser)) {
        return;
    }
    const results = await res.json();
    if (typeof isSessionValid === 'function' && !isSessionValid(capturedGeneration, capturedUser)) {
        return;
    }
    const list = document.getElementById("list-area");
    list.innerHTML = "";

    if (results.length === 0) {
        const emptyDiv = document.createElement("div");
        emptyDiv.style.padding = "20px";
        emptyDiv.style.textAlign = "center";
        emptyDiv.style.color = "#666";
        emptyDiv.textContent = "No users found";
        list.appendChild(emptyDiv);
        return;
    }

    results.forEach(item => {
        renderSearchResultItem(list, item);
    });
}

function updateSidebarUnread(username, count) {
    const unread = Math.max(0, parseInt(count, 10) || 0);
    document.querySelectorAll(`.item[data-username="${username}"]`).forEach(div => {
        const badge = div.querySelector(".unread-badge");
        if (badge) {
            badge.textContent = unread;
            badge.style.display = unread > 0 ? "" : "none";
        }
    });
}

function renderConversationItem(container, f) {
    const div = document.createElement("div");
    div.className = "item conversation-item";
    div.dataset.username = f.username || "";
    if (currentFriend === f.username) div.classList.add("active");

    const fallbackAvatar = `https://api.dicebear.com/7.x/notionists/svg?seed=${encodeURIComponent(f.username || "")}&backgroundColor=b6e3f4,c0aede,d1d4f9`;
    const rawPic = sanitizeMediaUrl(f.profile_picture);
    const displayName = f.display_name || f.username || "";
    const isOnline = Boolean(f.is_online);
    const unreadCount = (currentFriend === f.username) ? 0 : (f.unread_count || 0);
    if (unreadCount > 0) {
        div.classList.add("has-unread");
    }

    // 1. Avatar Container with Online Indicator Dot
    const avatarWrap = document.createElement("div");
    avatarWrap.className = "conversation-avatar-wrap";

    const avatarDiv = document.createElement("div");
    avatarDiv.className = "avatar";
    const img = document.createElement("img");
    img.alt = "";
    img.style.width = "100%";
    img.style.height = "100%";
    img.style.objectFit = "cover";
    img.style.borderRadius = "50%";
    avatarDiv.appendChild(img);

    if (!rawPic) {
        img.src = fallbackAvatar;
    } else if (rawPic.startsWith("http://") || rawPic.startsWith("https://") || rawPic.startsWith("blob:") || rawPic.startsWith("data:")) {
        img.src = rawPic;
    } else if (typeof fetchSecureMediaBlobUrl === "function") {
        img.src = fallbackAvatar;
        fetchSecureMediaBlobUrl(rawPic).then(blobUrl => {
            if (blobUrl) img.src = blobUrl;
        });
    } else {
        img.src = rawPic;
    }

    const onlineDot = document.createElement("span");
    onlineDot.className = "online-indicator";
    onlineDot.setAttribute("aria-label", "Online");
    if (!isOnline) {
        onlineDot.style.display = "none";
    }

    avatarWrap.appendChild(avatarDiv);
    avatarWrap.appendChild(onlineDot);

    // 2. Info Container with Two-Line Layout
    const infoDiv = document.createElement("div");
    infoDiv.className = "info conversation-info";

    // Top line: Name + Timestamp
    const topRow = document.createElement("div");
    topRow.className = "conversation-row-top";

    const nameSpan = document.createElement("span");
    nameSpan.className = "name conversation-name";
    nameSpan.textContent = displayName;

    const timeSpan = document.createElement("span");
    timeSpan.className = "conversation-time";
    const formattedTime = typeof formatConversationTimestamp === "function"
        ? formatConversationTimestamp(f.last_message_time)
        : (window.formatConversationTimestamp ? window.formatConversationTimestamp(f.last_message_time) : "");
    timeSpan.textContent = formattedTime;

    topRow.appendChild(nameSpan);
    topRow.appendChild(timeSpan);

    // Bottom line: Preview + Unread Badge
    const bottomRow = document.createElement("div");
    bottomRow.className = "conversation-row-bottom";

    const previewSpan = document.createElement("span");
    previewSpan.className = "conversation-preview";
    if (f.last_message) {
        previewSpan.textContent = f.last_message;
    } else {
        previewSpan.textContent = "Start a conversation";
        previewSpan.classList.add("empty");
    }

    const badgeSpan = document.createElement("span");
    badgeSpan.className = "unread-badge";
    if (unreadCount <= 0) {
        badgeSpan.style.display = "none";
    }
    badgeSpan.textContent = String(unreadCount);

    bottomRow.appendChild(previewSpan);
    bottomRow.appendChild(badgeSpan);

    infoDiv.appendChild(topRow);
    infoDiv.appendChild(bottomRow);

    div.appendChild(avatarWrap);
    div.appendChild(infoDiv);

    div.onclick = () => startChat(f, div);
    container.appendChild(div);
    return div;
}

function updateConversationRowInPlace(container, f) {
    const div = container.querySelector(`.item.conversation-item[data-username="${f.username}"]`);
    if (!div) return;

    div.classList.toggle("active", currentFriend === f.username);

    const isOnline = Boolean(f.is_online);
    const onlineDot = div.querySelector(".online-indicator");
    if (onlineDot) {
        onlineDot.style.display = isOnline ? "" : "none";
    }

    const displayName = f.display_name || f.username || "";
    const nameSpan = div.querySelector(".conversation-name");
    if (nameSpan && nameSpan.textContent !== displayName) {
        nameSpan.textContent = displayName;
    }

    const timeSpan = div.querySelector(".conversation-time");
    const formattedTime = typeof formatConversationTimestamp === "function"
        ? formatConversationTimestamp(f.last_message_time)
        : (window.formatConversationTimestamp ? window.formatConversationTimestamp(f.last_message_time) : "");
    if (timeSpan && timeSpan.textContent !== formattedTime) {
        timeSpan.textContent = formattedTime;
    }

    const previewSpan = div.querySelector(".conversation-preview");
    const hasNoMessage = !f.last_message;
    const previewText = f.last_message ? f.last_message : "Start a conversation";
    if (previewSpan) {
        if (previewSpan.textContent !== previewText) {
            previewSpan.textContent = previewText;
        }
        previewSpan.classList.toggle("empty", hasNoMessage);
    }

    const unreadCount = (currentFriend === f.username) ? 0 : (f.unread_count || 0);
    const badgeSpan = div.querySelector(".unread-badge");
    if (badgeSpan) {
        badgeSpan.textContent = String(unreadCount);
        badgeSpan.style.display = unreadCount > 0 ? "" : "none";
    }
    div.classList.toggle("has-unread", unreadCount > 0);

    div.onclick = () => startChat(f, div);
}

function renderFriendItem(container, f) {
    // Context-aware dispatch: If rendering into #list-area during 'chats' tab, use conversation row
    if (container && container.id === "list-area" && currentTab === "chats") {
        return renderConversationItem(container, f);
    }

    // Otherwise render standard People directory contact row (preserving people.js and people tab)
    const div = document.createElement("div");
    div.className = "item";
    div.dataset.username = f.username || "";
    if (currentTab === 'chats' && currentFriend === f.username) div.classList.add("active");

    const fallbackAvatar = `https://api.dicebear.com/7.x/notionists/svg?seed=${encodeURIComponent(f.username || "")}&backgroundColor=b6e3f4,c0aede,d1d4f9`;
    const rawPic = sanitizeMediaUrl(f.profile_picture);
    const displayName = f.display_name || f.username || "";
    
    // Use Backend "is_online" truth
    const isOnline = f.is_online; 
    const seenText = isOnline ? "Online" : formatLastSeen(f.last_seen);
    const unreadCount = (currentFriend === f.username) ? 0 : (f.unread_count || 0);

    const avatarDiv = document.createElement("div");
    avatarDiv.className = "avatar";
    const img = document.createElement("img");
    img.alt = "";
    img.style.width = "100%";
    img.style.height = "100%";
    img.style.objectFit = "cover";
    img.style.borderRadius = "50%";
    avatarDiv.appendChild(img);

    if (!rawPic) {
        img.src = fallbackAvatar;
    } else if (rawPic.startsWith("http://") || rawPic.startsWith("https://") || rawPic.startsWith("blob:") || rawPic.startsWith("data:")) {
        img.src = rawPic;
    } else if (typeof fetchSecureMediaBlobUrl === "function") {
        img.src = fallbackAvatar;
        fetchSecureMediaBlobUrl(rawPic).then(blobUrl => {
            if (blobUrl) img.src = blobUrl;
        });
    } else {
        img.src = rawPic;
    }

    const infoDiv = document.createElement("div");
    infoDiv.className = "info";
    const nameSpan = document.createElement("span");
    nameSpan.className = "name";
    nameSpan.textContent = displayName;

    const statusSpan = document.createElement("span");
    statusSpan.className = `status ${isOnline ? 'online' : ''}`;
    statusSpan.textContent = seenText;

    infoDiv.appendChild(nameSpan);
    infoDiv.appendChild(statusSpan);

    const badgeSpan = document.createElement("span");
    badgeSpan.className = "unread-badge";
    if (unreadCount <= 0) {
        badgeSpan.style.display = "none";
    }
    badgeSpan.textContent = String(unreadCount);

    div.appendChild(avatarDiv);
    div.appendChild(infoDiv);
    div.appendChild(badgeSpan);

    div.onclick = () => startChat(f, div);
    container.appendChild(div);
    return div;
}

async function addFriend(username) {
    await fetch(`/friends/request/${username}`, { method: "POST", headers: {"Authorization": `Bearer ${token}`}} );
    showToast(`Request sent to ${username}`, "success");
    const peopleSearchInput = document.getElementById("people-search-input");
    if (peopleSearchInput && peopleSearchInput.value.trim() && typeof executePeopleSearch === "function") {
        executePeopleSearch(peopleSearchInput.value.trim());
    }
    const sidebarSearchInput = document.getElementById("search-input");
    if (sidebarSearchInput && sidebarSearchInput.value.trim()) {
        handleSearch({target: {value: sidebarSearchInput.value}});
    }
}

async function acceptRequest(id) {
    await fetch(`/friends/accept/${id}`, { method: "POST", headers: {"Authorization": `Bearer ${token}`} });
    showToast("Friend added!", "success");
    loadSidebar();
    if (typeof loadPeopleWorkspace === "function") {
        loadPeopleWorkspace();
    }
}

// Global exposure
window.renderConversationItem = renderConversationItem;
window.renderFriendItem = renderFriendItem;
window.renderFriendRequestItem = renderFriendRequestItem;
window.renderSearchResultItem = renderSearchResultItem;
window.addFriend = addFriend;
window.acceptRequest = acceptRequest;
window.resetSidebarInitialLoadState = resetSidebarInitialLoadState;
