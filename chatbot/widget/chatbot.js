//AI Security Tutor — Client-side Logic

(function () {
    'use strict';

    var toggle = document.getElementById('chatbot-toggle');
    var panel = document.getElementById('chatbot-panel');
    var messages = document.getElementById('chatbot-messages');
    var input = document.getElementById('chatbot-input');
    var sendBtn = document.getElementById('chatbot-send');
    var closeBtn = panel ? panel.querySelector('.chatbot-close') : null;
    var dragHandle = document.getElementById('chatbot-drag-handle');

    if (!toggle || !panel) return;

    var page = toggle.dataset.page || 'Unknown Page';
    var mode = toggle.dataset.mode || 'vulnerable';
    var isOpen = false;
    var sending = false;
    var history = [];

    //welcome text
    var welcomeText = mode === 'vulnerable'
        ? '**AI Security Tutor** ready.\n\nI can explain every vulnerability on **' + page + '**, show exact exploit payloads, and walk through the vulnerable source code.\n\nTry:\n- "What vulnerabilities are on this page?"\n- "Show me the SQL injection payload"\n- "Why is this code vulnerable?"'
        : '**AI Security Tutor** ready.\n\nI can explain every security protection on **' + page + '**, show the secure code, and compare it to the vulnerable version.\n\nTry:\n- "What protections are active here?"\n- "Show me the secure code"\n- "Why does this stop XSS?"';

    //minimal markdown renderer
    function esc(str) {
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function renderMd(raw) {
        //escape all html first, then apply markdown because the tutor's answers contain live XSS payloads (e.g. <img src=x onerror=alert(1)>) that must show as text, not run
        var s = esc(raw);
        //fenced code blocks (content is already escaped)
        s = s.replace(/```[\w]*\n?([\s\S]*?)```/g, function(_, code) {
            return '<pre><code>' + code.trim() + '</code></pre>';
        });
        //inline code (already escaped)
        s = s.replace(/`([^`\n]+)`/g, function(_, c) { return '<code>' + c + '</code>'; });
        //bold
        s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
        //list items starting with "- "
        s = s.replace(/^- (.+)$/gm, '<li>$1</li>');
        //wrap consecutive <li> in <ul>
        s = s.replace(/(<li>(?:.|\n)*?<\/li>(?:\n<li>(?:.|\n)*?<\/li>)*)/g, '<ul>$1</ul>');
        //double newline → paragraph break
        s = s.replace(/\n\n/g, '<br><br>');
        s = s.replace(/\n/g, '<br>');
        return s;
    }

    //message helpers
    function addMsg(role, content, markdown) {
        var div = document.createElement('div');
        div.className = 'chatbot-msg chatbot-msg-' + role;
        div.innerHTML = markdown ? renderMd(content) : esc(content);
        messages.appendChild(div);
        messages.scrollTop = messages.scrollHeight;
        return div;
    }

    function showSpinner() {
        var div = document.createElement('div');
        div.id = 'chatbot-spinner';
        div.className = 'chatbot-msg chatbot-msg-assistant chatbot-loading';
        div.innerHTML = '<span></span><span></span><span></span>';
        messages.appendChild(div);
        messages.scrollTop = messages.scrollHeight;
    }

    function removeSpinner() {
        var el = document.getElementById('chatbot-spinner');
        if (el) el.remove();
    }

    //end message
    function send() {
        var text = input.value.trim();
        if (!text || sending) return;

        sending = true;
        sendBtn.disabled = true;
        input.value = '';
        input.style.height = 'auto';

        addMsg('user', text, false);
        history.push({ role: 'user', content: text });
        showSpinner();

        fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: text, page: page, history: history }),
        })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            removeSpinner();
            var reply = data.response || data.error || 'Something went wrong — please try again.';
            addMsg('assistant', reply, true);
            history.push({ role: 'assistant', content: reply });
            if (history.length > 20) history = history.slice(-20);
        })
        .catch(function() {
            removeSpinner();
            addMsg('assistant', 'Network error. Is the server running?', false);
        })
        .finally(function() {
            sending = false;
            sendBtn.disabled = false;
            input.focus();
        });
    }

    //panel open / close
    function openPanel() {
        isOpen = true;
        panel.classList.add('is-open');
        toggle.classList.add('is-open');
        toggle.setAttribute('aria-expanded', 'true');
        panel.setAttribute('aria-hidden', 'false');
        if (messages.children.length === 0) {
            addMsg('assistant', welcomeText, true);
        }
        input.focus();
    }

    function closePanel() {
        isOpen = false;
        panel.classList.remove('is-open');
        toggle.classList.remove('is-open');
        toggle.setAttribute('aria-expanded', 'false');
        panel.setAttribute('aria-hidden', 'true');
    }

    //drag-to-move
    var dragging = false;
    var dragOriginX, dragOriginY, panelOriginLeft, panelOriginTop;

    function startDrag(e) {
        //don't drag if close button was clicked
        if (e.target === closeBtn || (closeBtn && closeBtn.contains(e.target))) return;
        if (!isOpen) return;

        dragging = true;
        var touch = e.touches ? e.touches[0] : e;
        dragOriginX = touch.clientX;
        dragOriginY = touch.clientY;

        //convert current CSS position to explicit left/top
        var rect = panel.getBoundingClientRect();
        panelOriginLeft = rect.left;
        panelOriginTop = rect.top;

        panel.style.left = rect.left + 'px';
        panel.style.top = rect.top + 'px';
        panel.style.bottom = 'auto';
        panel.style.right = 'auto';
        panel.style.transition = 'opacity 0.2s, transform 0.2s'; //keep fade but remove position transition
        dragHandle.style.cursor = 'grabbing';
        e.preventDefault();
    }

    function onDrag(e) {
        if (!dragging) return;
        var touch = e.touches ? e.touches[0] : e;
        var dx = touch.clientX - dragOriginX;
        var dy = touch.clientY - dragOriginY;

        var newLeft = panelOriginLeft + dx;
        var newTop = panelOriginTop + dy;

        //clamp to viewport
        newLeft = Math.max(0, Math.min(window.innerWidth - panel.offsetWidth, newLeft));
        newTop = Math.max(0, Math.min(window.innerHeight - panel.offsetHeight, newTop));

        panel.style.left = newLeft + 'px';
        panel.style.top = newTop + 'px';
    }

    function endDrag() {
        if (!dragging) return;
        dragging = false;
        dragHandle.style.cursor = 'grab';
    }

    dragHandle.addEventListener('mousedown', startDrag);
    document.addEventListener('mousemove', onDrag);
    document.addEventListener('mouseup', endDrag);

    //touch support
    dragHandle.addEventListener('touchstart', startDrag, { passive: false });
    document.addEventListener('touchmove', onDrag, { passive: false });
    document.addEventListener('touchend', endDrag);

    //auto-resize textarea
    input.addEventListener('input', function() {
        this.style.height = 'auto';
        this.style.height = Math.min(this.scrollHeight, 110) + 'px';
    });

    //event wiring
    toggle.addEventListener('click', function() { isOpen ? closePanel() : openPanel(); });
    closeBtn.addEventListener('click', closePanel);
    sendBtn.addEventListener('click', send);

    input.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            send();
        }
    });

    //close on outside click (but not drags)
    document.addEventListener('mousedown', function(e) {
        if (isOpen && !panel.contains(e.target) && !toggle.contains(e.target)) {
            closePanel();
        }
    });

    document.addEventListener('keydown', function(e) {
        if (e.key === 'Escape' && isOpen) closePanel();
    });

})();
