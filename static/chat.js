/**
 * ReconForge Contextual AI Copilot Chat Client
 * Universal component shared across all application pages.
 */

(function () {
  'use strict';

  // Global Chat State
  const state = {
    isOpen: false,
    activeSessionId: null,
    sessions: {}, // id -> { id, type, title, subtitle, data, messages: [], isLoading: false }
  };

  /**
   * Safe HTML Escaping
   */
  function escapeHtml(str) {
    if (str == null) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /**
   * Simple Safe Markdown Parser for AI Responses
   */
  function formatMarkdown(text) {
    if (!text) return '';
    let out = escapeHtml(text);

    // Fenced code blocks ```lang ... ```
    out = out.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, function (_, lang, code) {
      const codeId = 'code_' + Math.random().toString(36).substring(2, 9);
      return `<pre><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:10px;color:#64748b;"><span>${escapeHtml(lang || 'code')}</span><button onclick="window.rfCopyText('${codeId}')" style="background:#0f1f33;border:1px solid #1e3857;color:#38bdf8;border-radius:3px;padding:2px 6px;cursor:pointer;font-size:10px;">Copy</button></div><code id="${codeId}">${code}</code></pre>`;
    });

    // Inline code `code`
    out = out.replace(/`([^`]+)`/g, '<code>$1</code>');

    // Bold **text**
    out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');

    // Italic *text*
    out = out.replace(/\*([^*]+)\*/g, '<em>$1</em>');

    // Bullet lists
    const lines = out.split('\n');
    let inList = false;
    const formattedLines = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*[-*]\s+(.*)/.test(line)) {
        if (!inList) {
          formattedLines.push('<ul>');
          inList = true;
        }
        formattedLines.push('<li>' + line.replace(/^\s*[-*]\s+/, '') + '</li>');
      } else {
        if (inList) {
          formattedLines.push('</ul>');
          inList = false;
        }
        if (line.trim().length > 0) {
          formattedLines.push('<p>' + line + '</p>');
        }
      }
    }
    if (inList) formattedLines.push('</ul>');

    return formattedLines.join('');
  }

  // Copy code helper on window
  window.rfCopyText = function (elementId) {
    const el = document.getElementById(elementId);
    if (!el) return;
    const text = el.innerText || el.textContent;
    navigator.clipboard.writeText(text).then(() => {
      if (typeof window.showToast === 'function') {
        window.showToast('Code copied to clipboard!', 'success');
      } else {
        alert('Copied to clipboard!');
      }
    });
  };

  /**
   * Build or Ensure Chat DOM Elements Exist
   */
  function ensureDOM() {
    if (document.getElementById('rf-chat-drawer')) return;

    // 1. Drawer HTML
    const drawer = document.createElement('div');
    drawer.id = 'rf-chat-drawer';
    drawer.innerHTML = `
      <div class="rf-chat-header">
        <div class="rf-chat-header-title">
          <span class="rf-status-dot"></span>
          <span>AI Security Copilot</span>
        </div>
        <div class="rf-chat-header-actions">
          <button class="rf-chat-btn-icon" title="Minimize Drawer" onclick="window.toggleChatDrawer(false)">&#x2014;</button>
          <button class="rf-chat-btn-icon" title="Close Drawer" onclick="window.toggleChatDrawer(false)">&times;</button>
        </div>
      </div>

      <!-- Scoped Session Tabs -->
      <div id="rf-chat-tabs" class="rf-chat-tabs-bar"></div>

      <!-- Item Context Snapshot -->
      <div id="rf-chat-context" class="rf-chat-context-banner">
        <div class="rf-context-top">
          <span id="rf-ctx-badge" class="rf-context-badge">ITEM CONTEXT</span>
          <button class="rf-context-details-toggle" onclick="window.toggleContextDetails()">Details &#x25BE;</button>
        </div>
        <div id="rf-ctx-title" class="rf-context-title">No item selected</div>
        <div id="rf-ctx-details" class="rf-context-details-body"></div>
      </div>

      <!-- Messages Area -->
      <div id="rf-chat-messages" class="rf-chat-messages">
        <div style="text-align:center;padding:40px 20px;color:#64748b;font-size:12px;">
          Click "Chat" next to any finding, endpoint, secret, or asset to launch an AI consultation.
        </div>
      </div>

      <!-- Quick Prompt Suggestion Chips -->
      <div class="rf-chat-prompts">
        <span class="rf-prompt-chip" onclick="window.sendSuggestedPrompt('How do I verify this manually step-by-step?')">&#x1F3AF; Manual Verify</span>
        <span class="rf-prompt-chip" onclick="window.sendSuggestedPrompt('Provide an exact curl command and exploit payload to test this.')">&#x26A1; Curl PoC</span>
        <span class="rf-prompt-chip" onclick="window.sendSuggestedPrompt('Could this be a false positive? What signals should I check?')">&#x1F50D; False Positive?</span>
        <span class="rf-prompt-chip" onclick="window.sendSuggestedPrompt('What is the recommended code/architectural fix for this?')">&#x1F6E1;&#xFE0F; Remediation</span>
      </div>

      <!-- Input Footer -->
      <div class="rf-chat-footer">
        <div class="rf-chat-input-row">
          <textarea id="rf-chat-input" class="rf-chat-textarea" placeholder="Ask follow-up question or testing strategy... (Enter to send)"></textarea>
          <button id="rf-chat-send-btn" class="rf-chat-btn-send" onclick="window.submitUserChatMessage()">
            <span>Send</span> &#x27A4;
          </button>
        </div>
        <div class="rf-chat-footer-hints">
          <span>Shift+Enter for newline</span>
          <button class="rf-chat-clear-btn" onclick="window.clearActiveChat()">Clear conversation</button>
        </div>
      </div>
    `;
    document.body.appendChild(drawer);

    // 2. Floating Launcher Button
    const launcher = document.createElement('div');
    launcher.id = 'rf-chat-launcher';
    launcher.style.display = 'none';
    launcher.innerHTML = `
      <span>&#x1F4AC; AI Copilot</span>
      <span id="rf-launcher-count" class="rf-launcher-badge">0</span>
    `;
    launcher.onclick = () => window.toggleChatDrawer(true);
    document.body.appendChild(launcher);

    // Setup input listeners
    const input = document.getElementById('rf-chat-input');
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        window.submitUserChatMessage();
      }
    });

    // Auto-resize input
    input.addEventListener('input', function () {
      this.style.height = 'auto';
      this.style.height = Math.min(this.scrollHeight, 110) + 'px';
    });
  }

  /**
   * Toggle Context Details Accordion
   */
  window.toggleContextDetails = function () {
    const el = document.getElementById('rf-ctx-details');
    if (!el) return;
    el.style.display = (el.style.display === 'block') ? 'none' : 'block';
  };

  /**
   * Toggle Drawer Visibility
   */
  window.toggleChatDrawer = function (open) {
    ensureDOM();
    const drawer = document.getElementById('rf-chat-drawer');
    const launcher = document.getElementById('rf-chat-launcher');
    if (!drawer) return;

    if (open == null) open = !state.isOpen;
    state.isOpen = Boolean(open);

    if (state.isOpen) {
      drawer.classList.add('rf-drawer-open');
      if (launcher) launcher.style.display = 'none';
      setTimeout(() => {
        const inp = document.getElementById('rf-chat-input');
        if (inp) inp.focus();
      }, 300);
    } else {
      drawer.classList.remove('rf-drawer-open');
      const sessionCount = Object.keys(state.sessions).length;
      if (launcher) {
        launcher.style.display = sessionCount > 0 ? 'inline-flex' : 'none';
        const cntEl = document.getElementById('rf-launcher-count');
        if (cntEl) cntEl.textContent = sessionCount;
      }
    }
  };

  /**
   * Switch Active Chat Session
   */
  window.switchChatSession = function (sessionId) {
    if (!state.sessions[sessionId]) return;
    state.activeSessionId = sessionId;
    renderChatUI();
    window.toggleChatDrawer(true);
  };

  /**
   * Close a Chat Session
   */
  window.closeChatSession = function (sessionId, event) {
    if (event) event.stopPropagation();
    delete state.sessions[sessionId];

    const remaining = Object.keys(state.sessions);
    if (state.activeSessionId === sessionId) {
      state.activeSessionId = remaining.length > 0 ? remaining[remaining.length - 1] : null;
    }

    if (remaining.length === 0) {
      window.toggleChatDrawer(false);
    } else {
      renderChatUI();
    }
  };

  /**
   * Clear Current Chat Messages
   */
  window.clearActiveChat = function () {
    const s = state.sessions[state.activeSessionId];
    if (!s) return;
    s.messages = [];
    renderChatUI();
  };

  /**
   * Submit User Message from Input Box
   */
  window.submitUserChatMessage = function () {
    const input = document.getElementById('rf-chat-input');
    if (!input) return;
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    input.style.height = 'auto';
    sendChatMessage(text);
  };

  /**
   * Send Suggested Prompt
   */
  window.sendSuggestedPrompt = function (promptText) {
    sendChatMessage(promptText);
  };

  /**
   * Send Message to Gemini API for Active Session
   */
  async function sendChatMessage(userText) {
    const s = state.sessions[state.activeSessionId];
    if (!s) return;

    // Append user message
    s.messages.push({
      role: 'user',
      content: userText,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    s.isLoading = true;
    s.error = null;
    renderChatUI();

    // Prepare API payload
    const payload = {
      item: {
        type: s.type,
        title: s.title,
        subtitle: s.subtitle,
        data: s.data
      },
      messages: s.messages.map(m => ({ role: m.role, content: m.content }))
    };

    try {
      const res = await fetch('/ai/chat/message', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify(payload)
      });

      const data = await res.json();
      s.isLoading = false;

      if (!res.ok || data.error) {
        s.error = data.error || 'Server returned error ' + res.status;
        s.messages.push({
          role: 'model',
          content: '⚠️ **Error:** ' + s.error,
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        });
      } else {
        s.messages.push({
          role: 'model',
          content: data.reply || 'No response generated.',
          time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        });
      }
    } catch (err) {
      s.isLoading = false;
      s.error = err.message;
      s.messages.push({
        role: 'model',
        content: '⚠️ **Network Error:** Could not contact AI Copilot service (' + err.message + ')',
        time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      });
    }

    renderChatUI();
  }

  /**
   * Main Entry Point: Open Contextual Chat for Any Item
   * @param {Object} itemContext
   *   - id: unique string identifier
   *   - type: e.g. 'Vulnerability Finding', 'API Route', 'DOM Sink', 'Hardcoded Secret', 'Asset'
   *   - title: Short display title
   *   - subtitle: Optional secondary label (e.g. endpoint URL)
   *   - data: Object containing raw item details
   */
  window.openItemChat = function (itemContext) {
    if (!itemContext) return;
    ensureDOM();

    // Auto-generate session id if not provided
    const sessionId = String(itemContext.id || (itemContext.type + '_' + (itemContext.title || Math.random()))).replace(/\s+/g, '_');

    // Create session if new
    let isNew = false;
    if (!state.sessions[sessionId]) {
      state.sessions[sessionId] = {
        id: sessionId,
        type: itemContext.type || 'Security Item',
        title: itemContext.title || 'Target Item',
        subtitle: itemContext.subtitle || '',
        data: itemContext.data || {},
        messages: [],
        isLoading: false,
        error: null
      };
      isNew = true;
    }

    state.activeSessionId = sessionId;
    window.toggleChatDrawer(true);
    renderChatUI();

    // Requirement 2: Auto-send initial context prompt so user gets an instant relevant explanation
    if (isNew) {
      const initialPrompt = `Please analyze this ${itemContext.type || 'item'}: "${itemContext.title || 'Untitled'}". ` +
        `Explain what this vulnerability/finding or component is, its potential security risks, how an attacker could exploit or test it, and the recommended manual verification steps.`;
      sendChatMessage(initialPrompt);
    }
  };

  /**
   * Render Chat UI Elements (Tabs, Header, Messages)
   */
  function renderChatUI() {
    ensureDOM();

    // 1. Render Tabs
    const tabsContainer = document.getElementById('rf-chat-tabs');
    const sessionIds = Object.keys(state.sessions);

    if (tabsContainer) {
      if (sessionIds.length === 0) {
        tabsContainer.innerHTML = '<span style="font-size:11px;color:#64748b;padding:2px 4px;">No active sessions</span>';
      } else {
        tabsContainer.innerHTML = sessionIds.map(sid => {
          const s = state.sessions[sid];
          const isActive = (sid === state.activeSessionId);
          return `
            <div class="rf-chat-tab ${isActive ? 'active' : ''}" onclick="window.switchChatSession('${escapeHtml(sid)}')">
              <span class="rf-chat-tab-title" title="${escapeHtml(s.title)}">${escapeHtml(s.title || s.type)}</span>
              <button class="rf-chat-tab-close" title="Close session" onclick="window.closeChatSession('${escapeHtml(sid)}', event)">&times;</button>
            </div>
          `;
        }).join('');
      }
    }

    // 2. Render Context Banner
    const currentSession = state.sessions[state.activeSessionId];
    const badgeEl = document.getElementById('rf-ctx-badge');
    const titleEl = document.getElementById('rf-ctx-title');
    const detailsEl = document.getElementById('rf-ctx-details');

    if (currentSession) {
      if (badgeEl) badgeEl.textContent = currentSession.type;
      if (titleEl) {
        titleEl.textContent = (currentSession.title || '') + (currentSession.subtitle ? ' · ' + currentSession.subtitle : '');
        titleEl.title = titleEl.textContent;
      }
      if (detailsEl) {
        try {
          detailsEl.textContent = typeof currentSession.data === 'string'
            ? currentSession.data
            : JSON.stringify(currentSession.data, null, 2);
        } catch (_) {
          detailsEl.textContent = String(currentSession.data);
        }
      }
    } else {
      if (badgeEl) badgeEl.textContent = 'NO ITEM';
      if (titleEl) titleEl.textContent = 'Select an item to chat';
      if (detailsEl) detailsEl.textContent = '';
    }

    // 3. Render Messages
    const msgContainer = document.getElementById('rf-chat-messages');
    if (!msgContainer) return;

    if (!currentSession || currentSession.messages.length === 0) {
      if (currentSession && currentSession.isLoading) {
        msgContainer.innerHTML = `
          <div class="rf-typing-indicator" style="margin:20px auto;">
            <span class="rf-typing-dot"></span>
            <span class="rf-typing-dot"></span>
            <span class="rf-typing-dot"></span>
            <span style="font-size:11px;color:#00ff88;margin-left:6px;">Analyzing item context with Gemini...</span>
          </div>
        `;
      } else {
        msgContainer.innerHTML = `
          <div style="text-align:center;padding:40px 20px;color:#64748b;font-size:12px;">
            Ask any question about this item, or click a suggestion below.
          </div>
        `;
      }
      return;
    }

    let html = currentSession.messages.map(m => {
      const isUser = m.role === 'user';
      return `
        <div class="rf-msg ${isUser ? 'rf-msg-user' : 'rf-msg-model'}">
          <div class="rf-msg-bubble">
            ${isUser ? escapeHtml(m.content).replace(/\n/g, '<br>') : formatMarkdown(m.content)}
          </div>
          <div class="rf-msg-meta">
            <span>${isUser ? 'You' : '⚡ AeroWings AI'}</span>
            <span>&bull;</span>
            <span>${m.time || ''}</span>
          </div>
        </div>
      `;
    }).join('');

    if (currentSession.isLoading) {
      html += `
        <div class="rf-msg rf-msg-model">
          <div class="rf-typing-indicator">
            <span class="rf-typing-dot"></span>
            <span class="rf-typing-dot"></span>
            <span class="rf-typing-dot"></span>
          </div>
        </div>
      `;
    }

    msgContainer.innerHTML = html;
    msgContainer.scrollTop = msgContainer.scrollHeight;

    // Send button state
    const sendBtn = document.getElementById('rf-chat-send-btn');
    if (sendBtn) {
      sendBtn.disabled = currentSession.isLoading;
    }
  }

  // Initialize on page ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', ensureDOM);
  } else {
    ensureDOM();
  }

})();
