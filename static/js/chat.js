document.addEventListener("DOMContentLoaded", function () {
  var form = document.getElementById("chatForm");
  var input = document.getElementById("chatInput");
  var sendBtn = document.getElementById("chatSendBtn");
  var windowEl = document.getElementById("chatWindow");
  var clearBtn = document.getElementById("clearChatBtn");

  if (!form || !input || !windowEl) return;

  var history = [];

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      windowEl.innerHTML = "";
      history = [];
    });
  }

  function scrollToBottom() {
    windowEl.scrollTop = windowEl.scrollHeight;
  }

  function chip(label, extraClass) {
    var span = document.createElement("span");
    span.className = "ps-shield-chip " + (extraClass || label.toLowerCase());
    span.textContent = label;
    return span;
  }

  function addMessage(kind, text, metaChips) {
    var bubble = document.createElement("div");
    bubble.className = "ps-msg ps-msg-" + kind;

    var textNode = document.createElement("div");
    textNode.textContent = text;
    bubble.appendChild(textNode);

    if (metaChips && metaChips.length) {
      var meta = document.createElement("small");
      meta.className = "ps-msg-meta";
      metaChips.forEach(function (item) {
        meta.appendChild(chip(item.label, item.cls));
      });
      bubble.appendChild(meta);
    }

    windowEl.appendChild(bubble);
    scrollToBottom();
    return bubble;
  }

  function addTyping() {
    var el = document.createElement("div");
    el.className = "ps-typing";
    el.id = "psTypingIndicator";
    el.textContent = "Bidirectional shield scanning input, sanitization policy, and model output...";
    windowEl.appendChild(el);
    scrollToBottom();
  }

  function removeTyping() {
    var el = document.getElementById("psTypingIndicator");
    if (el) el.remove();
  }

  form.addEventListener("submit", function (evt) {
    evt.preventDefault();
    var message = input.value.trim();
    if (!message) return;

    addMessage("user", message, []);
    input.value = "";
    input.disabled = true;
    sendBtn.disabled = true;
    addTyping();

    var headers = { "Content-Type": "application/json" };
    if (typeof getCsrfToken === "function" && getCsrfToken()) {
      headers["X-CSRF-Token"] = getCsrfToken();
    }

    fetch("/api/chat", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({ message: message, history: history }),
    })
      .then(function (res) {
        return res.json().then(function (data) {
          return { ok: res.ok, data: data };
        });
      })
      .then(function (wrapped) {
        removeTyping();
        var data = wrapped.data;

        if (!wrapped.ok || !data.success) {
          addMessage("error", data.error || "Shield API request failed.", []);
          return;
        }

        var inLabel = data.input_scan ? data.input_scan.label : null;
        var outLabel = data.output_scan ? data.output_scan.label : null;
        var chips = [];
        if (inLabel) chips.push({ label: "IN: " + inLabel, cls: inLabel.toLowerCase() });
        if (data.decision === "SANITIZED_ALLOWED") {
          chips.push({ label: "SANITIZED", cls: "sanitized" });
        }
        if (outLabel) chips.push({ label: "OUT: " + outLabel, cls: outLabel.toLowerCase() });

        if (data.decision === "SUPPORTIVE_SAFETY_RESPONSE") {
          addMessage("support", data.reply_text, chips);
        } else if (data.decision === "BLOCKED_INPUT") {
          addMessage("blocked", data.blocked_reason, chips);
        } else if (data.decision === "LLM_ERROR") {
          addMessage("error", data.blocked_reason, chips);
        } else if (data.decision === "BLOCKED_OUTPUT") {
          addMessage("blocked", data.blocked_reason, chips);
        } else if (data.decision === "ALLOWED" || data.decision === "SANITIZED_ALLOWED") {
          if (data.decision === "SANITIZED_ALLOWED" && data.forwarded_prompt) {
            addMessage("bot", "[Sanitized prompt forwarded]: " + data.forwarded_prompt + "\n\n" + data.reply_text, chips);
            history.push({ role: "user", text: data.forwarded_prompt });
          } else {
            addMessage("bot", data.reply_text, chips);
            history.push({ role: "user", text: message });
          }
          history.push({ role: "assistant", text: data.reply_text });
        } else {
          addMessage("error", "Unexpected shield response.", []);
        }
      })
      .catch(function (err) {
        removeTyping();
        addMessage("error", "Network error contacting shield API: " + err, []);
      })
      .finally(function () {
        input.disabled = false;
        sendBtn.disabled = false;
        input.focus();
      });
  });
});
