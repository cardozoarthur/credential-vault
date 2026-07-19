const token = new URLSearchParams(window.location.search).get("token") || "";

const state = {
  vault: null,
  records: [],
  selectedId: null,
  saving: false,
};

const elements = {
  vaultTitle: document.getElementById("vault-title"),
  vaultDescription: document.getElementById("vault-description"),
  contractPath: document.getElementById("contract-path"),
  dataPath: document.getElementById("data-path"),
  recordList: document.getElementById("record-list"),
  recordEmpty: document.getElementById("record-empty"),
  recordForm: document.getElementById("record-form"),
  recordId: document.getElementById("record-id"),
  recordTitle: document.getElementById("record-title"),
  recordDescription: document.getElementById("record-description"),
  fieldList: document.getElementById("field-list"),
  message: document.getElementById("message"),
  saveButton: document.getElementById("save-button"),
};

boot().catch((error) => {
  showMessage(error.message || String(error), "error");
});

async function boot() {
  if (!token) {
    throw new Error("Missing session token in URL.");
  }

  const response = await fetch(`/api/bootstrap?token=${encodeURIComponent(token)}`, {
    headers: {
      "X-Credential-Vault-Token": token,
    },
  });

  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || "Could not load the vault session.");
  }

  state.vault = payload.vault;
  state.records = payload.records || [];
  state.selectedId = state.records[0]?.id || null;

  renderShell();
}

function renderShell() {
  elements.vaultTitle.textContent = state.vault.title;
  elements.vaultDescription.textContent =
    state.vault.description || "Contract-driven records ready for local editing.";
  elements.contractPath.textContent = state.vault.contractPath;
  elements.dataPath.textContent = state.vault.dataPath;

  renderRecordList();
  renderRecordEditor();
}

function renderRecordList() {
  elements.recordList.innerHTML = "";

  state.records.forEach((record) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `record-button${record.id === state.selectedId ? " active" : ""}`;
    button.innerHTML = `
      <strong>${escapeHtml(record.title)}</strong>
      <span>${escapeHtml(record.description || record.id)}</span>
    `;
    button.addEventListener("click", () => {
      state.selectedId = record.id;
      renderRecordList();
      renderRecordEditor();
    });
    elements.recordList.appendChild(button);
  });
}

function renderRecordEditor() {
  const record = getSelectedRecord();
  if (!record) {
    elements.recordEmpty.classList.remove("hidden");
    elements.recordForm.classList.add("hidden");
    return;
  }

  elements.recordEmpty.classList.add("hidden");
  elements.recordForm.classList.remove("hidden");
  elements.recordId.textContent = record.id;
  elements.recordTitle.textContent = record.title;
  elements.recordDescription.textContent =
    record.description ||
    "Edit one record at a time. Secrets are preserved unless you replace or clear them.";

  elements.fieldList.innerHTML = "";
  record.fields.forEach((field) => {
    elements.fieldList.appendChild(renderFieldCard(field));
  });

  elements.recordForm.onsubmit = (event) => {
    event.preventDefault();
    saveCurrentRecord().catch((error) => {
      showMessage(error.message || String(error), "error");
    });
  };
}

function renderFieldCard(field) {
  const article = document.createElement("article");
  const fullWidthKinds = new Set(["textarea", "ssh-private-key"]);
  article.className = `field-card${fullWidthKinds.has(field.kind) ? " full" : ""}`;

  const inputId = `field-${field.id}`;
  const errorId = `error-${field.id}`;
  const clearId = `clear-${field.id}`;

  article.innerHTML = `
    <div class="field-topline">
      <label class="field-label" for="${inputId}">
        <span>${escapeHtml(field.label)}</span>
      </label>
    </div>
    <div class="chip-row">${renderFieldChips(field)}</div>
    ${field.help ? `<p class="field-help">${escapeHtml(field.help)}</p>` : ""}
    ${renderFieldControl(field, inputId)}
    <div class="field-footer">
      <div class="stored-note">${renderStoredNote(field)}</div>
      ${
        field.secret && field.hasValue
          ? `
        <label class="checkbox-row" for="${clearId}">
          <input id="${clearId}" type="checkbox" data-clear="${field.id}" />
          <span>Clear stored value</span>
        </label>
      `
          : "<span></span>"
      }
    </div>
    <div id="${errorId}" class="error-text"></div>
  `;

  const input = article.querySelector("[data-field-input]");
  if (input) {
    input.addEventListener("input", () => {
      clearFieldError(field.id);
    });
  }

  const clear = article.querySelector("[data-clear]");
  if (clear) {
    clear.addEventListener("change", () => {
      clearFieldError(field.id);
    });
  }

  return article;
}

function renderFieldChips(field) {
  const chips = [];
  chips.push(`<span class="chip">${escapeHtml(field.kind)}</span>`);
  if (field.required) {
    chips.push(`<span class="chip">required</span>`);
  }
  if (field.secret) {
    chips.push(`<span class="chip secret">secret</span>`);
  }
  if (field.usage?.terminal_env) {
    chips.push(`<span class="chip">${escapeHtml(`env:${field.usage.terminal_env}`)}</span>`);
  }
  if (field.usage?.playwright_alias) {
    chips.push(
      `<span class="chip">${escapeHtml(`pw:${field.usage.playwright_alias}`)}</span>`,
    );
  }
  return chips.join("");
}

function renderFieldControl(field, inputId) {
  if (field.kind === "select") {
    const options = (field.options || [])
      .map((option) => {
        const selected = option.value === (field.value || "") ? " selected" : "";
        return `<option value="${escapeAttribute(option.value)}"${selected}>${escapeHtml(option.label)}</option>`;
      })
      .join("");
    return `
      <select id="${inputId}" class="field-select" data-field-input data-field-id="${field.id}">
        <option value="">Select...</option>
        ${options}
      </select>
    `;
  }

  if (field.kind === "textarea" || field.kind === "ssh-private-key") {
    return `
      <textarea
        id="${inputId}"
        class="field-textarea"
        data-field-input
        data-field-id="${field.id}"
        placeholder="${escapeAttribute(field.placeholder || "")}"
      >${escapeHtml(field.secret ? "" : field.value || "")}</textarea>
    `;
  }

  const inputType = mapInputType(field.kind);
  const placeholder =
    field.secret && field.hasValue
      ? "Stored locally. Type a new value only if you want to replace it."
      : field.placeholder || "";
  return `
    <input
      id="${inputId}"
      class="field-input"
      data-field-input
      data-field-id="${field.id}"
      type="${inputType}"
      value="${escapeAttribute(field.secret ? "" : field.value || "")}"
      placeholder="${escapeAttribute(placeholder)}"
      autocomplete="off"
    />
  `;
}

function renderStoredNote(field) {
  if (field.secret) {
    return field.hasValue
      ? "Stored locally. Blank keeps the current value."
      : "No secret saved yet.";
  }
  return field.value
    ? `Current path: ${escapeHtml(field.path)}`
    : `Path: ${escapeHtml(field.path)}`;
}

function mapInputType(kind) {
  switch (kind) {
    case "email":
      return "email";
    case "password":
      return "password";
    case "url":
      return "url";
    case "number":
      return "number";
    default:
      return "text";
  }
}

async function saveCurrentRecord() {
  const record = getSelectedRecord();
  if (!record) {
    return;
  }

  hideMessage();

  const { values, clear, errors } = collectFormState(record);
  if (Object.keys(errors).length > 0) {
    showValidationErrors(errors);
    showMessage("Fix the highlighted fields and save again.", "error");
    return;
  }

  state.saving = true;
  elements.saveButton.disabled = true;
  elements.saveButton.textContent = "Saving...";

  try {
    const response = await fetch(`/api/save?token=${encodeURIComponent(token)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Credential-Vault-Token": token,
      },
      body: JSON.stringify({
        recordId: record.id,
        values,
        clear,
      }),
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.error || "The record could not be saved.");
    }

    replaceRecord(payload.record);
    renderRecordList();
    renderRecordEditor();
    showMessage(`Saved ${record.id}.`, "success");
  } finally {
    state.saving = false;
    elements.saveButton.disabled = false;
    elements.saveButton.textContent = "Save Record";
  }
}

function collectFormState(record) {
  const values = {};
  const clear = [];
  const errors = {};

  record.fields.forEach((field) => {
    const input = document.querySelector(`[data-field-id="${field.id}"]`);
    const clearToggle = document.querySelector(`[data-clear="${field.id}"]`);
    const nextValue = input ? input.value : "";
    const trimmed = nextValue.trim();
    const shouldClear = Boolean(clearToggle?.checked);

    const error = validateField(field, nextValue, shouldClear);
    if (error) {
      errors[field.id] = error;
      return;
    }

    if (shouldClear) {
      clear.push(field.id);
      return;
    }

    if (field.secret && field.hasValue && !trimmed) {
      return;
    }

    values[field.id] = nextValue;
  });

  return { values, clear, errors };
}

function validateField(field, nextValue, shouldClear) {
  const trimmed = nextValue.trim();

  if (shouldClear && field.required) {
    return "This field is required.";
  }

  if (field.secret && field.hasValue && !trimmed && !shouldClear) {
    return "";
  }

  if (!trimmed) {
    return field.required ? "This field is required." : "";
  }

  if (field.kind === "email" && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(trimmed)) {
    return "Enter a valid email address.";
  }

  if (field.kind === "url") {
    try {
      const parsed = new URL(trimmed);
      if (!parsed.protocol || !parsed.host) {
        return "Enter a valid URL.";
      }
    } catch {
      return "Enter a valid URL.";
    }
  }

  if (field.kind === "number" && Number.isNaN(Number(trimmed))) {
    return "Enter a numeric value.";
  }

  if (field.kind === "otp") {
    const digits = Number(field.validation?.digits || 6);
    if (!new RegExp(`^\\d{${digits}}$`).test(trimmed)) {
      return `Enter exactly ${digits} digits.`;
    }
  }

  if (
    field.kind === "ssh-private-key" &&
    (!trimmed.includes("BEGIN") || !trimmed.includes("PRIVATE KEY"))
  ) {
    return "Paste a private key block.";
  }

  if (field.kind === "select") {
    const valid = new Set((field.options || []).map((option) => option.value));
    if (!valid.has(trimmed)) {
      return "Pick one of the allowed options.";
    }
  }

  const minLength = field.validation?.min_length;
  if (Number.isInteger(minLength) && trimmed.length < minLength) {
    return `Use at least ${minLength} characters.`;
  }

  const maxLength = field.validation?.max_length;
  if (Number.isInteger(maxLength) && trimmed.length > maxLength) {
    return `Use at most ${maxLength} characters.`;
  }

  if (field.validation?.pattern) {
    const regex = new RegExp(field.validation.pattern);
    if (!regex.test(trimmed)) {
      return "Value does not match the expected format.";
    }
  }

  return "";
}

function showValidationErrors(errors) {
  Object.entries(errors).forEach(([fieldId, message]) => {
    const target = document.getElementById(`error-${fieldId}`);
    if (target) {
      target.textContent = message;
    }
  });
}

function clearFieldError(fieldId) {
  const target = document.getElementById(`error-${fieldId}`);
  if (target) {
    target.textContent = "";
  }
}

function replaceRecord(nextRecord) {
  const index = state.records.findIndex((record) => record.id === nextRecord.id);
  if (index === -1) {
    state.records.push(nextRecord);
  } else {
    state.records.splice(index, 1, nextRecord);
  }
  state.selectedId = nextRecord.id;
}

function getSelectedRecord() {
  return state.records.find((record) => record.id === state.selectedId) || null;
}

function showMessage(text, kind) {
  elements.message.textContent = text;
  elements.message.className = `message ${kind}`;
}

function hideMessage() {
  elements.message.textContent = "";
  elements.message.className = "message hidden";
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeAttribute(value) {
  return escapeHtml(value).replaceAll("`", "&#96;");
}
