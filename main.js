const {
    Component,
    MarkdownRenderer,
    Modal,
    Plugin,
    PluginSettingTab,
    Scope,
    Setting,
    TextFileView,
    TFile,
    setIcon,
} = require('obsidian');

const ENCRYPTED_VIEW_TYPE = "encrypted-view";
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();
const DEFAULT_SETTINGS = {
    showLineNumbers: true,
};

// --- DEBOUNCE UTILITY ---
function debounce(func, delay) {
    let timeoutId;
    return function (...args) {
        clearTimeout(timeoutId);
        timeoutId = setTimeout(() => {
            func.apply(this, args);
        }, delay);
    };
}

// --- CRYPTOGRAPHY HELPERS ---
function arrayBufferToBase64(buffer) {
    return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function base64ToArrayBuffer(base64) {
    const binaryString = atob(base64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
        bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
}

async function encryptText(plaintext, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await crypto.subtle.importKey(
        "raw", ENCODER.encode(password), { name: "PBKDF2" }, false, ["deriveKey"]
    );
    const key = await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
        keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt"]
    );

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv }, key, ENCODER.encode(plaintext)
    );

    return `${arrayBufferToBase64(salt)}.${arrayBufferToBase64(iv)}.${arrayBufferToBase64(ciphertext)}`;
}

async function decryptText(encryptedPackage, password) {
    const parts = encryptedPackage.split('.');
    if (parts.length !== 3) throw new Error("Invalid encrypted file format.");

    const salt = base64ToArrayBuffer(parts[0]);
    const iv = base64ToArrayBuffer(parts[1]);
    const ciphertext = base64ToArrayBuffer(parts[2]);

    const keyMaterial = await crypto.subtle.importKey(
        "raw", ENCODER.encode(password), { name: "PBKDF2" }, false, ["deriveKey"]
    );
    const key = await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
        keyMaterial, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
    );

    const decryptedBuffer = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv }, key, ciphertext
    );

    return DECODER.decode(decryptedBuffer);
}

// --- PASSWORD PROMPT MODAL ---
class PasswordModal extends Modal {
    constructor(app, onSubmit) {
        super(app);
        this.result = "";
        this.onSubmit = onSubmit;
    }

    onOpen() {
        const { contentEl } = this;
        contentEl.createEl("h2", { text: "Enter Master Password" });
        contentEl.createEl("p", { text: "Unlock your secure files for this session." });

        new Setting(contentEl)
            .setName("Password")
            .addText((text) => {
                text.inputEl.type = "password";
                text.onChange((value) => { this.result = value; });
                text.inputEl.addEventListener("keydown", (e) => {
                    if (e.key === "Enter") {
                        this.close();
                        this.onSubmit(this.result);
                    }
                });
            });

        new Setting(contentEl)
            .addButton((btn) =>
                btn.setButtonText("Unlock Session").setCta().onClick(() => {
                    this.close();
                    this.onSubmit(this.result);
                })
            );
    }

    onClose() {
        this.contentEl.empty();
    }
}

class VaultEncryptorSettingTab extends PluginSettingTab {
    constructor(app, plugin) {
        super(app, plugin);
        this.plugin = plugin;
    }

    display() {
        const { containerEl } = this;
        containerEl.empty();

        new Setting(containerEl)
            .setName("Show line numbers")
            .setDesc("Show a synchronized line-number gutter in encrypted files while editing.")
            .addToggle((toggle) => toggle
                .setValue(this.plugin.settings.showLineNumbers)
                .onChange(async (value) => {
                    this.plugin.settings.showLineNumbers = value;
                    await this.plugin.saveSettings();
                    this.plugin.updateOpenViewLineNumbers();
                }));
    }
}

// A small implementation of Obsidian's public Editor interface backed by a
// textarea. Registering the encrypted view as workspace.activeEditor lets core
// and third-party editor commands use their normal hotkeys without ever giving
// a MarkdownView access to the encrypted file on disk.
class TextareaEditorAdapter {
    constructor(textarea) {
        this.textarea = textarea;
        this.inTableCell = false;
    }

    getValue() { return this.textarea.value; }
    getDoc() { return this; }

    setValue(value) {
        this.textarea.value = value;
        this.setCursor(this.offsetToPos(value.length));
        this.emitInput();
    }

    getSelection() {
        return this.textarea.value.slice(this.textarea.selectionStart, this.textarea.selectionEnd);
    }

    somethingSelected() {
        return this.textarea.selectionStart !== this.textarea.selectionEnd;
    }

    replaceSelection(replacement, origin) {
        this.replaceOffsets(
            replacement,
            this.textarea.selectionStart,
            this.textarea.selectionEnd,
            "end"
        );
    }

    getCursor(which = "head") {
        const start = this.textarea.selectionStart;
        const end = this.textarea.selectionEnd;
        const backward = this.textarea.selectionDirection === "backward";
        if (which === "from") return this.offsetToPos(start);
        if (which === "to") return this.offsetToPos(end);
        if (which === "anchor") return this.offsetToPos(backward ? end : start);
        return this.offsetToPos(backward ? start : end);
    }

    setCursor(position, ch) {
        const normalized = typeof position === "number" ? { line: position, ch: ch || 0 } : position;
        const offset = this.posToOffset(normalized);
        this.textarea.setSelectionRange(offset, offset);
        this.focus();
    }

    setSelection(anchor, head = anchor) {
        const anchorOffset = this.posToOffset(anchor);
        const headOffset = this.posToOffset(head);
        this.textarea.setSelectionRange(
            Math.min(anchorOffset, headOffset),
            Math.max(anchorOffset, headOffset),
            headOffset < anchorOffset ? "backward" : "forward"
        );
        this.focus();
    }

    listSelections() {
        return [{ anchor: this.getCursor("anchor"), head: this.getCursor("head") }];
    }

    setSelections(ranges, main = 0) {
        const selection = ranges[Math.max(0, Math.min(main, ranges.length - 1))];
        if (selection) this.setSelection(selection.anchor, selection.head || selection.anchor);
    }

    getLine(line) {
        return this.getValue().split("\n")[line] ?? "";
    }

    setLine(line, text) {
        const from = this.posToOffset({ line, ch: 0 });
        const to = this.posToOffset({ line, ch: this.getLine(line).length });
        this.replaceOffsets(text, from, to, "end");
    }

    lineCount() { return this.getValue().split("\n").length; }
    lastLine() { return Math.max(0, this.lineCount() - 1); }

    getRange(from, to) {
        return this.getValue().slice(this.posToOffset(from), this.posToOffset(to));
    }

    replaceRange(replacement, from, to = from, origin) {
        this.replaceOffsets(replacement, this.posToOffset(from), this.posToOffset(to), "end");
    }

    posToOffset(position) {
        const lines = this.getValue().split("\n");
        const line = Math.max(0, Math.min(position.line, lines.length - 1));
        let offset = 0;
        for (let index = 0; index < line; index++) offset += lines[index].length + 1;
        return offset + Math.max(0, Math.min(position.ch, lines[line].length));
    }

    offsetToPos(offset) {
        const text = this.getValue();
        const safeOffset = Math.max(0, Math.min(offset, text.length));
        const before = text.slice(0, safeOffset);
        const lines = before.split("\n");
        return { line: lines.length - 1, ch: lines[lines.length - 1].length };
    }

    focus() { this.textarea.focus(); }
    blur() { this.textarea.blur(); }
    hasFocus() { return this.textarea.ownerDocument.activeElement === this.textarea; }
    refresh() {}

    getScrollInfo() {
        return {
            top: this.textarea.scrollTop,
            left: this.textarea.scrollLeft,
            height: this.textarea.scrollHeight,
            width: this.textarea.scrollWidth,
            clientHeight: this.textarea.clientHeight,
            clientWidth: this.textarea.clientWidth,
        };
    }

    scrollTo(x, y) {
        if (x !== null && x !== undefined) this.textarea.scrollLeft = x;
        if (y !== null && y !== undefined) this.textarea.scrollTop = y;
    }

    scrollIntoView(range, center) {
        const position = range?.from || range;
        if (position) this.setCursor(position);
    }

    transaction(transaction, origin) {
        if (transaction.replaceSelection !== undefined) {
            this.replaceSelection(transaction.replaceSelection, origin);
        } else if (transaction.changes?.length) {
            const changes = transaction.changes
                .map((change) => ({
                    start: this.posToOffset(change.from),
                    end: this.posToOffset(change.to || change.from),
                    text: change.text,
                }))
                .sort((left, right) => right.start - left.start);
            this.textarea.focus();
            for (const change of changes) {
                this.textarea.setRangeText(change.text, change.start, change.end, "preserve");
            }
            this.emitInput();
        }

        const selections = transaction.selections;
        if (selections?.length) {
            const selection = selections[0];
            this.setSelection(selection.from, selection.to || selection.from);
        } else if (transaction.selection) {
            this.setSelection(
                transaction.selection.from,
                transaction.selection.to || transaction.selection.from
            );
        }
    }

    wordAt(position) {
        const line = this.getLine(position.line);
        if (!line) return null;
        const isWordCharacter = (character) => /[\p{L}\p{N}_-]/u.test(character || "");
        let from = Math.max(0, Math.min(position.ch, line.length));
        let to = from;
        while (from > 0 && isWordCharacter(line[from - 1])) from--;
        while (to < line.length && isWordCharacter(line[to])) to++;
        return from === to
            ? null
            : { from: { line: position.line, ch: from }, to: { line: position.line, ch: to } };
    }

    processLines(read, write, ignoreEmpty = false) {
        const from = this.getCursor("from").line;
        const to = this.getCursor("to").line;
        const changes = [];
        for (let line = from; line <= to; line++) {
            const lineText = this.getLine(line);
            if (ignoreEmpty && !lineText) continue;
            const change = write(line, lineText, read(line, lineText));
            if (change) changes.push(change);
        }
        if (changes.length) this.transaction({ changes });
    }

    toggleMarkdownFormatting(type) {
        const markers = {
            bold: ["**", "**"],
            italic: ["*", "*"],
            strikethrough: ["~~", "~~"],
            highlight: ["==", "=="],
            code: ["`", "`"],
            math: ["$", "$"],
        };
        const marker = markers[type];
        if (!marker) return;
        this.toggleWrap(marker[0], marker[1]);
    }

    toggleWrap(prefix, suffix) {
        const start = this.textarea.selectionStart;
        const end = this.textarea.selectionEnd;
        const text = this.getValue();
        const selected = text.slice(start, end);

        if (
            start >= prefix.length &&
            text.slice(start - prefix.length, start) === prefix &&
            text.slice(end, end + suffix.length) === suffix
        ) {
            const replacement = selected;
            this.replaceOffsets(replacement, start - prefix.length, end + suffix.length, "select");
            this.textarea.setSelectionRange(start - prefix.length, end - prefix.length);
            return;
        }

        this.replaceOffsets(`${prefix}${selected}${suffix}`, start, end, "end");
        if (selected) this.textarea.setSelectionRange(start + prefix.length, end + prefix.length);
        else this.textarea.setSelectionRange(start + prefix.length, start + prefix.length);
    }

    toggleBulletList() {
        this.transformSelectedLines((lines) => {
            const contentLines = lines.filter((line) => line.trim());
            const remove = contentLines.length > 0 && contentLines.every((line) => /^\s*[-+*]\s+/.test(line));
            return lines.map((line) => {
                if (!line.trim()) return line;
                if (remove) return line.replace(/^(\s*)[-+*]\s+/, "$1");
                return line.replace(/^(\s*)(?:(?:[-+*]|\d+[.)])\s+)?/, "$1- ");
            });
        });
    }

    toggleNumberList() {
        this.transformSelectedLines((lines) => {
            const contentLines = lines.filter((line) => line.trim());
            const remove = contentLines.length > 0 && contentLines.every((line) => /^\s*\d+[.)]\s+/.test(line));
            let number = 1;
            return lines.map((line) => {
                if (!line.trim()) return line;
                if (remove) return line.replace(/^(\s*)\d+[.)]\s+/, "$1");
                return line.replace(/^(\s*)(?:(?:[-+*]|\d+[.)])\s+)?/, (_, indent) => `${indent}${number++}. `);
            });
        });
    }

    toggleBlockquote() {
        this.transformSelectedLines((lines) => {
            const contentLines = lines.filter((line) => line.trim());
            const remove = contentLines.length > 0 && contentLines.every((line) => /^\s*>\s?/.test(line));
            return lines.map((line) => remove
                ? line.replace(/^(\s*)>\s?/, "$1")
                : line.replace(/^(\s*)/, "$1> "));
        });
    }

    toggleCheckList(cycle = false) {
        this.transformSelectedLines((lines) => lines.map((line) => {
            if (!line.trim()) return line;
            if (/^(\s*)[-+*]\s+\[ \]\s+/.test(line)) {
                return line.replace(/^(\s*)[-+*]\s+\[ \]\s+/, cycle ? "$1- [x] " : "$1");
            }
            if (/^(\s*)[-+*]\s+\[[xX]\]\s+/.test(line)) {
                return line.replace(/^(\s*)[-+*]\s+\[[xX]\]\s+/, cycle ? "$1- " : "$1");
            }
            return line.replace(/^(\s*)(?:[-+*]\s+)?/, "$1- [ ] ");
        }));
    }

    indentList() { this.transformSelectedLines((lines) => lines.map((line) => `\t${line}`)); }
    unindentList() { this.transformSelectedLines((lines) => lines.map((line) => line.replace(/^(?:\t| {1,4})/, ""))); }

    setHeading(level) {
        const prefix = level ? `${"#".repeat(level)} ` : "";
        this.transformSelectedLines((lines) => lines.map((line) => {
            if (!line.trim()) return line;
            return `${prefix}${line.replace(/^\s{0,3}#{1,6}\s+/, "")}`;
        }));
    }

    toggleComment() { this.toggleWrap("%%", "%%"); }
    insertHorizontalRule() { this.replaceSelection("\n---\n"); }
    insertMathBlock() { this.replaceSelection("\n$$\n\n$$\n"); }
    insertCodeBlock() { this.replaceSelection("\n```\n\n```\n"); }
    insertCodeblock() { this.insertCodeBlock(); }
    insertFootnote() { this.replaceSelection("[^1]"); }
    insertTable() { this.replaceSelection("\n| Column | Column |\n| --- | --- |\n|  |  |\n"); }

    undo() { this.runNativeEditCommand("undo"); }
    redo() { this.runNativeEditCommand("redo"); }

    exec(command) {
        const handlers = {
            indentList: () => this.indentList(),
            indentMore: () => this.indentList(),
            unindentList: () => this.unindentList(),
            indentLess: () => this.unindentList(),
            goStart: () => this.setCursor({ line: 0, ch: 0 }),
            goEnd: () => this.setCursor(this.offsetToPos(this.getValue().length)),
            goLeft: () => this.moveCursor(-1),
            goRight: () => this.moveCursor(1),
            undo: () => this.undo(),
            redo: () => this.redo(),
        };
        if (!handlers[command]) return false;
        handlers[command]();
        return true;
    }

    moveCursor(amount) {
        const offset = Math.max(0, Math.min(this.getValue().length, this.textarea.selectionEnd + amount));
        this.textarea.setSelectionRange(offset, offset);
        this.focus();
    }

    runNativeEditCommand(command) {
        this.focus();
        this.textarea.ownerDocument.execCommand(command);
        this.emitInput();
    }

    transformSelectedLines(transform) {
        const text = this.getValue();
        let start = text.lastIndexOf("\n", Math.max(0, this.textarea.selectionStart - 1)) + 1;
        let end = text.indexOf("\n", this.textarea.selectionEnd);
        if (end === -1) end = text.length;
        const replacement = transform(text.slice(start, end).split("\n")).join("\n");
        this.replaceOffsets(replacement, start, end, "select");
    }

    replaceOffsets(replacement, start, end, selectionMode) {
        this.textarea.focus();
        this.textarea.setRangeText(replacement, start, end, selectionMode);
        this.emitInput();
    }

    emitInput() {
        const EventConstructor = this.textarea.ownerDocument.defaultView.Event;
        this.textarea.dispatchEvent(new EventConstructor("input", { bubbles: true }));
    }
}

// --- TEXT FILE VIEW WITH RENDERING ENGINE ---
class EncryptedView extends TextFileView {
    constructor(leaf, plugin) {
        super(leaf);
        this.plugin = plugin;
        // A view scope participates in Obsidian's keymap hierarchy while this
        // leaf is focused. Without it, registering Mod+E/Mod+F has no effect.
        this.scope = new Scope(this.app.scope);
        this.encryptedCache = "";
        this.mode = "edit";
        this.renderComponent = null;
        this.searchMatches = [];
        this.currentSearchMatch = -1;
    }

    getViewType() { return ENCRYPTED_VIEW_TYPE; }
    getDisplayText() { return this.file ? this.file.basename : "Encrypted File"; }
    getMode() { return this.mode === "preview" ? "preview" : "source"; }
    showSearch() { this.openSearch(); }

    async onOpen() {
        this.contentEl.empty();
        this.contentEl.addClass("encrypted-view-content");

        this.modeActionEl = this.addAction(
            "book-open",
            "Open reading view (Ctrl+E)",
            () => this.toggleMode()
        );
        this.addAction("search", "Find in encrypted file (Ctrl+F)", () => this.openSearch());

        this.editorShellEl = this.contentEl.createDiv({ cls: "encrypted-editor-shell" });
        this.lineNumbersEl = this.editorShellEl.createDiv({
            cls: "encrypted-line-numbers",
            attr: { "aria-hidden": "true" },
        });
        this.editorMeasureEl = this.editorShellEl.createEl("pre", {
            cls: "encrypted-editor-measure",
            attr: { "aria-hidden": "true" },
        });
        this.editorHighlightsEl = this.editorShellEl.createEl("pre", {
            cls: "encrypted-editor-highlights is-hidden",
            attr: { "aria-hidden": "true" },
        });
        this.editorEl = this.editorShellEl.createEl("textarea");
        this.editorEl.addClass("encrypted-editor");
        this.editorEl.setAttr("aria-label", "Encrypted note editor");
        this.editorEl.setAttr("spellcheck", "true");

        // Match the structure and CSS hooks used by Obsidian's reading view. The
        // public MarkdownRenderer API then gets the same theme/snippet styling.
        this.previewWrapperEl = this.contentEl.createDiv({
            cls: "encrypted-preview markdown-reading-view is-hidden",
        });
        this.previewEl = this.previewWrapperEl.createDiv({
            cls: "markdown-preview-view markdown-rendered node-insert-event",
        });
        this.previewEl.tabIndex = -1;
        this.previewSizerEl = this.previewEl.createDiv({
            cls: "markdown-preview-sizer markdown-preview-section",
        });

        this.createSearchPanel();

        this.editor = new TextareaEditorAdapter(this.editorEl);
        this.setLineNumbersVisible(this.plugin.settings.showLineNumbers);
        this.scope.register(["Mod"], "e", () => {
            this.toggleMode();
            return true;
        });
        this.scope.register(["Mod"], "f", () => {
            this.openSearch();
            return true;
        });

        this.registerDomEvent(this.contentEl, "focusin", () => this.activateEditor());
        this.registerDomEvent(this.contentEl, "pointerdown", () => this.activateEditor());
        this.registerDomEvent(this.editorEl, "scroll", () => this.syncEditorScrollOverlays());
        this.registerEvent(this.app.workspace.on("active-leaf-change", (leaf) => {
            if (leaf === this.leaf) this.activateEditor();
            else this.deactivateEditor();
        }));
        if (this.app.workspace.activeLeaf === this.leaf) this.activateEditor();

        this.debouncedSave = debounce(async () => {
            if (!this.plugin.sessionPassword) return;
            const plaintext = this.editorEl.value;
            this.encryptedCache = await encryptText(plaintext, this.plugin.sessionPassword);
            this.requestSave();
        }, 300);

        this.registerDomEvent(this.editorEl, "input", () => {
            this.debouncedSave();
            this.scheduleLineNumberUpdate();
            if (!this.searchPanelEl.hasClass("is-hidden")) this.updateSearch();
        });

        const ResizeObserverConstructor = this.editorEl.ownerDocument.defaultView.ResizeObserver;
        if (ResizeObserverConstructor) {
            this.editorResizeObserver = new ResizeObserverConstructor(
                () => this.scheduleLineNumberUpdate()
            );
            this.editorResizeObserver.observe(this.editorShellEl);
            this.register(() => this.editorResizeObserver.disconnect());
        }
    }

    setLineNumbersVisible(show) {
        if (!this.editorShellEl || !this.lineNumbersEl) return;
        if (show) {
            this.editorShellEl.addClass("show-line-numbers");
            this.lineNumbersEl.removeClass("is-hidden");
            this.scheduleLineNumberUpdate();
        } else {
            this.editorShellEl.removeClass("show-line-numbers");
            this.lineNumbersEl.addClass("is-hidden");
            this.lineNumbersEl.empty();
            this.editorMeasureEl.empty();
        }
    }

    scheduleLineNumberUpdate() {
        if (!this.plugin.settings.showLineNumbers || !this.editorEl) return;
        const ownerWindow = this.editorEl.ownerDocument.defaultView;
        if (this.lineNumberFrame) ownerWindow.cancelAnimationFrame(this.lineNumberFrame);
        this.lineNumberFrame = ownerWindow.requestAnimationFrame(() => {
            this.lineNumberFrame = null;
            this.renderLineNumbers();
        });
    }

    renderLineNumbers() {
        if (
            !this.plugin.settings.showLineNumbers
            || !this.lineNumbersEl
            || this.editorShellEl.hasClass("is-hidden")
        ) return;

        const lines = this.editorEl.value.split("\n");
        const ownerDocument = this.editorEl.ownerDocument;
        const measureFragment = ownerDocument.createDocumentFragment();
        const measureLines = [];

        this.editorShellEl.style.setProperty(
            "--encrypted-line-number-width",
            `${Math.max(2, String(lines.length).length) + 2}ch`
        );

        for (const line of lines) {
            const lineEl = ownerDocument.createElement("span");
            lineEl.textContent = line || "\u200b";
            measureFragment.append(lineEl);
            measureLines.push(lineEl);
        }
        this.editorMeasureEl.replaceChildren(measureFragment);

        const editorStyles = ownerDocument.defaultView.getComputedStyle(this.editorEl);
        const fallbackLineHeight = parseFloat(editorStyles.lineHeight) || 24;
        const numberFragment = ownerDocument.createDocumentFragment();
        for (let index = 0; index < lines.length; index++) {
            const numberEl = ownerDocument.createElement("span");
            numberEl.textContent = String(index + 1);
            numberEl.style.height = `${Math.max(
                fallbackLineHeight,
                measureLines[index].offsetHeight
            )}px`;
            numberFragment.append(numberEl);
        }
        this.lineNumbersEl.replaceChildren(numberFragment);
        this.syncEditorScrollOverlays();
    }

    createSearchPanel() {
        this.searchPanelEl = this.contentEl.createDiv({
            cls: "encrypted-search-panel is-hidden",
        });

        this.searchInputEl = this.searchPanelEl.createEl("input", {
            type: "search",
            cls: "encrypted-search-input",
            attr: {
                placeholder: "Find...",
                "aria-label": "Find in encrypted file",
                autocomplete: "off",
            },
        });
        this.searchCountEl = this.searchPanelEl.createSpan({
            cls: "encrypted-search-count",
            text: "0/0",
        });

        const previousButton = this.searchPanelEl.createEl("button", {
            cls: "clickable-icon encrypted-search-button",
            attr: { "aria-label": "Previous match" },
        });
        setIcon(previousButton, "chevron-up");
        const nextButton = this.searchPanelEl.createEl("button", {
            cls: "clickable-icon encrypted-search-button",
            attr: { "aria-label": "Next match" },
        });
        setIcon(nextButton, "chevron-down");
        const closeButton = this.searchPanelEl.createEl("button", {
            cls: "clickable-icon encrypted-search-button",
            attr: { "aria-label": "Close search" },
        });
        setIcon(closeButton, "x");

        this.registerDomEvent(this.searchInputEl, "input", () => this.updateSearch());
        this.registerDomEvent(this.searchInputEl, "keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                this.goToSearchMatch(e.shiftKey ? -1 : 1);
            } else if (e.key === "Escape") {
                e.preventDefault();
                this.closeSearch();
            }
        });
        this.registerDomEvent(previousButton, "click", () => this.goToSearchMatch(-1));
        this.registerDomEvent(nextButton, "click", () => this.goToSearchMatch(1));
        this.registerDomEvent(closeButton, "click", () => this.closeSearch());
    }

    openSearch() {
        if (!this.searchPanelEl || this.editorEl.disabled) return;
        this.activateEditor();
        this.searchPanelEl.removeClass("is-hidden");
        this.searchInputEl.focus();
        this.searchInputEl.select();
        this.updateSearch();
    }

    closeSearch() {
        if (!this.searchPanelEl) return;
        this.searchPanelEl.addClass("is-hidden");
        this.clearPreviewSearchHighlights();
        this.clearEditorSearchHighlights();
        this.searchMatches = [];
        this.currentSearchMatch = -1;
        if (this.mode === "edit") this.editorEl.focus();
        else this.previewEl.focus();
    }

    updateSearch() {
        const query = this.searchInputEl.value;
        this.currentSearchMatch = -1;

        if (!query) {
            this.clearPreviewSearchHighlights();
            this.clearEditorSearchHighlights();
            this.searchMatches = [];
            this.updateSearchCount();
            return;
        }

        if (this.mode === "edit") {
            this.clearPreviewSearchHighlights();
            this.searchMatches = this.highlightEditorMatches(query);
        } else {
            this.clearEditorSearchHighlights();
            this.searchMatches = this.highlightPreviewMatches(query);
        }

        if (this.searchMatches.length > 0) this.goToSearchMatch(1);
        else this.updateSearchCount();
    }

    findTextOffsets(text, query) {
        const matches = [];
        const haystack = text.toLocaleLowerCase();
        const needle = query.toLocaleLowerCase();
        let fromIndex = 0;

        while (needle && (fromIndex = haystack.indexOf(needle, fromIndex)) !== -1) {
            matches.push({ from: fromIndex, to: fromIndex + query.length });
            fromIndex += Math.max(query.length, 1);
        }
        return matches;
    }

    highlightEditorMatches(query) {
        const matches = this.findTextOffsets(this.editorEl.value, query);
        const ownerDocument = this.editorHighlightsEl.ownerDocument;
        const fragment = ownerDocument.createDocumentFragment();
        let cursor = 0;

        for (const match of matches) {
            fragment.append(this.editorEl.value.slice(cursor, match.from));
            const mark = ownerDocument.createElement("mark");
            mark.addClass("encrypted-search-highlight");
            mark.textContent = this.editorEl.value.slice(match.from, match.to);
            fragment.append(mark);
            match.element = mark;
            cursor = match.to;
        }

        fragment.append(this.editorEl.value.slice(cursor));
        // A final character preserves the textarea's trailing empty line height.
        fragment.append("\u200b");
        this.editorHighlightsEl.replaceChildren(fragment);
        this.editorHighlightsEl.removeClass("is-hidden");
        this.editorShellEl.addClass("has-search-highlights");
        this.syncEditorScrollOverlays();
        return matches;
    }

    clearEditorSearchHighlights() {
        if (!this.editorHighlightsEl) return;
        this.editorHighlightsEl.empty();
        this.editorHighlightsEl.addClass("is-hidden");
        this.editorShellEl.removeClass("has-search-highlights");
    }

    syncEditorScrollOverlays() {
        if (this.lineNumbersEl && !this.lineNumbersEl.hasClass("is-hidden")) {
            this.lineNumbersEl.scrollTop = this.editorEl.scrollTop;
        }
        if (this.editorHighlightsEl && !this.editorHighlightsEl.hasClass("is-hidden")) {
            this.editorHighlightsEl.scrollTop = this.editorEl.scrollTop;
            this.editorHighlightsEl.scrollLeft = this.editorEl.scrollLeft;
        }
    }

    highlightPreviewMatches(query) {
        this.clearPreviewSearchHighlights();
        const matches = [];
        const needle = query.toLocaleLowerCase();
        const ownerDocument = this.previewSizerEl.ownerDocument;
        const nodeFilter = ownerDocument.defaultView.NodeFilter;
        const walker = ownerDocument.createTreeWalker(
            this.previewSizerEl,
            nodeFilter.SHOW_TEXT,
            {
                acceptNode: (node) => {
                    const parent = node.parentElement;
                    if (!parent || parent.closest("script, style, .encrypted-search-panel")) {
                        return nodeFilter.FILTER_REJECT;
                    }
                    return node.nodeValue.toLocaleLowerCase().includes(needle)
                        ? nodeFilter.FILTER_ACCEPT
                        : nodeFilter.FILTER_REJECT;
                },
            }
        );
        const textNodes = [];
        while (walker.nextNode()) textNodes.push(walker.currentNode);

        for (const textNode of textNodes) {
            const text = textNode.nodeValue;
            const lowerText = text.toLocaleLowerCase();
            const fragment = ownerDocument.createDocumentFragment();
            let cursor = 0;
            let matchIndex = lowerText.indexOf(needle);

            while (matchIndex !== -1) {
                fragment.append(text.slice(cursor, matchIndex));
                const mark = ownerDocument.createElement("mark");
                mark.addClass("encrypted-search-highlight");
                mark.textContent = text.slice(matchIndex, matchIndex + query.length);
                fragment.append(mark);
                matches.push(mark);
                cursor = matchIndex + query.length;
                matchIndex = lowerText.indexOf(needle, cursor);
            }
            fragment.append(text.slice(cursor));
            textNode.replaceWith(fragment);
        }
        return matches;
    }

    clearPreviewSearchHighlights() {
        if (!this.previewSizerEl) return;
        for (const mark of this.previewSizerEl.querySelectorAll("mark.encrypted-search-highlight")) {
            mark.replaceWith(mark.textContent);
        }
        this.previewSizerEl.normalize();
    }

    goToSearchMatch(direction) {
        const total = this.searchMatches.length;
        if (!total) {
            this.updateSearchCount();
            return;
        }

        this.currentSearchMatch = (this.currentSearchMatch + direction + total) % total;
        if (this.mode === "edit") {
            for (const match of this.searchMatches) match.element?.removeClass("is-active");
            const match = this.searchMatches[this.currentSearchMatch];
            match.element?.addClass("is-active");
            this.editorEl.focus({ preventScroll: true });
            this.editorEl.setSelectionRange(match.from, match.to);
            // Returning focus to the search field keeps Enter/Shift+Enter cycling.
            this.searchInputEl.focus({ preventScroll: true });
            this.scrollEditorMatchIntoView(match);
        } else {
            for (const match of this.searchMatches) match.removeClass("is-active");
            const match = this.searchMatches[this.currentSearchMatch];
            match.addClass("is-active");
            match.scrollIntoView({ block: "center", behavior: "smooth" });
            this.searchInputEl.focus({ preventScroll: true });
        }
        this.updateSearchCount();
    }

    scrollEditorMatchIntoView(match) {
        const styles = this.editorEl.ownerDocument.defaultView.getComputedStyle(this.editorEl);
        const lineHeight = parseFloat(styles.lineHeight) || 24;
        const targetTop = match.element?.offsetTop
            ?? this.editor.offsetToPos(match.from).line * lineHeight;
        const margin = this.editorEl.clientHeight / 3;
        if (targetTop < this.editorEl.scrollTop + margin) {
            this.editorEl.scrollTop = Math.max(0, targetTop - margin);
        } else if (targetTop > this.editorEl.scrollTop + this.editorEl.clientHeight - margin) {
            this.editorEl.scrollTop = targetTop - this.editorEl.clientHeight + margin;
        }
        this.syncEditorScrollOverlays();
    }

    updateSearchCount() {
        const total = this.searchMatches.length;
        this.searchCountEl.setText(total ? `${this.currentSearchMatch + 1}/${total}` : "0/0");
    }

    async toggleMode() {
        // Prevent switching toggles if the file is locked out
        if (this.editorEl.disabled && !this.plugin.sessionPassword) return;

        if (this.mode === "edit") {
            this.mode = "preview";
            this.editorShellEl.addClass("is-hidden");
            this.previewWrapperEl.removeClass("is-hidden");
            setIcon(this.modeActionEl, "pencil");
            this.modeActionEl.setAttr("aria-label", "Open editing view (Ctrl+E)");
            await this.renderMarkdownPreview();
        } else {
            this.mode = "edit";
            this.previewWrapperEl.addClass("is-hidden");
            this.editorShellEl.removeClass("is-hidden");
            setIcon(this.modeActionEl, "book-open");
            this.modeActionEl.setAttr("aria-label", "Open reading view (Ctrl+E)");
            this.scheduleLineNumberUpdate();
            this.editorEl.focus();
        }
        if (!this.searchPanelEl.hasClass("is-hidden")) this.updateSearch();
    }

    async renderMarkdownPreview() {
        this.clearPreviewSearchHighlights();
        if (this.renderComponent) {
            this.removeChild(this.renderComponent);
        }
        this.renderComponent = new Component();
        this.addChild(this.renderComponent);
        this.previewSizerEl.empty();
        const plaintext = this.editorEl.value;

        await MarkdownRenderer.renderMarkdown(
            plaintext,
            this.previewSizerEl,
            this.file ? this.file.path : "",
            this.renderComponent
        );
    }

    async setViewData(data, clear) {
        this.encryptedCache = data;

        // Always reset UI state to safe editing mode layout on document loads
        this.mode = "edit";
        this.previewWrapperEl.addClass("is-hidden");
        this.editorShellEl.removeClass("is-hidden");
        setIcon(this.modeActionEl, "book-open");
        this.closeSearch();

        if (!data.trim()) {
            this.editorEl.value = "";
            this.scheduleLineNumberUpdate();
            if (this.plugin.sessionPassword) {
                this.editorEl.disabled = false;
                this.activateEditor();
            } else {
                this.editorEl.value = "Locked. Please set a session password to start editing...";
                this.editorEl.disabled = true;
                this.deactivateEditor();
                new PasswordModal(this.app, (password) => {
                    this.plugin.sessionPassword = password;
                    this.editorEl.value = "";
                    this.scheduleLineNumberUpdate();
                    this.editorEl.disabled = false;
                    this.activateEditor();
                    this.editorEl.focus();
                }).open();
            }
            return;
        }

        if (this.plugin.sessionPassword) {
            await this.decryptAndDisplay(data, this.plugin.sessionPassword);
            return;
        }

        this.editorEl.value = "Locked. Waiting for decryption key...";
        this.scheduleLineNumberUpdate();
        this.editorEl.disabled = true;
        this.deactivateEditor();

        new PasswordModal(this.app, async (password) => {
            await this.decryptAndDisplay(data, password);
        }).open();
    }

    async decryptAndDisplay(data, password) {
        try {
            const plaintext = await decryptText(data, password);
            this.editorEl.value = plaintext;
            this.scheduleLineNumberUpdate();
            this.plugin.sessionPassword = password;
            this.editorEl.disabled = false;
            this.activateEditor();
        } catch (error) {
            this.editorEl.value = "ERROR: Decryption failed.";
            this.scheduleLineNumberUpdate();
            this.editorEl.disabled = true;
            this.deactivateEditor();
        }
    }

    getViewData() {
        return this.encryptedCache || "";
    }

    clear() {
        this.editorEl.value = "";
        this.scheduleLineNumberUpdate();
        this.encryptedCache = "";
    }

    activateEditor() {
        if (this.app.workspace.activeLeaf === this.leaf && !this.editorEl.disabled) {
            this.app.workspace.activeEditor = this;
        }
    }

    deactivateEditor() {
        if (this.app.workspace.activeEditor === this) {
            this.app.workspace.activeEditor = null;
        }
    }

    async onClose() {
        if (this.lineNumberFrame) {
            this.editorEl.ownerDocument.defaultView.cancelAnimationFrame(this.lineNumberFrame);
        }
        this.deactivateEditor();
    }

}

// --- MAIN INTEGRATION CLASS ---
module.exports = class VaultEncryptorPlugin extends Plugin {
    async onload() {
        this.sessionPassword = null;
        await this.loadSettings();
        this.addSettingTab(new VaultEncryptorSettingTab(this.app, this));

        this.registerView(
            ENCRYPTED_VIEW_TYPE,
            (leaf) => new EncryptedView(leaf, this)
        );

        this.registerExtensions(['enc'], ENCRYPTED_VIEW_TYPE);

        this.addCommand({
            id: "toggle-encrypted-reading-view",
            name: "Toggle encrypted file reading view",
            checkCallback: (checking) => {
                const view = this.getActiveEncryptedView();
                if (!view || view.editorEl.disabled) return false;
                if (!checking) view.toggleMode();
                return true;
            },
        });

        this.addCommand({
            id: "find-in-encrypted-file",
            name: "Find in encrypted file",
            checkCallback: (checking) => {
                const view = this.getActiveEncryptedView();
                if (!view || view.editorEl.disabled) return false;
                if (!checking) view.openSearch();
                return true;
            },
        });

        this.addCommand({
            id: 'create-encrypted-file',
            name: 'Create new encrypted file (.enc)',
            callback: async () => {
                const fileName = `Secret_${Date.now()}.enc`;
                await this.app.vault.create(fileName, "");

                const file = this.app.vault.getAbstractFileByPath(fileName);
                if (file instanceof TFile) {
                    const leaf = this.app.workspace.getLeaf(false);
                    await leaf.openFile(file);
                }
            }
        });
    }

    onunload() {
        this.sessionPassword = null;
    }

    async loadSettings() {
        this.settings = Object.assign({}, DEFAULT_SETTINGS, await this.loadData());
    }

    async saveSettings() {
        await this.saveData(this.settings);
    }

    updateOpenViewLineNumbers() {
        for (const leaf of this.app.workspace.getLeavesOfType(ENCRYPTED_VIEW_TYPE)) {
            leaf.view.setLineNumbersVisible?.(this.settings.showLineNumbers);
        }
    }

    getActiveEncryptedView() {
        const view = this.app.workspace.activeLeaf?.view;
        return view?.getViewType() === ENCRYPTED_VIEW_TYPE ? view : null;
    }
}
