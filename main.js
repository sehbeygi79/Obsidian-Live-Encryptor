const { Plugin, Modal, Setting, TextFileView, TFile, MarkdownRenderer } = require('obsidian');

const ENCRYPTED_VIEW_TYPE = "encrypted-view";
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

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

// --- TEXT FILE VIEW WITH RENDERING ENGINE ---
class EncryptedView extends TextFileView {
    constructor(leaf, plugin) {
        super(leaf);
        this.plugin = plugin;
        this.encryptedCache = "";
        this.mode = "edit"; // Tracks if we are in 'edit' or 'preview' mode
    }

    getViewType() { return ENCRYPTED_VIEW_TYPE; }
    getDisplayText() { return this.file ? this.file.basename : "Encrypted File"; }

    async onOpen() {
        this.contentEl.empty();
        this.contentEl.style.display = "flex";
        this.contentEl.style.flexDirection = "column";

        // 1. Add a clickable interactive eye icon to the top tab header actions
        this.addAction("eye", "Toggle Preview (Ctrl+E)", () => this.toggleMode());

        // 2. Create the Edit Layer (Textarea)
        this.editorEl = this.contentEl.createEl("textarea");
        this.editorEl.style.width = "100%";
        this.editorEl.style.height = "100%";
        this.editorEl.style.resize = "none";
        this.editorEl.style.backgroundColor = "var(--background-primary)";
        this.editorEl.style.color = "var(--text-normal)";
        this.editorEl.style.border = "none";
        this.editorEl.style.outline = "none";
        this.editorEl.style.padding = "24px";
        this.editorEl.style.fontFamily = "var(--font-monospace)";
        this.editorEl.style.fontSize = "var(--font-text-size)";

        // 3. Create the Preview Layer (Styled exactly like Obsidian's native reader)
        this.previewEl = this.contentEl.createEl("div");
        this.previewEl.classList.add("markdown-preview-view", "markdown-rendered");
        this.previewEl.style.width = "100%";
        this.previewEl.style.height = "100%";
        this.previewEl.style.overflowY = "auto";
        this.previewEl.style.padding = "24px";
        this.previewEl.style.display = "none"; // Hidden initially

        // 4. Global Hotkey Interceptor for Ctrl+E / Cmd+E
        this.contentEl.addEventListener("keydown", (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "e") {
                e.preventDefault();
                e.stopPropagation();
                this.toggleMode();
            }
        });

        const debouncedSave = debounce(async () => {
            if (!this.plugin.sessionPassword) return;
            const plaintext = this.editorEl.value;
            this.encryptedCache = await encryptText(plaintext, this.plugin.sessionPassword);
            this.requestSave();
        }, 300);

        this.editorEl.addEventListener("input", debouncedSave);
    }

    async toggleMode() {
        // Prevent switching toggles if the file is locked out
        if (this.editorEl.disabled && !this.plugin.sessionPassword) return;

        if (this.mode === "edit") {
            this.mode = "preview";
            this.editorEl.style.display = "none";
            this.previewEl.style.display = "block";
            await this.renderMarkdownPreview();
        } else {
            this.mode = "edit";
            this.previewEl.style.display = "none";
            this.editorEl.style.display = "block";
            this.editorEl.focus();
        }
    }

    async renderMarkdownPreview() {
        this.previewEl.empty();
        const plaintext = this.editorEl.value;

        // Call Obsidian's internal parser engine directly inside our element framework
        await MarkdownRenderer.renderMarkdown(
            plaintext,
            this.previewEl,
            this.file ? this.file.path : "",
            this
        );
    }

    async setViewData(data, clear) {
        this.encryptedCache = data;

        // Always reset UI state to safe editing mode layout on document loads
        this.mode = "edit";
        this.previewEl.style.display = "none";
        this.editorEl.style.display = "block";

        if (!data.trim()) {
            this.editorEl.value = "";
            if (this.plugin.sessionPassword) {
                this.editorEl.disabled = false;
            } else {
                this.editorEl.value = "Locked. Please set a session password to start editing...";
                this.editorEl.disabled = true;
                new PasswordModal(this.app, (password) => {
                    this.plugin.sessionPassword = password;
                    this.editorEl.value = "";
                    this.editorEl.disabled = false;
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
        this.editorEl.disabled = true;

        new PasswordModal(this.app, async (password) => {
            await this.decryptAndDisplay(data, password);
        }).open();
    }

    async decryptAndDisplay(data, password) {
        try {
            const plaintext = await decryptText(data, password);
            this.editorEl.value = plaintext;
            this.plugin.sessionPassword = password;
            this.editorEl.disabled = false;
        } catch (error) {
            this.editorEl.value = "ERROR: Decryption failed.";
            this.editorEl.disabled = true;
        }
    }

    getViewData() {
        return this.encryptedCache || "";
    }

    clear() {
        this.editorEl.value = "";
        this.encryptedCache = "";
    }
}

// --- MAIN INTEGRATION CLASS ---
module.exports = class VaultEncryptorPlugin extends Plugin {
    async onload() {
        this.sessionPassword = null;

        this.registerView(
            ENCRYPTED_VIEW_TYPE,
            (leaf) => new EncryptedView(leaf, this)
        );

        this.registerExtensions(['enc'], ENCRYPTED_VIEW_TYPE);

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
}