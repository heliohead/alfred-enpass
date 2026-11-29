# Enpass Preview for Alfred 5

1. Import `Enpass Preview.alfredworkflow`. It uses `enpl` and can coexist with the original `enp` workflow.
2. Enter the **Vault Folder** path when importing, or open Alfred Preferences → Workflows → Enpass Preview → Configure Workflow to set it later. Start with a disposable vault containing invented data. Use an absolute path or `~/…`, not the path to `vault.enpassdb` itself.
3. Quit Enpass with **⌘Q**. Type `enpl`, select **Unlock Enpass preview**, and enter that vault’s password in the masked macOS dialog.
4. Put the cursor in the app where you want to paste. Type `enpl <title>` in Alfred, select a result, then select a field. Alfred sends **⌘V** after the selected value is copied. If it only copies, check that Alfred has macOS Accessibility permission. To end the session early, type `enpl` with no query, then select **Lock Enpass preview**.

The workflow opens a private, read-only snapshot for up to three minutes and stops using it if it detects changes to the source. It does not write to the source vault or save its password in Keychain. While unlocked, the helper holds vault access and SQLite may retain decrypted pages in memory. An interrupted process may leave an encrypted snapshot in the private session directory until the next unlock. This preview supports password-only vaults, not key files.

Alfred receives item titles, field labels and selection tokens, not field values. The clipboard is tagged transient and concealed, but other clipboard managers or apps may still read it. Clipboard content is **not** automatically cleared by this workflow; copy something else when finished. Test with invented data first, and don't reuse the original workflow against a real vault.
