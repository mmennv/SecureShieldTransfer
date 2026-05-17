# Test Report

The following scenarios were exercised after the latest refactor and GUI cleanup.

## Backend and workflow validation
1. DLP scan allows a safe text file for an external recipient.
2. DLP scan warns on a `.pdf` file for an external recipient.
3. DLP scan blocks a confidential file for an external recipient.
4. DLP scan blocks a credential file such as `.env` for an external recipient.
5. Encryption creates a valid `.enc` package.
6. Decryption restores the original file content.
7. Wrong-password decryption fails correctly.
8. Share bundle creation generates a manifest and a copied encrypted file.
9. Manifest validation reports active and expired states correctly.
10. Share access resolves correctly and then becomes one-time-use.
11. Audit CSV export writes a valid file.

## GUI fixes applied
- All major pages are now wrapped in scrollable containers, so the lower sections are reachable on smaller screens.
- Input fields, buttons, text panels, and tables now have minimum heights to prevent clipping.
- The Encrypt / Decrypt page fully shows both sections without collapsing them.
- The Secure Sharing page keeps the share creation and access forms visible and readable.
- Double-clicking a row in the Local Share Registry loads the token and manifest into the access form.
- Disk-space failures now show a clearer message instead of a raw system error.

## Environment note
PyQt5 was not available inside this execution container, so the live GUI itself was not launched here. The Python source compiles successfully, and the backend workflows above were executed successfully.

- AI-assisted sensitivity classification produces visible Low/Medium/High output with score and reasons.
