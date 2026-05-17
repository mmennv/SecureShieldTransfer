# SecureShield Transfer

SecureShield Transfer is a local-first desktop project for secure file encryption, DLP enforcement, portable share bundles, and complete audit logging.

## Features
- AES-256-GCM file encryption and decryption using a user password
- DLP engine with file-type, keyword, and regex policies
- External recipient awareness for warn/block decisions
- Portable share bundles with expiration and one-time-use status
- SQLite audit logs with CSV export
- Dashboard for activity summary
- Scrollable responsive pages for smaller laptop screens

## Setup
```bash
pip install -r requirements.txt
python main.py
```

## Recommended demo flow
1. Open the app.
2. On **Encrypt / Decrypt**, choose a file and recipients.
3. Run **DLP Scan**.
4. Encrypt the file if allowed.
5. Go to **Secure Sharing** and create a share bundle.
6. Validate the manifest.
7. Access the share using the manifest and password.
8. Review **Audit Logs** and export CSV.

## Notes
- The app stores local data in `data/secureshield.db`.
- Share bundles are saved in `data/shares/<token>/`.
- Resetting the app means deleting `data/secureshield.db` and the `data/shares` folder.
- If you see a disk-space error while decrypting or accessing a share, save to a drive with more free space.


## Bonus Feature
- **AI-assisted sensitivity classification**: after every DLP scan the system produces a visible risk level (Low / Medium / High), a numeric score, and a short explanation of the triggered indicators.
