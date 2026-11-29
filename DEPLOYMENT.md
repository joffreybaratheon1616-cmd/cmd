# NEWPVT Telegram Session Manager — Ubuntu VPS Deployment & Operations Guide

## 1. Prerequisites & MongoDB Setup
- **OS:** Ubuntu 22.04 / 24.04 LTS (64-bit)
- **Python:** Python 3.10+ (3.10–3.12 recommended)
- **MongoDB:** MongoDB 6.0+ or 7.0+ running and reachable via `MONGODB_URI` (default database `MONGODB_DATABASE=newpvt_session_manager`).
- **Session Storage:** Raw Telegram `.session` files stay on disk under `accstore_data/packs/` and are never stored as raw files or authentication keys in MongoDB.

### Install & Start MongoDB on Ubuntu
```bash
sudo apt-get update && sudo apt-get install -y gnupg curl ca-certificates
curl -fsSL https://www.mongodb.org/static/pgp/server-7.0.asc | sudo gpg --dearmor -o /usr/share/keyrings/mongodb-server-7.0.gpg
echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list
sudo apt-get update && sudo apt-get install -y mongodb-org
sudo systemctl enable --now mongod
sudo systemctl status mongod --no-pager
```

## 2. Application Installation & Permissions
```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin newpvt || true
sudo mkdir -p /opt/newpvt-main
sudo unzip -q newpvt-mongodb-final.zip -d /opt
sudo chown -R newpvt:newpvt /opt/newpvt-main
cd /opt/newpvt-main
sudo -u newpvt python3 -m venv .venv
sudo -u newpvt .venv/bin/pip install --upgrade pip
sudo -u newpvt .venv/bin/pip install -r requirements.txt
sudo -u newpvt cp .env.example .env
chmod 600 .env
sudo -u newpvt mkdir -p accstore_data/packs accstore_data/backups
chmod 700 accstore_data
```
Edit `/opt/newpvt-main/.env` with your real `API_ID`, `API_HASH`, `BOT_TOKEN`, `ADMIN_IDS`, `MONGODB_URI`, and `MONGODB_DATABASE`.

## 3. Legacy JSON Migration & Rollback
If migrating from an older JSON registry (`registry.json` or `temp_mail_vault.json`):
```bash
cd /opt/newpvt-main
sudo -u newpvt .venv/bin/python migrate_to_mongodb.py   --registry accstore_data/registry.json   --backup-dir accstore_data/backups   --temp-mail-vault temp_mail_vault.json
```
To roll back both the legacy JSON file and migrated MongoDB records (`migrated_from_registry: true`):
```bash
sudo -u newpvt .venv/bin/python migrate_to_mongodb.py   --rollback accstore_data/backups/registry_backup_<TIMESTAMP>.json   --registry accstore_data/registry.json
```

## 4. First Startup, Restart & Log Inspection (systemd)
```bash
sudo cp /opt/newpvt-main/newpvt-session-manager.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now newpvt-session-manager.service
sudo systemctl restart newpvt-session-manager.service
sudo journalctl -u newpvt-session-manager.service -n 100 --no-pager
sudo journalctl -u newpvt-session-manager.service -f
```

## 5. Backup & Recovery
- **MongoDB Backup & Restore:** Use `mongodump --uri="$MONGODB_URI" --db="$MONGODB_DATABASE" --out=/opt/newpvt-main/accstore_data/backups/mongo_dump` and `mongorestore --uri="$MONGODB_URI" --drop /opt/newpvt-main/accstore_data/backups/mongo_dump/<db>`.
- **Session Files Backup:** Archive `accstore_data/packs` with restricted permissions (`chmod 700`) and keep offline copies encrypted.

## 6. Configuration and runtime persistence
- Copy `.env.example` to `.env`; set `API_ID`, `API_HASH`, `BOT_TOKEN`, `MONGODB_URI`, and `MONGODB_DATABASE`.
- Application metadata is stored in MongoDB. `accstore_data/packs/` contains account session files and remains filesystem-backed by design.
- Run the migration command before first production startup when a legacy `accstore_data/registry.json` exists. Keep the generated backup until migrated counts and application records have been checked.
- The included systemd unit runs from `/opt/newpvt-main` as the restricted `newpvt` service account.
