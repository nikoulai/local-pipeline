# Telegram hunt launcher

The `hunt-launcher` Hermes plugin exposes four Telegram-only slash commands:

- `/hunt <scope-url>` prepares a balanced hunt.
- `/hunt_deep <scope-url>` prepares a deep hunt.
- `/hunt_confirm <token>` starts a prepared hunt within ten minutes.
- `/hunt_cancel <token>` discards a prepared hunt.

Commands fail closed outside a direct Telegram chat and unless the sender is an
explicit numeric ID in `TELEGRAM_ALLOWED_USERS`. Confirmations are single-use,
expire after ten minutes, and are bound to the originating user and chat.

Confirmed hunts are launched as transient user-systemd services, so they are
separate from the Hermes gateway process. The plugin passes the URL as an argv
element and never through a shell. `huntctl` remains the authoritative scope
validator, lock owner, audit orchestrator, and Telegram notifier.
