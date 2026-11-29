# PEVV sync backend (optional)

`migrations/0001_pevv_sync.sql` is everything PEVV needs from a Supabase project: one table of encrypted
blobs with row-level security, and Realtime policies for the vault-QR relay. It stores ciphertext only.

Setup, configuration and the privacy properties are in [docs/SYNC_SELF_HOSTING.md](../docs/SYNC_SELF_HOSTING.md).

`bootstrap.sql` is migrations 0001, 0002 and 0003 in one re-runnable script for the Supabase SQL editor; `scripts/test-sql.mjs` runs it twice on a fresh database.
