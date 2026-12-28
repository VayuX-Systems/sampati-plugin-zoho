# Zoho Plugin Setup Guide (Least Privilege)

1. Open **Zoho API Console** for your data center (India: `https://api-console.zoho.in`).
2. Create a **Self Client** (or Server-based Application) and note `client_id` and `client_secret`.
3. Generate a grant code with **only** these read-only scopes:
   - `ZohoCRM.users.READ`
   - `ZohoCRM.settings.roles.READ`
   - `ZohoCRM.settings.data_backup.READ`
   - `ZohoCRM.settings.READ`
4. Exchange the grant code for a `refresh_token`.
5. Configure `region` (default `in`), `client_id`, `client_secret`, and `refresh_token` in Sampati CE.

## Known Limitations

- Zoho CRM user payloads do not always expose per-user MFA status; when absent, the plugin records `collection_status: "partial"` honestly rather than assuming MFA is enabled.
- No CRM customer records, emails, or Books financial transactions are collected.
