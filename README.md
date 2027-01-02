<p align="center"><img src="https://raw.githubusercontent.com/Sampati-Plugins/.github/main/assets/sampati-banner.png" alt="Sampati — Compliance, Proven. 55+ verified plugins." width="100%"></p>

<p align="center"><img src="https://cdn.simpleicons.org/zoho" alt="Zoho logo" height="28"></p>

# sampati-plugin-zoho — Zoho

Official MIT-licensed Sampati platform plugin (`zoho.org`) for **Zoho** — India-first (`zoho.in`) and global data center support for read-only users, roles, MFA status, audit logs, and data backup metadata mapped to DPDP & ISO 27001 controls.

## Quickstart

Rust plugin built on sampati-sdk v0.1.4-beta. Build the binary into `bin/` as shown below; Sampati runs `./bin/sampati-plugin-zoho` over the stdio protocol.

```bash
cargo test
cargo build --release
mkdir -p bin && cp target/release/sampati-plugin-zoho bin/
```

See [docs/SETUP.md](docs/SETUP.md) for Zoho API Console OAuth setup.

## License

MIT — © VayuX Systems LLP

---

<sub>The Zoho name and logo are trademarks of their respective owners. Sampati is not affiliated with or endorsed by Zoho.</sub>
