# AURA STORE

A public app directory with a private administrator panel. The website interface is English-only.

## Features

- Public app listing with search
- First-time administrator account setup
- Username and password login (no Gmail login)
- Add, edit, and delete app entries
- Change administrator username and password
- Passwords are PBKDF2-hashed; session tokens are stored as hashes
- App changes are saved in D1 and appear publicly without redeploying

## Requirements

- A Cloudflare account
- Node.js and npm
- Wrangler CLI

## Deployment

1. Install Wrangler: `npm install -g wrangler`
2. Sign in: `npx wrangler login`
3. Create a D1 database: `npx wrangler d1 create aura-store-db`
4. Copy the database ID from the command output into `wrangler.toml`, replacing `REPLACE_WITH_YOUR_D1_DATABASE_ID`.
5. Create the tables: `npx wrangler d1 execute aura-store-db --remote --file=./schema.sql`
6. Add a session salt secret: `npx wrangler secret put SESSION_SALT`
   - Enter a long, random secret when prompted. Keep it private.
7. Deploy: `npx wrangler deploy`

After deployment, open your website's `/admin.html` page. On the first visit, create your own administrator username and password. Use a unique password with at least 12 characters. Do not share your password in chat or commit it to source control.

## Updating apps

Use the Admin Panel to add, edit, or delete app entries. These changes are stored in D1 and do not require another deployment.

## Important

- The ZIP is a starter project, not a live website. You must deploy it and configure the D1 database first.
- Keep your Cloudflare account secure.
- Use HTTPS app URLs where possible.
- Cloudflare plan limits and pricing may change; check your account dashboard for current limits.
