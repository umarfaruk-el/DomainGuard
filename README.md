# DomainGuard site (self-service)

Welcome page with an animated walkthrough -> enter your website and email -> prove you own the domain -> pay -> automatic PDF audit, emailed to you.
There is no free check and no sample report: nothing about a site is revealed before ownership is proven and the audit is paid for. All sales are final (no refunds).
Payments run in **test mode** (a fake checkout page) until a real provider is connected.

## Run it locally (Windows PowerShell)

```powershell
cd domainguard_site
pip install -r requirements.txt
$env:ANTHROPIC_API_KEY="sk-ant-..."     # or OPENAI_API_KEY / XAI_API_KEY / DEEPSEEK_API_KEY
python app.py
```
Open http://localhost:5000. Skip the key line if your key is already saved as a permanent environment variable.

To try the paid flow on a site you control: enter its domain and your email on the welcome page, add the DNS TXT record
(or upload the file) the next page shows you, press verify, then use the test checkout.

## Settings (environment variables)

| Variable | Purpose |
|---|---|
| ANTHROPIC_API_KEY, OPENAI_API_KEY, XAI_API_KEY, DEEPSEEK_API_KEY | At least one, for writing reports (same fallback order as the desktop tool) |
| PAYMENTS_MODE | `dev` (default) = fake checkout |
| DOMAINGUARD_ENV | Set to `production` when live. The app refuses to start in production with test payments |
| PRICE_DISPLAY | Price text shown on the site (default `$4.99`; the real price is set in the payment provider) |
| DOMAINGUARD_CONTACT | Support email shown on the site (default uf2317296@gmail.com). You can also change it on the /admin/settings page |
| DOMAINGUARD_DB, REPORTS_DIR | Where orders (SQLite) and PDFs are stored |
| GOVERNING_LAW | Country whose law governs the terms (default Nigeria) |
| SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM | Lets the site email each customer their report and email you alerts (Gmail: smtp.gmail.com, 465, your address, and an App Password) |
| ALERT_EMAIL | Where your alerts are sent |
| SITE_URL | Public address used in report emails, such as https://yourdomain.com (default http://localhost:5000) |
| ADMIN_KEY | Protects /admin/status and /admin/settings. Required in production; locally those pages open from your own computer without it |
| RETRY_EVERY_SECONDS | How often failed paid orders are retried (default 300) |
| SECRET_KEY | Signs login cookies. If you don't set it, a random key is created once and kept in the database |

## How it protects you and the sites it scans

- The audit's exposed-file checks and subdomain discovery run only after the buyer proves ownership (DNS TXT record or a file at /.well-known/).
- Every outbound request refuses private, loopback and internal addresses, re-checks each redirect, and caps response size (netguard.py).
- Contents of exposed files are never stored, only that the file exists and its size.
- The site sends its own security headers (CSP, HSTS in production, and others).

## If your AI credit runs out

The site can't buy credits itself. Providers do that from their own billing settings, so turn on auto-reload there:
Anthropic: Console, Plans & Billing, Edit in the auto-reload section (set the minimum balance and the amount to reload to).
OpenAI: Billing, Auto recharge.

Meanwhile the site:
1. Keeps the order and saves the scan, so a retry only redoes the report writing.
2. Retries failed paid orders every 5 minutes for 30 days, so they finish once the credit refills (all sales are final, so a paid report is always eventually delivered).
3. Emails you when the problem starts and again when it's fixed, with the times and how many orders were waiting. Receipts for credit purchases come from your provider.
4. Never pauses sales. If auto-reload fails (for example a declined card), the alert email is how you find out.
5. Works best with two or more provider keys set, so one running dry stops nothing.

Every finished report is also emailed to the customer (PDF attached) once SMTP is set up.

## Accounts

Sign up and sign in are optional: a customer can still buy an audit without one. An account gives a "My reports" page, and password reset works by email once SMTP is set up.

## Run the tests

```
python tests/test_site.py
```
No network or API credit needed.

## Not built yet (needed before going live)

1. Creem checkout and webhook. An order must only be marked paid by a webhook whose signature you verify.
2. Have a lawyer read the terms, privacy and no-refund pages (drafted and already in the site). A blanket no-refund policy can't override consumer law or payment-provider rules in some countries.
3. Hosting: needs outbound internet, one always-running process, HTTPS and your domain. Run it in a container that restricts outbound traffic; a DNS-rebinding race between the address check and the request is a known small gap in any app like this.
4. Real client IPs behind the host's proxy, for rate limits.
5. Re-scan with a progress comparison (the old Premium feature) can be added after launch.
