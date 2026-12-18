# Rass Credit Client Portal, Public Version

A standalone web app for Rass Credit Mission clients. Clients create a login, upload credit reports and documents round by round (Rounds 1, 2, 3), book a free 10 minute call, learn credit basics, follow opt out steps, and get receipt and completion emails. The owner works every file from one password protected owner side: client files, booked calls, referrals at $45 each, and the email notice log.

This is a separate codebase from the Muse hosted portal. It runs anywhere Node.js runs, stores everything in one SQLite file plus an uploads folder, and needs no build step.

## Run it locally

Needs Node.js 22 or newer (it uses the SQLite support built into Node).

```bash
cd rass-credit-portal-public
npm install
cp .env.example .env   # then edit .env and set OWNER_PASSWORD and SESSION_SECRET
npm start
```

Open http://localhost:3000 for the client site and http://localhost:3000/owner/login for the owner side.

## Environment variables

| Variable | Required | What it does |
| --- | --- | --- |
| `PORT` | No | Port to listen on. Render and Railway set this for you. Default 3000. |
| `OWNER_PASSWORD` | Yes | Password for the owner side at /owner/login. If empty, the owner side stays locked. |
| `OWNER_ALERT_EMAIL` | No | Where owner alert emails go. Default rasscredit@gmail.com. |
| `SESSION_SECRET` | Yes | Long random string used for session safety and reset code hashing. |
| `DATA_DIR` | No | Folder holding portal.db and the uploads folder. Default ./data. On a host, point this at a persistent disk or the data is lost on redeploy. |
| `SMTP_HOST` | For email | SMTP server. For Gmail use smtp.gmail.com. |
| `SMTP_PORT` | For email | 465 for Gmail SSL. |
| `SMTP_USER` | For email | The sending mailbox, for example rasscredit@gmail.com. |
| `SMTP_PASS` | For email | For Gmail this must be an App Password (Google Account, Security, 2-Step Verification, App passwords), not the normal account password. |
| `SMTP_FROM_NAME` | No | Sender name on every email. Default Rass Credit Mission. |

If SMTP is not set, the app still runs. Every email is written to the server log and marked `logged` in the owner Email Notices list instead of `sent`.

## Deploy on Render

Use a paid instance, not the free tier. Free web services cannot attach a persistent disk, so client files would be lost, and free services block outbound SMTP ports 465 and 587, so Gmail sending would fail. The smallest paid instance plus a 1 GB disk is the starting route, and paid instances can send on port 465.

1. Push this folder to a GitHub repo.
2. In Render: New, Web Service, connect the repo.
3. Build command: `npm install`. Start command: `npm start`. Or pick Docker and Render will use the included Dockerfile.
4. Add a persistent disk (Files, Disks) mounted at `/var/data`, size 1 GB is plenty to start.
5. Set environment variables: `DATA_DIR=/var/data`, `OWNER_PASSWORD`, `SESSION_SECRET`, `OWNER_ALERT_EMAIL=rasscredit@gmail.com`, and the five SMTP variables.
6. Deploy. Open the service URL, create a test client, and check the owner side.
7. Optional: add your custom domain under Settings, Custom Domains, and point the domain DNS at Render as instructed there.

## Deploy on Railway

Note first: Railway only allows outbound SMTP on Pro and above. Free, Trial and Hobby plans block it, so Gmail app password sending will not work on those plans. Render paid is the simpler route for this app as built.

1. Push this folder to a GitHub repo.
2. In Railway: New Project, Deploy from GitHub repo. Railway detects the Dockerfile, or set build to npm install and start to npm start.
3. Add a volume mounted at `/var/data`.
4. Set variables: `DATA_DIR=/var/data`, `OWNER_PASSWORD`, `SESSION_SECRET`, `OWNER_ALERT_EMAIL=rasscredit@gmail.com`, and the five SMTP variables. Railway sets `PORT` itself.
5. Under Settings, Networking, generate a public domain, or attach your own domain.
6. Deploy and test the same way as above.

## How the pieces work

- Client intake asks name, email, phone, date of birth, last 4 of Social only, mailing address, program tier (no prices shown), who referred you, and a password the client creates (at least 8 characters, typed twice). Passwords are stored only as salted PBKDF2 hashes.
- Clients sign in with email and password. The private access code from intake also works as a backup sign in.
- Forgot password emails a one time 6 digit code, good about 30 minutes, one use. The page answers the same way whether or not the email is on file.
- Each round takes credit reports, photo ID, proof of address bill, and other files (PDF, JPG, PNG, up to 25 MB). A client can remove a file until they tap I am Ready. Ready flags the round, alerts the owner, and emails the client a receipt with the date and time in Central Time.
- Call booking runs Monday to Friday 12pm to 8pm and Saturday 12pm to 5pm Central, closed Sunday. Taken times are blocked. Bookings email the owner the client's number.
- The owner side shows every client and file, call bookings with status controls, referrals matched by name at $45 with mark paid, portal alerts, and the email notice log. The Complete button on a round emails the client the completion date and the next step.
- Content pages: Learn (Did You Know facts, Do's and Don'ts, tips), Get Your Reports (Experian and IdentityIQ steps and prices, checked December 2026), and Opt Out (OptOutPrescreen, Do Not Call, DMAchoice, the three bureau freezes, free reports).

## Notes

- Back up the DATA_DIR folder. It holds the whole business: portal.db plus every uploaded file.
- There are no prices for the program tiers anywhere in the app, no owner phone number anywhere, and no promised scores or guaranteed results anywhere. The reports guide lists the membership prices of Experian and IdentityIQ only, because clients pay those companies directly.
- Before taking real client ID documents on a public host, the owner still needs the legal and security gates from the main project (attorney review, Indiana bond) to be cleared.
