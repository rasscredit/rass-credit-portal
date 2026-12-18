# Build Notes, Rass Credit Client Portal (Public Version)

Built 2026-12-18 as a new standalone codebase in this folder. The Muse hosted portal was not touched. Stack: one Express app in server.js, SQLite through the node:sqlite module built into Node 22+, uploads on local disk under DATA_DIR/uploads, nodemailer for SMTP, multer for uploads, server rendered pages with vanilla JS only on the booking page. No build step beyond npm install. Dockerfile included.

## Verified by actually running it

The app was booted locally (Node v24.22.1) with dummy test data only, SMTP left unconfigured on purpose, a throwaway DATA_DIR under /tmp, and every flow below was exercised with curl against the running server. Test data was deleted after the run.

- Boot: `node server.js` and separately `npm start` both boot clean, print the config summary, and serve GET / with 200. GET /learn, /reports, /optout, /book, /signup all 200.
- Intake: two dummy clients created. Client 1 (Tier 1) got file number, session, and a 10 character access code in the redirect. Client 2 (Tier 2) named Client 1 in "Who referred you?" and the referral matched automatically: the owner dashboard showed the referral with $45 owed and total owed $45.
- Login: wrong password refused with the plain error; right password signed in to /portal. Portal with no session redirects to /login.
- Access code login: correct code signed Client 1 in; a wrong code was refused.
- Upload: a dummy PDF uploaded into Client 2 Round 1, showed on the client portal and on the owner client page, and the owner download returned 200. An .exe upload was refused with "Only PDF, JPG, and PNG files are allowed." Client 1 could not download Client 2's file (404), so files are private per client. Delete own file before ready worked and removed the row.
- I'm Ready: Round 1 for Client 2 flipped to ready; a second Ready attempt was refused. Server log showed both notices created and marked logged (SMTP off): kind=ready to rasscredit@gmail.com and kind=receipt to the client listing the round, with subjects matching the Muse portal wording.
- Forgot password with SMTP unconfigured: known email and unknown email got the identical redirect message. The 6 digit code was recovered from the server log (that is the documented fallback when SMTP is off). Wrong code refused; right code set the new password; reusing the same code refused; old password refused at login; new password signed in.
- Scheduler: /api/slots for Sunday 2026-12-20 returned closed; Monday 2026-12-21 returned 12:00 PM through 7:30 PM starts; Saturday 2026-12-19 returned starts ending 4:30 PM. Booking Monday 12:00 PM succeeded, the booking notice was logged to the owner address, booking the same slot again was refused, and 12:00 PM no longer appeared in the open list.
- Owner side: /owner with no session redirects to /owner/login; wrong owner password refused; right password opened the dashboard showing both clients, round statuses, the booking with its phone number, the referral, portal alerts, and all 5 email notices with status logged. Owner Complete on Client 2 Round 1 marked it done, logged a kind=round_complete notice to the client, and the client portal showed the round as Complete.
- Password storage: the stored value for a test client begins with the pbkdf2$100000 marker (salted PBKDF2, 175 chars), no plain text anywhere.
- Content guards: the owner phone number digits appear on none of the public pages checked (/, /learn, /reports, /optout, /signup); the signup page shows no dollar amounts (tiers carry no prices); the only prices anywhere are the Experian and IdentityIQ membership prices on /reports ($24.99, $21.49, $31.49, $34.99 trial warning), plus the $45 referral fee on the owner side. The word "guaranteed" appears only inside the disclaimer that says results are never guaranteed.

## Left unverified

- Real SMTP delivery was not tested (no real credentials used, by instruction). With SMTP set, notices flip to sent or failed with the error recorded; with it unset they are logged, which is what was tested.
- The Dockerfile was written but not built or run in this environment (no Docker check run). It is a plain node:22-slim image running npm install and npm start.
- No host deploy was performed (by instruction, nothing deployed, nothing bought). README has the Render and Railway steps.
- Reset code expiry (30 minutes) is enforced in code and the used and wrong code paths were tested live; the expired path itself was not waited out, it shares the same refusal branch that was tested.
- Concurrent double submit races on booking are guarded by a taken check at post time, not a database unique constraint. Fine at this scale, noted honestly.
