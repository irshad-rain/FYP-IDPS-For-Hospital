# Dashboard authentication and authorization

Implemented 18 December 2026 for the isolated synthetic development lab.

## Sign in and manage accounts

Open the dashboard at `http://127.0.0.1:5000/`. It now redirects to `/login`. The initial development administrator is **admin / admin**. This is a dashboard account, separate from the HMS and Orthanc service accounts.

An administrator can open **Users** to create named accounts, select roles, disable accounts and reset passwords. New or reset passwords must contain 8–128 characters. Every user can change their own password through **My account**, after entering their current password. Password changes require signing in again. At least one administrator must remain active.

Only the first administrator is bootstrapped when the user table is empty. `FYP_BOOTSTRAP_ADMIN_PASSWORD` can supply an alternative initial password. Changing this environment variable does not overwrite an existing account. There are no shared default Analyst, Approver or Viewer accounts; create them through Users.

## Permissions

| Capability | Viewer | Analyst | Approver | Admin |
|---|---|---|---|---|
| Read incidents, assets, system and lab status | Yes | Yes | Yes | Yes |
| Read audit history | No | Yes | Yes | Yes |
| Acknowledge, resolve or mark false positive | No | Yes | No | Yes |
| Request response approval | No | Yes | No | Yes |
| Approve or reject another account's request | No | No | Yes | Yes |
| Import sensor alerts | No | Yes | No | Yes |
| Edit assets | No | No | No | Yes |
| Run lab scenarios or view lab service credentials | No | No | No | Yes |
| Create, disable or update user accounts | No | No | No | Yes |
| Change own password or sign out | Yes | Yes | Yes | Yes |

Checks run on the server for every request. Navigation and buttons reflect those permissions for usability; manually calling a hidden API does not bypass the checks. New registered endpoints are denied until assigned a permission. Unauthenticated APIs return 401; permission or CSRF failures return 403.

## Independent approval and attribution

An approval request stores the requesting user ID and time. Approval or rejection requires a pending recorded request and a different account with approval permission, including when the requester is an administrator. Database row locking prevents two successful decisions on one pending request. Historical pending items without a named requester need a new recorded request before approval. Protected-tier checks still apply. Approval remains a simulation; it does not change firewall rules.

New decision and administrative audit entries identify the signed-in username, user ID and role. Existing historical audit entries retain their original attribution.

## Passwords, sessions and request protection

Dashboard passwords are stored as salted Werkzeug scrypt hashes in PostgreSQL. Login errors are generic. Five failed attempts for a username trigger a 15-minute lock; an additional IP limit applies after 30 failures. Unknown usernames follow the same failure flow. No password or session token is written to the audit log.

Session tokens are random and stored as hashes in PostgreSQL; the browser holds a signed, HttpOnly, SameSite=Strict `idps_session` cookie. The HMS uses a separate `hms_session` cookie. Sessions expire after 30 minutes without authenticated requests or eight hours from sign-in. Background dashboard polling counts as activity. Logout revokes the server session, and disabling an account or changing its role/password revokes that account's existing sessions.

Login forms and state-changing API requests require CSRF tokens. Responses prevent caching and framing. Local HTTP remains supported for the VM/SSH-tunnel workflow. `FYP_COOKIE_SECURE=1` marks the cookie Secure when an HTTPS deployment is configured; this setting does not itself install TLS.

## Storage and verification

The additive migration creates `dashboard_users`, `dashboard_sessions` and `dashboard_login_attempts`, and adds requester columns to `incidents`. Existing incident, asset, HMS and Orthanc records are preserved. User/session tables and secret files are runtime data, excluded from source exports.

Run tests in the Ubuntu environment:

```bash
cd /home/vboxuser/fyp-idps
python3 -m unittest discover -s tests -v
```

Tests use a uniquely named disposable PostgreSQL schema with no live-schema fallback. They exercise unauthenticated access, role/API denials, CSRF, login throttling, password hashes, independent approval, session replay/expiry, account updates, last-admin protection and a password-reset/login race. They do not generate attack traffic or use production table fixtures.

The active entry point is `app/operational.py`. The older `app/app.py` retains the seed inventory and delegates its command-line entry point to the protected application.

Implementation references: [Flask security considerations](https://flask.palletsprojects.com/en/stable/web-security/), [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), and [OWASP authentication guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html). These informed the implementation; passing the included tests is not a certification of security.
