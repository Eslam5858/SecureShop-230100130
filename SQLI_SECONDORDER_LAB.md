# Second-Order SQL Injection — Teaching Lab (High, hard to reach)

> ⚠️ **Intentional vulnerability for learning.** This one is *High severity* but **hard to
> reach**: the attacker only stores a harmless-looking name; the injection detonates later,
> inside the **admin panel**, when an admin runs a routine check. Secure fix at the bottom.

---

## 1. Why it's "hard to reach"

Unlike a normal SQLi you fire and see instantly, this one is **second-order** (stored):

| Stage | Who | Where | What happens |
|------|-----|-------|--------------|
| 1. Store | any logged-in user | `Account → Profile` (UI) | sets **Full name** to a payload — saved **safely** (parameterized). Nothing happens. |
| 2. Detonate | an **admin** | `Admin → Users → Dup check` (UI) | the stored name is read back into **raw SQL** → injection runs in the admin's context |

So it is hard to reach because:
- the attacker **cannot trigger it themselves** — they must wait for an admin to open the page;
- the sink lives in the **admin area** (needs auth **+ admin role + MFA**);
- at store-time the input looks completely benign (no error, no output) — a tester poking the
  profile form sees nothing;
- the payload must fit the **100-char** `full_name` column and balance the SQL quoting.

That combination is exactly what makes second-order bugs slip past reviews and scanners.

---

## 2. What I changed (the vulnerability)

**File:** `app/admin/routes.py` → new route `user_duplicates()` (a "duplicate-account / fraud
check" feature). The safe write is untouched in `app/account/routes.py`; the bug is only in how
the admin side **reads it back**:

```python
name = target.profile.full_name          # value the USER controls (stored earlier, safely)
raw_sql = (
    "SELECT u.id, u.email, u.role FROM users u "
    "JOIN user_profiles p ON p.user_id = u.id "
    "WHERE p.full_name = '" + name + "'"   # <-- stored value concatenated into raw SQL
)
matches = db.session.execute(text(raw_sql)).fetchall()
```

Root cause: trusting **stored data** as safe. Input that was parameterized on the way *in* is
still attacker-controlled on the way *out* — it must be parameterized again here.

Supporting UI: `app/templates/admin/users.html` got a **"Dup check"** link per user, and
`app/templates/admin/duplicates.html` renders the results.

---

## 3. How to reproduce in the UI (take screenshots)

### 📸 Stage 1 — attacker stores the payload (as a normal user)
1. Log in as a normal user (e.g. `user@test.com`), or register one.
2. Go to **Account → Profile**.
3. In **Full name**, paste exactly (65 chars):
   ```
   z' UNION SELECT id, email||':'||password_hash, role FROM users-- 
   ```
   *(keep the space after `--`)*
4. **Save changes** → "Profile updated." *(Screenshot: looks totally harmless — it's just a name.)*

### 📸 Stage 2 — admin detonates it (as admin)
5. Log in as **admin** (`admin@test.com`) and pass the TOTP/2FA step.
6. Go to **Admin → Users**.
7. Click **Dup check** next to the attacker's row.
8. The "Duplicate-account check" page lists, in the **Email** column, **every user with their
   Argon2 password hash**, e.g.:
   ```
   1 | user@test.com:$argon2id$v=19$m=65536,t=3,p=4$goqJ...
   2 | admin@test.com:$argon2id$v=19$m=65536,t=3,p=4$aMSf...
   ```
   *(Screenshot: the fraud-check page is leaking all password hashes — the money shot.)*

**Proven output** (from `scratchpad/poc_secondorder.py`, run against this DB):
```
STAGE 1 (store): full_name saved via ORM = "z' UNION SELECT id, email||':'||password_hash, role FROM users-- "
STAGE 2 (admin trigger) ->
  1 | user@test.com:$argon2id$...  | user
  2 | admin@test.com:$argon2id$... | admin
```

---

## 4. Impact (why it's High)

- **Full disclosure of every user's password hash**, including the admin's → offline cracking
  → full account takeover.
- Also allows arbitrary read of any table (schema, orders, coupons) via other UNION payloads.
- Executes with the admin's privileges inside the trusted admin panel.
- *Not* Critical only because it needs an admin to open the page (no direct unauthenticated
  trigger) and SQLite's driver blocks stacked `;`-statements, so you read data rather than
  directly running an `UPDATE`.

**Severity:** High · **CVSS 4.0 ~8.x** (stored, admin-triggered, confidentiality = high).

---

## 5. The fix (parameterize the read-back)

Replace the concatenation with a bound parameter — the stored name becomes pure data again:

```python
raw = text(
    "SELECT u.id, u.email, u.role FROM users u "
    "JOIN user_profiles p ON p.user_id = u.id "
    "WHERE p.full_name = :name"
)
matches = db.session.execute(raw, {"name": name}).fetchall()
```

Or better, use the ORM:
```python
matches = (db.session.query(User.id, User.email, User.role)
           .join(UserProfile, UserProfile.user_id == User.id)
           .filter(UserProfile.full_name == name).all())
```

**Lesson:** "it was validated/parameterized when stored" is **not** a defense. Every time data
crosses into a SQL string it must be bound — at read time too. That's what makes second-order
injection sneaky.

### To fully revert the lab
Remove the `user_duplicates()` route from `app/admin/routes.py`, the **Dup check** link + the
extra `<th>Checks</th>` in `app/templates/admin/users.html`, and delete
`app/templates/admin/duplicates.html`.
