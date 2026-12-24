---
name: security-gate
description: Called with a repository and a commit; reads the code that commit introduced the way an attacker would, reports the vulnerabilities and fixes critical/high findings. Use after every commit, before pushing.
---

# Security gate: an attacker's review of each commit before the push

This skill reads new code in the user's own repositories the way an attacker trying to break into the system
would, asking "how would I abuse this change?" of every line. The goal is defensive: holes are found, reported and
fixed before the push. Nothing is pushed without a `PASS` verdict.

## Fixed rules

- Only the user's own repositories and code are audited.
- Proof of concept is produced only locally: the app running on localhost, a unit test or tracing the flow in code.
  No requests, scans or deletions against live sites, third-party APIs or anyone else's systems.
- Real secret values never appear in the report; mask them as the first 4 characters + `…` (e.g. `sk_l…`).
- Reports are never committed. Publishing a map of the holes in a public repository helps attackers. Reports live
  under `.security/`, kept out of git through `.git/info/exclude`.
- An unproven suspicion is a "Note", not a "Finding". Noisy reports do not get read.
- Write the report and summary in the user's language; technical terms can stay in English.

## Invocation

```
/security-gate <repo> [commit | range] [--report-only]
/security-gate <repo> -a | --all [--report-only]
/security-gate setup <repo>
```

- **repo**: local path, `owner/repo` or repository name.
- **commit / range**: SHA, `HEAD` or `a..b`. If empty, only the last commit (`HEAD`) is audited.
- **-a / --all**: audit every unpushed commit: `@{u}..HEAD`. Without an upstream use
  `origin/<default-branch>..HEAD`. With no remote at all the repository has never been pushed, so audit the whole
  history (`git log --root`, first commit included). If `-a` is given together with a commit or range, tell the
  user about the conflict and apply `-a`.
- **--report-only**: no fixes, only the report.
- **setup**: run the Setup section below.

## Step 1: Reach the repository and work out the scope

1. If the repository is a local path, use it. Otherwise (cloud session) attach and clone it; ask for push access
   if fix commits will be pushed from there.
2. Do not change the user's working tree. If there are uncommitted changes, note in the report that they are out
   of scope.
3. Work out the scope:
   ```
   git log --oneline <range>
   git diff --stat <base>..<head>
   git diff -U15 <base>..<head>
   ```
   For the first commit use `git show --root <sha>`; for a merge commit `git diff <sha>^1 <sha>`.
4. Look at deleted lines too. A removed auth check, validation, rate limit or escape is also a hole.

## Step 2: Reconnaissance (an attacker maps the terrain first)

Before diving into the diff, do a short recon:

- **Stack and deploy target**: `package.json`, `requirements*.txt`, `pyproject.toml`, `Dockerfile`,
  `docker-compose*`, `vercel.json`, `netlify.toml`, `next.config.*`, `firebase.json`, `firestore.rules`,
  `supabase/`, `.github/workflows/`, `.env.example`.
- **Entry points**: routes, API handlers, webhooks, forms, file uploads, `postMessage`, cron jobs/workers, user
  input that reaches an LLM.
- **Attacker profiles**: anonymous internet user, a logged-in user who owns a different account, a cheating
  player, someone feeding malicious content to an LLM, a malicious dependency.
- **Valuable assets**: API keys, user data, brokerage accounts, payment flows, ad revenue, leaderboards, LLM budget.

For every changed function, find its callers (`grep -rn`). Can untrusted input reach this code? Start the report
with a 3-5 line summary of the attack surface.

## Step 3: Automated scanners (fast, deterministic)

Install what is missing (`pip install`, npm or a GitHub release). If a tool cannot be installed, write "could not
run" in the report and continue with the manual review. Never present a tool that did not run as if its coverage
existed.

- **Secrets**: `gitleaks git --log-opts="<range>" --redact -v`. Without a `.gitleaks.toml` in the
  repository, add `--config <skill_folder>/assets/gitleaks.toml`, which also finds formats gitleaks misses (a Discord
  bot token). Also run `gitleaks dir .` for un-ignored `.env` files and the like in the working tree.
- **SAST**: `semgrep scan --metrics=off --config p/default --config p/secrets <changed files>`. Add `p/javascript`,
  `p/typescript`, `p/react`, `p/nextjs`, `p/python`, `p/flask`, `p/django`, `p/dockerfile`, `p/github-actions` to
  match the stack.
- **Dependencies** (if a manifest or lockfile changed): `osv-scanner scan source -r .`, `npm audit --omit=dev` or
  `pip-audit -r requirements.txt`.

Scanner output is a hint, not a verdict. Every result is verified in Step 5; false positives are dismissed with a
one-line reason.

## Step 4: Manual attack review

For every changed hunk ask: "How would I abuse this?" Look not only at the diff but at the existing code it touches.

**Secrets and configuration**
- Hard-coded keys/tokens/passwords in code or config, a committed `.env`.
- Secrets leaking into the client bundle through `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` prefixes; a Supabase service
  role or Firebase admin key on the client.
- Debug mode left on in production, verbose error messages, public source maps.

**Authentication and authorisation**
- A new route without auth; checks done only on the client.
- IDOR: values such as `user_id` or `account_id` taken from the request without an ownership check.
- JWT: signature not verified, `alg: none`, no expiry. Cookies missing `HttpOnly`, `Secure` or `SameSite`.
- Supabase RLS disabled or `using (true)`; Firestore/Storage rules `allow read, write: if true`.

**Injection**
- SQL/NoSQL: string concatenation, f-strings in queries, `$where`.
- Commands: user input in `subprocess(..., shell=True)`, `os.system`, `exec`/`eval`, `child_process.exec`.
- Path traversal: file paths built from user input, zip slip.
- SSRF: the server fetching a user-supplied URL (internal network, `169.254.169.254`).
- Unsafe deserialisation: `pickle`, `yaml.load`, `Function(...)`.
- Template injection.

**Client side**
- XSS: `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, markdown/HTML rendered without sanitising.
- Open redirects, `postMessage` without an origin check.
- CSRF: state-changing endpoints without a token or SameSite.
- `Access-Control-Allow-Origin: *` or a reflected origin together with `credentials`. Missing CSP and security
  headers.

**Payments, webhooks and business logic**
- Stripe/LemonSqueezy webhook signature not verified, no idempotency.
- Price, plan or credit amount taken from the client.
- Race conditions: double spending, the same coupon used twice.

**Resource consumption**
- No rate limit on login, sign-up, password reset or LLM endpoints (brute force, billing attacks).
- Unbounded file or page sizes, regexes open to ReDoS.

**LLM features**
- Prompt injection that triggers tool calls or leaks keys or the system prompt.
- LLM output rendered as HTML, or passed to SQL or a shell.

**Cryptography**
- MD5/SHA1/plain hashes for passwords (instead of bcrypt/argon2).
- `Math.random`/`random` for tokens; fixed IVs, home-made crypto.

**File uploads**
- No extension/MIME validation, uploads stored in an executable directory, public buckets.

**Dependencies and supply chain**
- New packages: typosquatting suspicion, `postinstall` scripts, unmaintained packages, unpinned versions.

**CI/CD and infrastructure**
- GitHub Actions: unsafe checkout with `pull_request_target`; `${{ github.event.* }}` inside `run:` (script
  injection); secrets printed to logs.
- Dockerfile running as root, `.env` copied into the image; docker-compose with default passwords; database ports
  exposed to the outside.

**Logging**
- Tokens, passwords, account numbers or personal data in logs.

### Attack notes by project type

- **Browser games (HTML5)**: the client code is entirely in the attacker's hands. Score, leaderboard and in-app
  purchase validation must happen on the server or in the platform SDK. `postMessage` needs an origin check.
  Inputs such as player names must not reach `innerHTML`. No source maps, debug or cheat menus in the build.
- **Trading bots / brokerage integrations**: broker API keys never on the client or in the repository. Order
  endpoints sit behind auth and an allowlist. Keys carry minimal permissions (withdrawals off). Max position/loss
  kill switches cannot be bypassed. Paper and live trading cannot be swapped by a config mistake. No account
  details in logs.
- **Multi-tenant SaaS**: every query on tenant data is filtered by ownership (IDOR). RLS/rules enabled, payment
  webhook signatures verified, plan and price never taken from the client.
- **Social media management tools**: OAuth tokens stored encrypted with minimal scopes. The `state` parameter is
  used and `redirect_uri` is allowlisted. Nobody can post from another user's connected account.
- **Content-generating LLM agents**: prompt injection, LLM budget limits, storage of third-party API keys,
  generated content published as HTML.

## Step 5: Verify, prove, rate

For every candidate finding:

1. **Chain**: source (untrusted input) → transformations → sink, with `file:line`.
2. **Reachability**: can an attacker actually reach this path? Count existing protections too: framework
   auto-escaping, ORM parameters, middleware, WAF.
3. **Proof**: show it locally where possible. A unit test that triggers the hole or a `curl` to `localhost` is
   enough. Never send requests to production.
4. **Confidence**: "Confirmed" (proven) or "Likely" (clear chain, could not run it). "Possible" suspicions go to
   the Notes section.

**Severity**

- **Critical**: unauthenticated remote code execution, leaked secret/service key, auth bypass, access to all user
  data, triggering money or brokerage transactions.
- **High**: IDOR exposing another user's data, stored XSS, SQLi (even behind auth), SSRF into the internal network,
  unverified webhooks, open RLS/rules, IAP/payments without server validation.
- **Medium**: reflected XSS, CSRF, missing rate limits on login/LLM endpoints, wrong CORS, a reachable dependency
  CVE, client-trusted scores (leaderboard cheating).
- **Low**: missing security headers, verbose error messages, missing defence in depth.
- **Info**: improvement suggestions.

**Gate rule**

- One or more Critical or High findings means **BLOCK**.
- Medium findings are fixed by default. If the user explicitly accepts the risk, write it with the reason and date
  to `.security/accepted.md`; it then does not hold the gate. Later audits read this file and do not BLOCK on the
  same finding again.
- Low and Info findings are listed in the report and do not hold the gate.

## Step 6: Report

Write the report to `<repo>/.security/reports/YYYY-MM-DD-<short-sha>.md`. Make sure `.security/` is listed in
`.git/info/exclude`; add it if not. That keeps the report out of git without touching tracked files.

```markdown
# Security Gate Report: <repo> @ <range>
Date: … | Commits: … | Changed files: … | Stack: …

## Verdict: 🔴 BLOCK / 🟢 PASS  (Critical: x, High: x, Medium: x, Low: x)

## Attack surface summary
3-5 lines.

## Findings
### [C-1] <Title>: Critical · Confirmed
- **Where**: `path/file.ts:42` (commit `abc1234`)
- **Attack scenario**: 1) … 2) … 3) …
- **Proof**: source → sink chain / local test output
- **Impact**: …
- **Fix**: concrete code change
- **Status**: Open / Fixed (`<fix-sha>`) / Accepted

## Notes (unverified suspicions)

## Scanner summary
Tool, version, result; dismissed false positives with reasons.

## Out of scope / could not run
```

Give the chat a short summary: the verdict, a findings table (ID, title, severity, location) and the report path.
Keep it to one screen; the user may be reading on a phone.

## Step 7: Fix (skip with `--report-only`)

1. Order: Critical → High → Medium.
2. Fix the root cause, not the symptom: e.g. parameterised queries instead of a character blacklist. Prefer the
   framework's built-in mechanisms. Keep the change minimal and focused.
3. If there is a test setup, add a regression test that triggers the hole: red before the fix, green after.
4. Run the project's existing test and lint commands.
5. Commit each fix separately: `security: <short description> (C-1)`, with the session's commit attribution
   lines. **Do not push.**
6. **Leaked secrets**: deleting them in a new commit is not enough; the key stays in history. Move the key to an
   environment variable, add `.env` to `.gitignore`, put a placeholder in `.env.example`. Then clean it from the
   unpushed history:
   - Key in HEAD: `git commit --amend`.
   - Older: `git commit --fixup=<sha>` then `git rebase --autosquash <sha>^` (git 2.44+; older versions:
     `GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash <sha>^`).
   - If the user is present, ask before rewriting history. If not, do it and say so in the report; `git reflog`
     can undo it.
   - If the commit was ever pushed to any remote, or the key left the machine (CI, sharing), treat the key as
     compromised. **Rotation is mandatory**; put this at the top of the report.

## Step 8: Re-audit and close the gate

1. Run Steps 3-5 again over the original range and the fix commits. Try at most 3 rounds. If Critical or High
   findings remain, the verdict stays BLOCK; explain what could not be solved.
2. If the verdict is PASS, record the last audited SHA. First check the unpushed commits (same range as `-a`):
   each one must be within this audit or already recorded in the `passed` file. If unaudited commits remain, do
   not record HEAD; write in the summary: "N unpushed commits were not audited: <short sha list>. Run
   `/security-gate <repo> -a` before pushing." The record command:
   ```
   mkdir -p "$(git rev-parse --git-dir)/security-gate"
   git rev-parse HEAD >> "$(git rev-parse --git-dir)/security-gate/passed"
   ```
3. Update the report (statuses and fix SHAs) and tell the user it can be pushed. Push only if the user explicitly
   asked for it in this request.

## Setup (`/security-gate setup <repo>`)

1. Add `.security/` to `.git/info/exclude`.
2. Add this block to the repository's `CLAUDE.md` (create it if missing) and commit with
   `chore: add security gate rule`:
   ```markdown
   ## Security gate
   After every commit, run the `security-gate` skill for that commit. Before every `git push`, if any commit is
   still unaudited, run `security-gate <repo> -a`. If the verdict is BLOCK, do not push; fix the findings first and
   run the gate again.
   ```
3. Write this hook to `.git/hooks/pre-push` and `chmod +x` it. It blocks pushing SHAs that did not pass the gate
   and, if gitleaks is installed, runs a last secret check. In an emergency it can be skipped with
   `git push --no-verify`.
   ```sh
   #!/bin/sh
   # security-gate pre-push: commits that did not pass the gate are not pushed.
   # Emergency: git push --no-verify
   remote="${1:-origin}"   # ${1} form: skill argument substitution must not rewrite it
   passed="$(git rev-parse --git-dir)/security-gate/passed"
   repo="$(basename "$(git rev-parse --show-toplevel)")"
   z40=0000000000000000000000000000000000000000
   status=0
   while read -r local_ref local_sha remote_ref remote_sha; do
     [ "$local_sha" = "$z40" ] && continue  # branch deletion
     if ! grep -qx "$local_sha" "$passed" 2>/dev/null; then
       echo "✋ $local_ref ($local_sha) has not passed the security gate."
       echo "   Run in Claude: /security-gate $repo -a"
       status=1
       continue
     fi
     if command -v gitleaks >/dev/null 2>&1; then
       if ! gitleaks git --log-opts="$local_sha --not --remotes=$remote" --redact --no-banner >/dev/null 2>&1; then
         echo "✋ gitleaks found a secret in the commits being pushed."
         echo "   Details: gitleaks git --log-opts=\"$local_sha --not --remotes=$remote\" --redact -v"
         status=1
       fi
     fi
   done
   exit $status
   ```
4. Remind the user: git hooks are not versioned and must be installed in every clone. Cloud sessions start from a
   fresh clone each time, so there the real safeguard is the `CLAUDE.md` rule; the hook is for clones on their
   own machines.

## Limits

This gate is a commit-level code review; it does not replace a penetration test of the live environment. A
product that takes payments, stores user data or connects to a brokerage account should go through a full audit
of the whole codebase (`/security-gate <repo> <first-commit>..HEAD`) and, ideally, an independent penetration test
before launch. Mention this as an Info note in the relevant reports.
