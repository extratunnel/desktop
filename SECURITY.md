# Security policy

ExtraTunnel protects phones and computers, and sits between people and the AI services they use, so it handles their private data. We take reports seriously and we thank the people who send them.

## Reporting a vulnerability

**Please don't open a public issue, discussion or pull request for a security problem.** Report it privately, in either of these ways:

- **GitHub private vulnerability reporting:** [open a private report](https://github.com/extratunnel/desktop/security/advisories/new) (the repository's **Security** tab, then **Report a vulnerability**);
- **Email:** someet@extratunnel.ai.

Please include:

- what the problem is, and which part of ExtraTunnel for Mac and Windows it affects;
- the version, commit or build you tested, and on which device or operating system;
- the steps to reproduce it, a proof of concept if you have one, and what an attacker could gain;
- whether you would like to be credited, and under which name.

A problem in another ExtraTunnel repository can be reported here too; we'll move it.

## What happens next

| When | What we do |
| --- | --- |
| Within 3 working days | Confirm we received your report |
| Within 10 working days | Give an initial assessment: whether we can reproduce it, how severe it is, and a planned fix date |
| Until it's fixed | Update you at least every 2 weeks |
| On release | Publish a fix and a GitHub security advisory, crediting you unless you'd rather stay anonymous |

## Disclosure window

We follow coordinated disclosure with a **90-day window**, counted from the day we confirm your report.

- We aim to ship a fix well before 90 days. When a fix is out, we agree a publication date with you: normally the day of the release, or up to 14 days later so users can update.
- If a fix needs more time, we'll explain why and ask to extend the window. We won't ask for more than 30 extra days except in unusual cases you agree to.
- If a vulnerability is being actively exploited, we may both agree to disclose sooner.
- If we stop responding, you may disclose after the 90 days.

## Scope

In scope: the code in this repository and the official builds made from it, and the services we run at `extratunnel.ai`, `api.extratunnel.ai` and `console.extratunnel.ai`.

Of particular interest here: a sealed value reaching an AI provider, a log, a receipt or an event when the protection level says it should be swapped; reading another person's codebook or receipts; anything that lets a web page, another local user or another program use the gateway's API, its local key or the tunnel's certificate; a way around Guard under Enforce; and changes Connect makes to a computer that Disconnect doesn't undo.

Out of scope: social engineering, physical attacks on someone else's device, volumetric denial of service, reports from automated scanners with no demonstrated impact, missing security headers on pages with no sensitive actions, and problems in third-party services we don't control (report those to their owners).

## Testing safely

- Test only with accounts, devices and data you own. Use made-up data; the synthetic sets in [extratunnel/bench](https://github.com/extratunnel/bench) work well.
- Don't access, change or delete other people's data, and stop as soon as you've shown the problem.
- Don't degrade the hosted service for other users.

We won't take legal action against anyone who acts in good faith within this policy, and we'll say so if anyone else asks.

## Supported versions

ExtraTunnel is preview software. Only the latest release and the `main` branch get security fixes.
