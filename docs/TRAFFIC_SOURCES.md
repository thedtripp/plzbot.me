# Tagged links

Post these instead of the bare address, so `/admin` can tell where visits come from.

| Where | Link |
| --- | --- |
| LinkedIn post | `https://plzbot.me.ddtripp.com/?utm_source=linkedin&utm_medium=social&utm_campaign=CAMPAIGN` |
| LinkedIn profile | `https://plzbot.me.ddtripp.com/?utm_source=linkedin&utm_medium=profile` |
| GitHub README | `https://plzbot.me.ddtripp.com/?utm_source=github&utm_medium=readme` |
| GitHub profile | `https://plzbot.me.ddtripp.com/?utm_source=github&utm_medium=profile` |

Replace `CAMPAIGN` with a short name for the post, such as `launch` or `2026-12-ja4`. Use lowercase
letters, digits and hyphens: values are compared in lowercase and shown exactly as sent, so a space
would appear as `%20`. Tags work on any page of the site, for example `/whoami?utm_source=...`.

## Reading the report

- **Tags and referrers are untrusted.** The visitor sends both, so anyone can fake or strip them.
- **Tags work on past visits too**, because the address was always stored. Referring sites are
  recorded only from December 2026.
- **LinkedIn and other sites fetch a link to build its preview**, so a new post brings some
  automated visits with your tag.
- **One person usually counts as two or more visits**: the page view, then the browser's own
  submission. Compare "Browser, no flags" between links rather than total visits.
