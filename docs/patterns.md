# The public pattern database

vigipat ships built-in jails that catch the widespread scans (docs/
logs.md). The **pattern database** adds more, shared by the project with
everyone: jail specs for attack paths that target the small teams and
SMBs vigipat watches, published in the open, signed with the release
key, and fetched by any server that opts in.

The idea is the one of Sigma rules or CISA's KEV catalog, for URL-level
attack patterns: a pattern everybody can use, review and contribute to,
instead of each installation keeping its own list.

## What a pattern is

A pattern is a jail spec, the shape of a `[[jail]]` table (docs/
logs.md): a `name`, a `path` regular expression matched against the
request's target (percent-decoded once, lower case), the `statuses`
that count, `maxretry`, `findtime`, `bantime`, `kind`. The published
patterns count 4xx and 5xx answers at the first request, like the
built-in `web-intrusion`: a scanner asking for a path no legitimate
client sends.

The sources live in `patterns/`, one `.json` file per pattern, and are
ordinary repository files: a contribution is a pull request like any
other.

## The false-positive gate

A pattern that counts an ordinary URL bans legitimate users, fleet
wide, for 30 days. So `pat test` runs the gate (tests/
test_patterns.pat): every published pattern against

- `tests/data/patterns-ordinary.txt`, the ordinary URLs, near-misses
  included: **none may be counted**;
- `tests/data/patterns-attacks.txt`, the attack URLs: **each must be
  counted** by at least one pattern;

and a 200 answer must count for none (the patterns count 4xx and 5xx,
as `web-intrusion` does; what a 200 exposes is the leak rules' work).
A pull request that adds a pattern which counts an ordinary URL fails
the suite.

## Publishing

```
vigipat patterns build --dir patterns --out . --key ~/.config/vigipat/release.key
```

merges the sources into `patterns.json` and signs it into
`patterns.sig` (Ed25519 over the file's exact bytes, base64). The build
refuses a key that is not the release key's, and verifies the signature
it just made. Both files are committed: the repository serves them, and
the signature is what makes a mirror or a fork unable to substitute
patterns of its own.

Governance: a pattern arrives by pull request, is reviewed, and is
signed by the release key holder when merged. The signing key never
leaves the machine that holds it (docs/deploy.md).

## Fetching (the server)

```toml
[patterns]
url = "https://raw.githubusercontent.com/pat-language/vigipat/main/dist"
```

That URL is the **default**: a server fetches the project's `dist/`
(patterns.json and patterns.sig under it) unless the configuration sets
`[patterns] url` to another base or to `""` (opt out). The repository
is public, so is what it serves: patterns and their signature, never
the signing key.

- `vigipat patterns fetch --config /etc/vigipat/server.toml` fetches
  now; the scheduler also fetches daily, with the feeds. The URL must
  be https. Both files are downloaded, the signature is
  verified against the release public key built into the binary
  (`keys/release.pub`), the patterns are validated, and **only then**
  the kept copy is replaced. A fetch that fails — network, signature,
  validation — leaves the last good patterns in place.
- `vigipat patterns list --config FILE` shows what is kept.
- The fetched specs go to the agents **before** the configuration's
  `[[jail]]` tables: a local table wins a name it shares with a fetched
  pattern, and a fetched pattern replaces a built-in jail of its name
  (it is signed by the same key that signs the agents' binaries).
  Organization-specific paths stay in the private `[[jail]]` tables, as
  before; the public patterns stay generic and meaningful to any
  reader.

The kept files are `<data>/patterns.json` and `<data>/patterns.sig`
(docs/server.md).
