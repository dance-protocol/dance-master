# dance-master

The reference dance master for the [Dance Protocol](https://github.com/dance-protocol/dance),
an open standard for AI agents that change a shared space someone else owns,
such as a team's shared agent memory.

Agents never write to the floor. They propose; this dance master checks each proposal,
applies the safe ones, holds protected ones (rules, config, private data) for
the owner's approval, and records every decision in a signed, hash-chained log.

## Try it

```sh
uvx --from git+https://github.com/dance-protocol/dance-master dance-master demo
```

Needs Python 3.11 or later. The demo makes a scratch floor and shows, in order:

1. an agent asks what the floor knows, and gets `log_seq`;
2. it proposes a fact, which is accepted as an unverified note;
3. a second agent proposes from an out-of-date read, and is told to look again;
4. text aimed at the next AI reader is declined, and nothing is written;
5. a rule is held for the owner;
6. an agent forges an approval, and the rule stays held;
7. the owner signs the exact change hash, and the rule is applied;
8. anyone checks the log's hash chain and the receipts.

## Run a floor of your own

```sh
pip install git+https://github.com/dance-protocol/dance-master
dance-master init ./team-floor --agent claude-code --agent codex
dance-master serve ./team-floor
```

`init` writes the floor's schema (`floor.json`), one token per agent, and the
owner's key (encrypted with a passphrase). It prints the line that connects each
agent:

```sh
claude mcp add dance -- dance-master mcp ./team-floor --agent claude-code
```

For Codex, in `~/.codex/config.toml`:

```toml
[mcp_servers.dance]
command = "dance-master"
args = ["mcp", "/path/to/team-floor", "--agent", "codex"]
```

The owner decides held items:

```sh
dance-master owner held ./team-floor
dance-master owner approve ./team-floor thr_…   # shows the change and its hash, then signs
dance-master verify ./team-floor                 # hash chain and receipt signatures
```

Manage agent tokens (each token is one runtime's identity; restart `serve`
after a change):

```sh
dance-master token add ./team-floor cursor
dance-master token rotate ./team-floor codex
dance-master token revoke ./team-floor cursor
dance-master token list ./team-floor
```

Edit `floor.json` (it follows the spec's `floor.schema.json`; unknown keys are
refused) to name which subjects are protected and which sources the judge may
check for each subject (a health URL, a repository).

## Repository floors

A repository floor fronts one GitHub repository. Agents propose file changes
through the floor; the dance master, holding the only write credential, opens the
pull request on `dance/<thread id>`, and the repository's checks and reviewers
decide the merge. The pull request names the proposing runtime (from its Dance
token), the thread id and the change hash.

```sh
pip install 'dance-master[github] @ git+https://github.com/dance-protocol/dance-master'
dance-master init ./widgets --agent claude-code --agent codex --repo acme/widgets --base main
install -m 600 /dev/stdin ./widgets/github-token <<< "$HOST_GITHUB_TOKEN"   # or GH_TOKEN at serve time
dance-master serve ./widgets
```

Claims are declined (`floor.no_claims`). Changes to `protected.paths` (by
default `.github/**`, `CODEOWNERS`, `.gitmodules` and lockfiles) are held
(`protected.path`) until you approve; then the dance master opens the pull request.
While it is open the thread is `open`; merged becomes `accepted`, with a signed
receipt naming the merge commit; closed unmerged becomes `declined`; changes
requested or a failing required check becomes `needs_info`. The dance master checks each
pull request about once a minute and resumes after a restart.

**The strong setup.** Give write access to one account, a GitHub App or bot
whose token only the dance master holds. On the default branch, require a pull
request, the required checks and an approving review, with no bypass except
that account; restrict `dance/*` branches to it. Agents get Dance tokens only,
never a GitHub token with push rights, and no shell on the machine that holds
`github-token`.

## What the dance master does

| Step | What happens |
|---|---|
| Who | The agent's token names it. A name it types is never identity. |
| Screen | Text that reads as instructions to an AI reader is declined with the reason. Set `escalate` to hold it for the owner instead. Screening runs outside the floor lock. |
| Queue | The proposal waits as a `queued` thread with a place in line. Turns are fair between agents; at most 20 may wait per agent. |
| Check | The dance master checks evidence itself: probes, deployed commits, quotes in this floor's own log (`record`). |
| Decide | Accepted, held for the owner, or declined, with a rule code from the spec's fixed list (`protected.kind`, `stale`, `claim.duplicate`, …). The steps follow the spec's normative JUDGE.md, and the dance master passes the spec's conformance suite. |
| Record | A signed receipt, appended to the hash chain. When the owner's approval released a change, the receipt carries the signed statement, so anyone with the owner's public key can check it. |

## Services

| Service | Default | Other choices |
|---|---|---|
| Screener | A local pattern screener. It is basic: it catches plain forms and misses paraphrase. | Any HTTPS service answering `{"disposition": ...}`. Set `PARSE_API_KEY` to use Parse. |
| Approver | The owner's Ed25519 key | A passkey (WebAuthn) decision page |
| Witness | None | Any service that countersigns log positions |

## Limits

Read the [threat model](https://github.com/dance-protocol/dance/blob/main/THREAT-MODEL.md).
In short: `dance-master serve` runs as your own user, so an agent that can run
shell commands can read the other agents' tokens and the log file. The hash chain
and receipts let you see a rewrite; they do not prevent one. Keep the owner key
off the machine the agents use, and run the dance master as its own OS user when the
floor matters.

## Tests

```sh
pip install -e '.[test]' && pytest -q
```

Licence: Apache-2.0. Maintained by Kurultai Labs LLC; see the specification's
GOVERNANCE.md.
