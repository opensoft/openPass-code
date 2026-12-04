# Standalone Git signing with OpenSSH

openPass can approve and sign one Git commit on Linux using an Ed25519 key from an operator-controlled OpenSSH agent. Git creates a commit object using the approved repository, tree, parent, author identity and message. The CLI prints the new object ID. Existing branches, the index, and the worktree stay untouched.

## Prepare the signing profile

Use a trusted installation of Git with SSH signing support and OpenSSH. Start a dedicated agent in a directory accessible only to your OS account. Add the approved signing key with a limited lifetime. Keep the profile and audit files outside the repository and outside any agent's writable directory. The agent and its socket are OS trust boundaries. A process with access to that socket can use the key directly through OpenSSH, so keep the socket out of agent sandboxes and unattended jobs.

Use absolute paths. Copy the key type and public blob into `publicKey` without the comment. The private key stays with the operator and OpenSSH.

```json
{
  "repository": "/absolute/path/to/trusted/repo",
  "git": "/usr/bin/git",
  "sshKeygen": "/usr/bin/ssh-keygen",
  "agentSocket": "/absolute/operator-private/agent.sock",
  "publicKey": "ssh-ed25519 REPLACE_WITH_PUBLIC_KEY_BLOB",
  "authorName": "Example Developer",
  "authorEmail": "developer@example.invalid",
  "auditFile": "/absolute/operator-private/git-signing.jsonl"
}
```

## Approve the exact commit

In the target repository, review the staged changes and use `git write-tree` to get the tree ID. Use `git rev-parse HEAD` to get the parent ID, or use JSON `null` for an initial commit. One parent is supported. Put the full object IDs and the message into a request JSON file.

```json
{
  "tree": "REPLACE_WITH_REVIEWED_TREE_ID",
  "parent": "REPLACE_WITH_REVIEWED_PARENT_ID",
  "message": "Describe the reviewed change"
}
```

Run from a trusted terminal and inspect the repository, tree, parent, author, key fingerprint, and message. Type **SIGN** to approve or press Enter to decline.

```text
node src/developer/git-sign-cli.ts /absolute/private/signing-profile.json /absolute/private/commit-request.json
```

To verify locally, create an allowed-signers file with the identity, the `namespaces="git"` restriction, and the approved public key. Run `git -c gpg.ssh.allowedSignersFile=/absolute/private/allowed-signers verify-commit <commit-id>` in the target repository. Use your normal reviewed Git workflow to place the verified commit on a branch. To retire access for subsequent launches, remove the key from the dedicated agent or stop the agent.

The private JSON Lines audit records the scope, public key fingerprint, message digest, approval and outcome. This development slice covers attended Linux Git signing through a native agent. Remote SSH authentication through openPass, OS-specific application identity and additional platform qualification remain open. openPass works standalone and openWallet retains passkey custody.
