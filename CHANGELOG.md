# Changelog

## 1.6.0 - 2026-12-24

Please update: until now, a folder you cloned could run its own code when you started pass-env in it. If you kept settings in a plaintext .env, pass-env no longer passes them on: Next.js and Vite load that file themselves, and for Node use pass-env run -- node --env-file=.env.

### New

- Doctor reminds you to test-restore your backup every 6 months ([#23](https://github.com/n8watkins/pass-env/pull/23))

### Safer

- Pass-env no longer runs code or loads .env files from the folder you are in ([#37](https://github.com/n8watkins/pass-env/pull/37))

## 1.5.0 - 2026-11-10

### New

- Also scan old Claude Code logs moved to ~/.claude/projects-archive ([#17](https://github.com/n8watkins/pass-env/pull/17))
- Run and pipe show secret values in their output as *** ([#20](https://github.com/n8watkins/pass-env/pull/20))

## 1.4.0 - 2026-11-09

### New

- Set shows a * per character and how many were saved ([#15](https://github.com/n8watkins/pass-env/pull/15))

## 1.3.0 - 2026-11-09

New pass-env init: first-time setup in one step, with the passphrase rules shown in the prompt.

### New

- Install with one command, npm, pnpm, yarn, bun or Homebrew, and clearer help ([#4](https://github.com/n8watkins/pass-env/pull/4))
- Pass-env init sets up your GPG key and store, with the passphrase rules in the prompt ([#13](https://github.com/n8watkins/pass-env/pull/13))

