# Contributing

## Report a false positive or missed bug

This is the most useful way to help. Check the [known detection gaps](https://github.com/jameyvandalen/nofreeride/issues/5) first, then [open an issue](https://github.com/jameyvandalen/nofreeride/issues/new/choose) with a minimal, made-up snippet that shows the problem.

Don't paste real API keys or private code. If you found a bug in someone else's project, report it to them privately and don't name the project here.

For vulnerabilities in `nofreeride` itself, follow [SECURITY.md](./SECURITY.md).

## Before you open a PR

Small fixes are welcome as they are. For a new rule or stack pack, open an issue first. The current focus is depth on Next.js App Router, Stripe, Supabase and AI SDKs.

## Local setup

You need Node 20 or newer.

```bash
npm ci
npm test
node dist/cli/index.js examples/vulnerable-app
```

The example app is vulnerable on purpose, so findings and exit code 1 are expected.

Before opening a PR, run the full check (clean build, typecheck and tests). It does not publish anything:

```bash
npm run prepublishOnly
```

## PR expectations

- Detection changes need a vulnerable test that is flagged and a safe test with 0 findings, without using `nofreeride-ignore`.
- Keep `typescript` as the only runtime dependency. Don't add install scripts, network calls or telemetry.
- Don't name third-party repos with findings in code, tests or docs.
- Update `RULES.md`, `DESIGN.md` or `README.md` if behavior or CLI output changes.

By contributing, you agree that your work is licensed under [Apache-2.0](./LICENSE).
