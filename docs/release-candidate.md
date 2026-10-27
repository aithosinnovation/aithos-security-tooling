# v0.1.0 technical release candidate checklist

This checklist distinguishes technical acceptance from Aithos Innovation's separate decision to license and publish the exact tree. A public release requires a founder-approved contact process, rights/branding decisions and an explicit visibility/release authorization.

- [ ] Final source and wheel install, build, test and run the fictional example from extracted artifacts.
- [ ] Python 3.10, 3.11 and 3.12 CI, dependency audit, lint, schema, secret and artifact jobs pass on the exact final commit.
- [ ] Two clean builds match byte-for-byte; release manifest names the exact commit and artifact hashes. Provenance is labelled unsigned.
- [ ] Review full reachable Git history, pull-request metadata, Actions logs, source archive, wheel and fictional examples for sensitive Aithos or client material.
- [ ] Claude Code independently reviews the exact source, artifacts, packaged demonstration, scope claims and CI, and gives a clear verdict.
- [ ] `SECURITY.md` has a founder-approved intake owner and a working private reporting channel; GitHub private vulnerability reporting is enabled and verified after a separately authorized public visibility change.
- [ ] Founder confirms ownership, upstream rights, MIT grant, copyright holder, branding, historical metadata disclosure, final commit, artifact hashes and release operator.

The experimental collector remains unvalidated on a live asset and must not be advertised as a supported endpoint assurance service.
