# homeaddr

Keeps firewall rules pointed at the home network's public address. The homelab
plan for it is B8 in `docs/post-quantum-migration.md` on `zekihan/homelab` main.

- A sink must never be rewritten unless detection succeeded with every source
  agreeing, and must add the new address before removing the old one.
- Run `make lint test test/race build container-test` before committing.
- Commits: short imperative subject, optional body, one logical change each.
- Push or publish only when explicitly authorized.
