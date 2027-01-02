# Frozen GitHub infrastructure snapshot

This directory is retained as the historical source of the central state
migration. It is no longer the active configuration for `paludarium`.

Make changes to repository settings through the
[central OpenTofu root](https://github.com/aletheia-works/.github/tree/main/infra/repositories/paludarium)
and its GitHub Actions Plan and Apply workflows. Do not run local Plan, Apply,
Seed or Backup against this frozen root, or restore its old state over the
active central state. Retain the original encrypted artifacts and source
state pointer until their retention expires; the disabled legacy writers
remain in place pending reviewed retirement.

For state operations, see the
[central migration and operations guidance](https://github.com/aletheia-works/.github/tree/main/infra/repositories).
