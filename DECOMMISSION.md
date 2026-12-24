# Ailog decommission note (2026-12-24)

`ailog` has been decommissioned as the swarm build hub. `docker-mgmt` is now the single source
of swarm builds and deployments, covering both Goose/API-driven and web-UI-driven (Deploy tab)
builds.

## What moved

- `deploy/apps/`, `deploy/stacks/`, `deploy/wizard.yaml`, `deploy/mirror-images.json`,
  `deploy/compose/`, `deploy/docs/` and `deploy/tools/` were ported to `docker-mgmt/deploy/`.
  NetBox assets (`netbox` and `netbox-mcp` stacks, `netbox-mcp` app) were dropped entirely.
- The build/deploy workflows moved to `docker-mgmt/.gitea/workflows/`:
  `build.yml`, `mirror.yml`, `ship.yml`, `compose.yml` were ported, and a new `deploy.yml`
  backs the Deploy tab. Those four workflows were removed from this repository; `ci.yml`
  remains for the ailog application's own tests.
- `docker-mgmt` refuses to build or deploy the `docker-mgmt` stack/app from its Deploy tab;
  `release.yml` remains the sole owner of the `docker-mgmt` stack.
- Machine runners are selected by label: `build` (buildmac, also labelled `ubuntu-latest`) for
  build/mirror/pin jobs and `deploy` (swarm manager) for swarm deploy jobs.

## What stays here

- The ailog application source and `docker/Dockerfile`, still cloned by the `ailog-mcp` build
  recipe in `docker-mgmt/deploy/apps/ailog-mcp/build.json`.
- `deploy/` is retained only as read-only legacy data for the still-running ailog app; it is no
  longer built, deployed or updated by CI. Make changes in `docker-mgmt`.

## NetBox removal

NetBox and netbox-mcp were removed from the estate: stack files, app, wizard/mirror entries,
swarm stacks and secrets, `/opt/docker/data/netbox*` on all nodes, the manager's
`netbox-agent` service/timer and `/opt/netbox-agent`, and any NPM/Pi-hole records (none
existed). No NetBox references remain in the active repositories.
