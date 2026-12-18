# Decommissioned services

What has been taken off the swarm, when, and what took its place. This is the
record the estate's `deploy/` tree no longer keeps: a stack file that is deleted
stops being a description of the running thing, and "what happened to netbox?"
should not need a `git log` archaeology session.

## 2026-12-18 - seven stacks removed

| stack | services removed | data |
|-------|------------------|------|
| `ailog` | `ailog_ailog`, `ailog_ailog-mcp` | `/opt/docker/data/ailog` (58M, sqlite + the estate checkout) deleted |
| `anythingllm` | `anythingllm_anythingllm` | `/opt/docker/data/anythingllm` (53M, storage + `.env`) deleted |
| `ingest` | `ingest_ingest` | `/opt/docker/data/ingest` deleted |
| `dozzle` | `dozzle_dozzle` (global, 5/5) | volume `dozzle_dozzle-data` deleted |
| `netbox` | `netbox_netbox`, `netbox_netbox-worker`, `netbox_postgres`, `netbox_redis`, `netbox_redis-cache` | `/opt/docker/data/netbox` deleted |
| `netbox-mcp` | `netbox-mcp_netbox-mcp` | `/opt/docker/data/netbox-mcp` **not** deleted (see below) |
| `status` | `status_status` | `/opt/docker/data/status` **not** deleted (273M `status.db`, see below) |

All seven were removed with `docker stack rm`; their overlay networks went with
them. `/opt/docker/data` is one NFS share mounted on every node, so each data
directory removed once is gone everywhere.

The estate was changed to match, in the same commit: the seven services are out
of `wizard.yaml`, their `stacks/<name>/` directories are gone, and `anythingllm`,
`dozzle` and `netbox` are out of `mirror-images.json`. `ship.yml` skips a stack
whose directory no longer exists, so nothing is redeployed by the removal.
`'5001'` and `'8094'` are now tombstones in `reserved_ports`, the same way
`'8089'` records the retired metamcp router.

`status.safehomelan.com` also lost its **NPM proxy host** (id 77: the row is
soft-deleted, `nginx/proxy_host/77.conf` is gone, `nginx -t` passed and nginx was
reloaded) and its **Pi-hole record** (`dns.hosts` went from 48 to 47 entries).

That second one had a trap worth remembering. After the record was removed from
`pihole.toml` the name still resolved, authoritatively and with TTL 0, through a
container restart - because `custom.list.bak-20261213` had been left inside
`/etc/pihole/hosts/`, and dnsmasq reads *every* file in that directory, not just
`custom.list`. The backup is now one level up, in
`/DATA/AppData/big-bear-pihole/etc/`. **Do not leave backups in
`/etc/pihole/hosts/`** - until it was moved, deleting the live record changed
nothing.

### Why

- **dozzle** was a second, read-only window onto the same containers that
  docker-mgmt already lists, with its own volume and its own global replicas.
- **ailog** and **ingest** were the log search/analysis pair (search across
  `/var/log` and `journalctl`, AI summaries, a schedule). The *application* is
  gone; this repository is not. `wizard.yaml` is still the source of truth for
  the swarm and `deploy/` is still written here, so nothing about the estate
  changes - there is simply no running app on top of it. Update detection now
  lives in docker-mgmt, which reads a snapshot of `deploy/`
  (`deploy/estate/estate.json`, refreshed by `scripts/sync_estate.py`).
- **anythingllm** and **netbox** were applications that had stopped being used;
  netbox's MCP server went with it, because it existed only to expose netbox.
- **status** was the uptime/metrics page. It was reached only through its own
  proxy host, so the stack, that host, the DNS record and the `8094` binding all
  went together; docker-mgmt's Hardware tab covers the same ground.

Data was deleted on request. Nothing here is recoverable except from a backup of
`/opt/docker/data`; the *configuration* (stack files, image pins, mirror
entries) is in the commit that removed them.

## What replaced them: docker-mgmt

| | where |
|---|---|
| web UI | `http://100.79.189.118:8097` on the tailnet, `https://mydocker.safehomelan.com` behind NPM |
| logs | **Containers** tab → click a row → the container's live log stream (replaces dozzle) |
| updates | **Updates** tab: current tag, the upstream repository's tags, Apply → the Gitea workflow |
| hosts | **Hardware** tab: per-host cards that expand to CPU/RAM/disk/network, docker disk usage and that host's containers |
| MCP | `https://metamcp.safehomelan.com` - docker-mgmt is registered as an upstream server there |

### MCP

MetaMCP aggregates the app's endpoint
(`http://docker-mgmt_docker-mgmt:8097/mcp`, transport **streamable-http**, with
the bearer token from docker-mgmt's *Configuration → MCP*). Through
`metamcp.safehomelan.com` an assistant can read the swarm and move a service:

| tool | answers |
|---|---|
| `list_hosts` | every swarm node and standalone host: reachability, role, docker version, container count, cpu/mem |
| `list_containers` | every container: host, image, state, swarm service, `standalone` |
| `list_updates` | what is behind, with the current tag, why, the registry's versions and what blocks a dispatch |
| `trigger_update` | starts the serial batch for one swarm service (the only write) |
| `update_progress` | the running batch, per item, with the pipeline's own message |

**Logs are not an MCP tool** - they are a click in the UI. Reading a container's
log over MCP would be a small addition (`docs/MCP.md` in the docker-mgmt repo),
not something this endpoint does today; saying otherwise would send somebody
looking for a tool that is not in `tools/list`.

## Left behind on purpose

- `/opt/docker/data/netbox-mcp` - the MCP server's own directory. The stack is
  gone, so it is orphaned; delete it whenever.
- `/opt/docker/data/status` - 273M `status.db`, the uptime/metrics history the
  status page collected. Kept because it is history rather than configuration;
  delete it when the history is not wanted.
- **Images in zot** - `zot.safehomelan.com/{ailog,ailog-mcp,anythingllm,dozzle,ingest,netbox,netbox-mcp}`
  are still in the registry. They are not pulled by anything now; zot's garbage
  collection reclaims them once they are untagged and out of retention.
- **`deploy/apps/{ailog-mcp,ingest,netbox-mcp}`** - the build contexts. They
  were kept because `ship.yml` discovers apps by path and a deletion there would
  be treated as "rebuild this app" on the next merge; with no stack referencing
  them they build nothing that runs. Remove them in their own change if wanted.
- **Secrets and NPM proxy hosts** - `gitea_token`, `anythingllm_api_key`,
  `wp_app_password`, `metamcp_api_key` (ingest) and `netbox_mcp_token`,
  `netbox_mcp_auth_token` (netbox-mcp) are still defined under `Secrets`, and
  `ailog.safehomelan.com`, `anything.safehomelan.com`, `ingest.safehomelan.com`
  and the netbox host still exist in NPM pointing at services that no longer
  answer. Neither list is in this repository: tidy them in Portainer's secret
  list and in NPM when convenient.
- **MetaMCP's own server entries** - if `netbox-mcp` or `ailog-mcp` were
  registered as upstream servers in MetaMCP, those entries now fail to connect
  and should be removed there.
