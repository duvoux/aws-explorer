# aws-explorer

An AWS console that runs in your browser and talks to your account through a small local bridge. This is
the code behind [duvoux.net/aws](https://duvoux.net/aws). It is published so you can read it, build it and
run it yourself.

**Try it without an AWS account:** [duvoux.net/aws#demo](https://duvoux.net/aws#demo). The demo simulates
an account in your browser. Payments have been failing since last night: find why, and fix it. There are
also a security group open to the world, an orphan volume, a failed stack, an instance forgotten in another
region and a few identity problems. Nothing is installed, no bridge is needed, and every change is lost
when you reload.

![3D view of the demo account: resources grouped by type, coloured by state](docs/screenshots/3d.jpg)

| Inventory | Identity |
|---|---|
| ![Inventory of every resource with its state, problems first](docs/screenshots/inventory.jpg) | ![Identity view: users, roles, policies and alerts (no MFA, old keys, anyone can assume a role)](docs/screenshots/identity.jpg) |
| **CloudWatch Logs** | **Sphere of relations** |
| ![Log groups, filter patterns and the errors of a failing service](docs/screenshots/logs.jpg) | ![Sphere graph of the resources and the links between them](docs/screenshots/sphere.jpg) |

Screenshots of the demo (fictitious data).

## What it does

- **Inventory** of about 90 resource types, from the VPC to the ECS service, plus every tagged resource of
  any service, one region or all of them, with a state and the problems first.
- **Relations**: for each resource, everything it is linked to (interface ↔ subnet ↔ route table ↔ VPC,
  instance ↔ volumes, security groups, instance profile, target groups, ECS service ↔ tasks, Lambda ↔
  event sources, load balancer ↔ listeners ↔ target groups ↔ targets…), as a list and as a graph.
- **The whole API**: every operation of the ~400 AWS services, with a form, the answer as a table and the
  equivalent AWS CLI command.
- **CloudWatch Logs**: search with filter patterns, live tail, Logs Insights.
- **CloudTrail**: who did what, on which resource.
- **SSM**: a shell in your instances (Session Manager) and Run Command, with `--ssm`.
- **Identity**: who can do what (users, roles and who can assume them, groups, policies, Identity Center,
  OIDC/SAML/Cognito providers), alerts (root, MFA, old keys, external access, `*:*` rights) and a policy
  simulator.
- **Network**: a live map of VPCs, transit gateway route tables, inspection firewall and ways out; a packet
  followed there and back, who reaches whom, routing problems. On request, the traffic per minute from CloudWatch
  (billed by AWS: the price per hour is on the button, and it stops by itself after an hour).
- **Sphere and 3D views** of the resources (Babylon.js).
- **Several accounts**: several profiles, or the accounts of your AWS Organization (read-only, through an
  assumed role), with the organization tree.
- **Terraform states** kept in S3, with `--tfstate`: [duvoux.net/terraform](https://duvoux.net/terraform) compares
  them with the account and [duvoux.net/monde](https://duvoux.net/monde) draws them. The bridge reads the state
  itself and gives the page only addresses, types, ids, names, dependencies and routing: the other attributes,
  passwords included, are dropped. The page cannot name another object than those given at launch.
- Changes with `--write` (start, stop, scale, update…), each one confirmed; deletions with `--delete`, by
  typing the resource's name again.

## Desktop app

**AWS Explorer** is the same explorer in its own window, with the bridge inside: no Python, no terminal, no
link to copy. Download it from the [latest release](https://github.com/duvoux/aws-explorer/releases/latest):

| System | File |
|---|---|
| macOS (Apple Silicon / Intel) | `aws-explorer-macos-arm64.dmg` / `aws-explorer-macos-amd64.dmg` |
| Windows (x64 / ARM) | `aws-explorer-windows-amd64-setup.exe` / `aws-explorer-windows-arm64-setup.exe` |
| Linux (x64) | `aws-explorer-linux-amd64.deb` or `aws-explorer-linux-amd64.AppImage` |
| Linux (ARM) | `aws-explorer-linux-arm64.deb` |

It starts the bridge on a free port of 127.0.0.1 and opens the explorer already connected. With no options
it offers every profile of `~/.aws/config`, read-only. Options on the app's command line go to the bridge:

```bash
open -a "AWS Explorer" --args --profile prod --write --ssm          # macOS
"AWS Explorer.exe" --profile prod --write                            # Windows
aws-explorer --all-profiles --assume-role OrganizationAccountAccessRole   # Linux
```

The page gets no access to the app's native side (no Tauri permission): it talks to the bridge over HTTP like
in a browser, and the bridge accepts only the app's origin. The bridge stops when the app quits, even after
a crash. If you use AWS SSO, run `aws sso login` before opening the app.

The app is not signed. On macOS, after copying it to Applications: `xattr -cr "/Applications/AWS Explorer.app"`
(or right click → Open). On Windows, SmartScreen asks once: More info → Run anyway. The code is in
[src-tauri/](src-tauri/).

## Run it

You need Python 3.8+ and boto3 (`pip3 install boto3`), and AWS credentials: a profile, an SSO session or
a role.

```bash
aws sso login --profile my-profile                          # if you use SSO
python3 public/aws/aws-bridge.py --profile my-profile        # read-only
python3 public/aws/aws-bridge.py --profile my-profile --write --ssm
python3 public/aws/aws-bridge.py --all-profiles --assume-role OrganizationAccountAccessRole
python3 public/aws/aws-bridge.py --profile my-profile --tfstate s3://my-states/prod/   # every *.tfstate of the folder
python3 public/aws/aws-bridge.py --help
```

The bridge prints a link with a one-time token. Open it and the page connects. For a second barrier, give
it a read-only profile: see [SECURITY.md](SECURITY.md#what-you-trust).

### Standalone executable, no Python to install

Each [release](https://github.com/duvoux/aws-explorer/releases/latest) has the bridge as a single file (Python and boto3 inside)
for Linux, macOS and Windows, on amd64 and arm64: `aws-bridge-<system>-<arch>`. It takes the same options as
the script. Each one is built by [the release workflow](.github/workflows/release.yml) from this repository and
started for real on its system before release ([scripts/smoke-bridge.py](scripts/smoke-bridge.py)).

```bash
chmod +x aws-bridge-macos-arm64 && ./aws-bridge-macos-arm64 --help
sha256sum -c SHA256SUMS --ignore-missing                       # from the same release
gh attestation verify aws-bridge-macos-arm64 --repo duvoux/aws-explorer
```

The files are not signed. On macOS, run `xattr -d com.apple.quarantine <file>` first (or right click → Open).
On Windows, SmartScreen asks once: More info → Run anyway.

### Your own build of the page, without duvoux.net

```bash
npm install
npm run build && npm run preview                     # serves the page on http://localhost:4321
python3 public/aws/aws-bridge.py --no-default-origin --origin http://localhost:4321
```

`--no-default-origin` makes the bridge refuse https://duvoux.net, so only your build can use it. It prints
a link to `http://localhost:4321/aws#bridge=…`. The paths are the same as on duvoux.net: `/aws` in French,
`/en/aws` in English, `/es/aws` in Spanish, and `/en/aws/securite` for the security model.

### Check that the bridge is the one served by duvoux.net

```bash
curl -s https://duvoux.net/aws/aws-bridge.py | shasum -a 256
shasum -a 256 public/aws/aws-bridge.py        # also in SHA256SUMS
```

The page at duvoux.net/aws shows the same fingerprint, and so does [its security page](https://duvoux.net/en/aws/securite).

## Security

See [SECURITY.md](SECURITY.md) for the threat model: what the bridge allows, what it refuses even in
read-only mode, what it masks, and what duvoux.net can and cannot see.

## Layout

| Path | What |
|---|---|
| `public/aws/aws-bridge.py` | The bridge: a single file, Python standard library plus boto3 |
| `src/components/AwsExplorer.astro` | The page: connection, views, keyboard shortcuts |
| `src/lib/aws.ts` | Bridge client, inventory, demo switch |
| `src/lib/awsRelations.ts` | Links between resources |
| `src/lib/awsMenu.ts`, `awsWrite.ts` | API view (forms, CLI equivalent) and confirmed changes |
| `src/lib/awsLogs.ts`, `awsTrail.ts`, `awsSsm.ts` | CloudWatch Logs, CloudTrail, SSM shell and Run Command |
| `src/lib/awsIam.ts`, `awsOrg.ts` | Identity view and organization tree |
| `src/lib/aws3d.ts`, `k8s3dScene.ts`, `render3d.ts`, `sphereGraph.ts` | 3D and sphere views (shared with the k8s explorer) |
| `src/lib/awsDemo.ts` | The simulated account of the demo |
| `scripts/aws-demo-catalog.py` | Writes `public/aws/demo-catalog.json`, the demo's operation catalog, from the bridge's own rules |

On duvoux.net the same files sit inside the site, which is a private repository. They are copied here
byte for byte, so `public/aws/aws-bridge.py` has the same SHA-256 as the one the site serves. The Kubernetes
explorer of the same site is at [duvoux/k8s-explorer](https://github.com/duvoux/k8s-explorer).

## Status

This is a personal project, tested on personal accounts and on the demo. It has no automated tests. Issues and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE).
