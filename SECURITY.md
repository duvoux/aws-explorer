# Security model

The page runs in your browser. The bridge runs on your machine with **your** AWS credentials and **your**
rights. This file describes what each part can do, what it refuses, and what you trust when you use it.

## Who talks to whom

```
browser (page from duvoux.net, or your own build)
   │  HTTP to 127.0.0.1 only, Bearer token
   ▼
aws-bridge.py (127.0.0.1:8792)
   │  boto3: your profile, SSO session or role
   ▼
AWS APIs (and, for the SSM shell, a WebSocket to ssmmessages)
```

Nothing goes through duvoux.net. The site serves static files only (HTML, JS, CSS, the bridge script). It
never receives your account's data, your credentials or the bridge token. Your keys never leave the
bridge: the page gets API answers, never keys.

## The bridge's guards

| Guard | Detail |
|---|---|
| Loopback only | It listens on 127.0.0.1 and answers only `Host: 127.0.0.1` or `localhost`. That blocks DNS rebinding. |
| One page origin | CORS answers only https://duvoux.net, plus each `--origin` you add. `--no-default-origin` drops duvoux.net. Other origins get a 403. |
| Token | A random token (`secrets.token_urlsafe(24)`) is printed at start and checked on every request with a constant-time comparison. The link carries it in the URL fragment (`#bridge=…&token=…`), which browsers never send to a server. The page keeps it in `sessionStorage` for the tab, then removes it from the address bar. |
| Read-only by default | Only operations named `List*`, `Describe*`, `Get*`, `BatchGet*`, `Lookup*`, `Search*` or `Filter*` run, plus CloudWatch Logs Insights queries and Live Tail. |
| Refused reads | Even among reads, the bridge never runs what hands out a secret or access (`GetSecretValue`, session tokens, temporary credentials, passwords, SSH keys, `Get…Url` signed links, embedded sessions), what reads the **content** of your data rather than its configuration (S3 objects, DynamoDB items, Kinesis records, Athena and Redshift results, mail, EBS blocks…), or the few operations named like reads that change something (`stepfunctions GetActivityTask` takes a task). CloudWatch logs are the exception: they are read. |
| Masked values | Secret values in answers (secret keys, session tokens, passwords, API and stream keys, shared secrets, signed links…) are replaced by `<redacted>`, and so are environment variable values (Lambda, ECS, Batch, CodeBuild, Amplify, App Runner, SageMaker) unless `--show-env`. Parameters that would make an answer carry a secret are forced: `ssm WithDecryption=false`, `apigateway includeValue(s)=false`, `glue HidePassword=true`. |
| `--write` | Adds the operations that change something (start, stop, reboot, scale, update, create, put, enable…), of every service, one call at a time, each confirmed in the page and printed in the bridge's terminal. Never those that delete or take away. |
| `--delete` | Adds `Delete*`, `Terminate*`, `Remove*`, `Deregister*`, `Detach*`, `Revoke*`, `Purge*`… Each is confirmed in the page by typing the resource's name again, and sent with the operation's name: a call without it is refused. |
| `--ssm` | Adds a shell in your instances (Session Manager, relayed by the bridge: the session token stays in the bridge) and SSM Run Command / automations. That is root on the instance, hence a flag of its own. |
| Never | Whatever the flags: nothing that touches your audit trail (CloudTrail, AWS Config, GuardDuty, Security Hub), closing or leaving the organization, creating an access key, a login profile or a key pair, or opening an SSM / ECS Exec session whose token would reach the page. |
| Request size | Bodies are capped at 64 KiB. |

The rules are in `op_kind()` and the tables above it in `aws-bridge.py`. They classify every operation of
every botocore service; `scripts/aws-demo-catalog.py` reuses them for the demo's catalog.

## What you trust

1. **Your AWS credentials.** The bridge can never do more than they allow. A dedicated read-only profile
   adds a second barrier. The `ViewOnlyAccess` managed policy, plus `SecurityAudit`, is enough for the
   inventory, the 3D view, the alerts and the identity view, without access to the content of your data.
   `ReadOnlyAccess` goes further (it allows reading S3 objects, for instance, which the bridge refuses
   anyway). If logs must not be read, remove `logs:GetLogEvents`, `logs:FilterLogEvents`,
   `logs:StartQuery` and `logs:StartLiveTail`.
2. **Several accounts.** With `--profile` repeated or `--all-profiles`, the page can switch between the
   accounts offered. With `--assume-role NAME`, it can also open the other accounts of your organization
   through `sts:AssumeRole`. Those accounts stay read-only, whatever `--write`, `--delete` and `--ssm` say.
3. **The page you open.** A page whose origin the bridge accepts can use the bridge, within the flags you
   gave it. The /aws pages are static files on S3 behind CloudFront: no server-side code generates them,
   and no database or interface can change them, so there is no application to break into. Changing the
   page would take write access to the AWS account that hosts it, or a malicious npm dependency at build
   time. That is unlikely but not impossible. A modified page could then read what your bridge exposes:
   everything in read-only mode, and changes, deletions or shells if you passed `--write`, `--delete` or
   `--ssm`. To remove that risk entirely, build the page from this repository and run the bridge with
   `--no-default-origin --origin http://localhost:4321`.
4. **The bridge script.** It is one readable file, using the Python standard library plus boto3. Check
   that the one you run matches this repository:
   `curl -s https://duvoux.net/aws/aws-bridge.py | shasum -a 256` against `SHA256SUMS`.

## What costs money

The inventory makes only `List` and `Describe` calls. Most are free; those of Secrets Manager, KMS, S3, SQS
and CloudWatch are billed per request by AWS, a few fractions of a cent per inventory (the page counts billed
calls next to the total). Other calls are billed by AWS: Cost
Explorer, Logs Insights queries (by volume scanned), Live Tail (by the minute). The page makes them only
when you ask.

## Outbound calls

- The bridge calls only AWS endpoints, or the one given with `--endpoint-url` (LocalStack, moto server…).
- In the browser, the page connects only to its own origin and to the loopback. The
  Content-Security-Policy on duvoux.net/aws says so: `connect-src 'self' http://127.0.0.1:*
  http://localhost:* ws://127.0.0.1:* ws://localhost:*`.

## What duvoux.net sees

- The standard CloudFront access logs: your IP address, user agent, and the paths you load (never the
  `#fragment`). They feed a private traffic statistics page.
- There is no analytics script, no cookie and no tracker on /aws.
- duvoux.net loads its fonts from Google Fonts. A build from this repository doesn't: they are part of it.

## Reporting a problem

Open an issue, or for anything sensitive write to contact@duvoux.net.
