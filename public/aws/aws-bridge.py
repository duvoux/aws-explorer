#!/usr/bin/env python3
"""Local bridge between https://duvoux.net/aws and the AWS account your credentials open.

    python3 aws-bridge.py [--port 8792] [--profile NAME]... [--all-profiles] [--assume-role ROLE_NAME]
                          [--region REGION] [--origin URL] [--no-default-origin] [--endpoint-url URL] [--max-items 1000]
                          [--show-env] [--write] [--ssm] [--delete]

It calls the AWS API with boto3 (your profile, your SSO session or role, your rights) and exposes
the answers on http://127.0.0.1:<port> to the /aws page only:
  - listens on 127.0.0.1, answers only Host 127.0.0.1/localhost (no DNS rebinding);
  - answers only the allowed origin (https://duvoux.net) with CORS; --origin adds another page
    (e.g. your own build of it on localhost), --no-default-origin then drops duvoux.net;
  - every request needs the random token printed at start (Authorization: Bearer);
  - read-only by default: only operations named List*, Describe*, Get*, BatchGet*, Lookup*, Search* or
    Filter* are run (plus CloudWatch Logs Insights queries and Live Tail), and never those that hand out
    or reveal a secret (GetSecretValue, GetSessionToken, GetAuthorizationToken, GetPasswordData, GetObject,
    any *Token* / *Credential* / *Password* operation, any Get…Url that hands out a signed link, nor those that
    hand out access: SSH keys, temporary credentials, embedded sessions). Nor those that read the content of
    your data rather than its configuration (S3 objects, DynamoDB items, Kinesis records, Athena and Redshift
    results, mail, EBS blocks…; CloudWatch logs are the exception), nor the few named like reads that change
    something (stepfunctions GetActivityTask takes a task). Parameters that would make an answer carry a
    secret are forced (ssm WithDecryption=false, apigateway includeValue(s)=false, glue HidePassword=true);
  - --write adds every operation that changes something (start, stop, reboot, scale, update, create,
    put, enable, disable, invalidate…) of every service, one call at a time, each one confirmed in the
    page and printed here. Not what deletes or takes away: Delete*, Terminate*, Remove*, Deregister*,
    Detach*, Disassociate*, Revoke*, Purge*, Cancel*, Release*, Untag*… need --delete;
  - --delete adds those, each one confirmed in the page by typing the resource's name again, and sent
    with the operation's name (a call without it is refused). Still never: CloudTrail, AWS Config,
    GuardDuty, Security Hub (your audit trail) and closing or leaving the organization;
  - --ssm adds a shell in your instances (SSM Session Manager, relayed here) and SSM Run Command
    (SendCommand, automations): root on the instance, so it is a flag of its own. Sessions that your Session
    Manager preferences encrypt with a KMS key work too: the bridge asks KMS for the session key
    (kms:GenerateDataKey on that key, with your rights) and encrypts the shell with AES-GCM;
  - secret values in answers are replaced by <redacted> (secret keys, session tokens, passwords, API and
    stream keys, shared secrets, signed links…), and so are environment variable values (Lambda, ECS, Batch,
    CodeBuild, Amplify, App Runner, SageMaker) unless --show-env;
  - your credentials never leave this process: the page gets API answers, not keys;
  - several accounts: repeat --profile, or --all-profiles (every profile of ~/.aws/config); the page
    picks one account or inventories them all. --assume-role NAME (e.g. OrganizationAccountAccessRole)
    lets the page open the other accounts of your AWS Organization from a profile, by sts:AssumeRole,
    and those accounts stay read-only whatever --write and --ssm say.
Nothing goes through duvoux.net: the page talks to this bridge from your browser.
Some calls are billed by AWS (Cost Explorer, Logs Insights, Live Tail…): the page only makes the ones
you ask for, plus an inventory made of List / Describe calls: free, except those of the services billed per
request (Secrets Manager, KMS, S3, SQS, CloudWatch: fractions of a cent).
Stop it with Ctrl+C. Python 3.8+ and boto3 (pip3 install boto3); nothing else (the `cryptography` package, if
installed, makes the shell of KMS-encrypted sessions faster).
"""

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import uuid
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

warnings.filterwarnings("ignore", message=".*no longer support Python")
try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    sys.exit("boto3 is missing: pip3 install boto3")

VERSION = "4"
CACHE_MAX_TTL, CACHE_MAX = 3600, 2000  # answers of reads kept for the page that asks for it (seconds, entries)
PAGE = "https://duvoux.net/aws"
MAX_BODY = 65536

READ = re.compile(r"^(List|Describe|Get|BatchGet|Lookup|Search|Filter)[A-Z]")
# Not named like reads, but read only (Logs Insights queries, IAM simulation and reports)
READ_EXTRA = {("logs", "StartQuery"), ("logs", "StopQuery"),
              # IAM: permission simulation and reports change nothing
              ("iam", "SimulatePrincipalPolicy"), ("iam", "SimulateCustomPolicy"), ("iam", "GenerateCredentialReport"),
              ("iam", "GenerateServiceLastAccessedDetails")}
# Read operations that would hand a secret to the page: never run
DENY_WORDS = re.compile(r"Token|Credential|Secret|Password|Passphrase|PrivateKey|Decrypt|Download|Presigned|SignedUrl|"
                        r"Url$|URL$")  # a Get…Url hands out a signed link: a session, an upload, a file
ALLOW_ANYWAY = {"ListSecrets", "DescribeSecret", "ListSecretVersionIds", "GetCredentialReport",
                "ListServiceSpecificCredentials", "ListSecretsManagerSecrets", "GetQueueUrl", "GetPriceListFileUrl"}
DENY = {"GetObject", "GetObjectTorrent", "GetJobOutput", "GetBlob", "GetFile", "GetFolder", "GetDifferences",
        "GetLayerVersionByArn", "GetParametersForImport", "GetConsoleOutput", "GetConsoleScreenshot",
        "GetLaunchTemplateData", "GetUserData"}
# Named like reads, but they hand out access, read the content of your data, or change something: never run
DENY_OPS = {
    # access: SSH keys, passwords, temporary credentials, signed sessions
    ("lightsail", "GetInstanceAccessDetails"), ("gamelift", "GetInstanceAccess"), ("gamelift", "GetComputeAccess"),
    ("s3control", "GetDataAccess"), ("finspace", "GetKxConnectionString"),
    ("finspace-data", "GetExternalDataViewAccessDetails"),
    # the content of your data (like s3 GetObject): items, records, query results, mail, disk blocks, media
    ("dynamodb", "GetItem"), ("dynamodb", "BatchGetItem"), ("dynamodbstreams", "GetRecords"),
    ("kinesis", "GetRecords"), ("keyspacesstreams", "GetRecords"), ("ebs", "GetSnapshotBlock"),
    ("athena", "GetQueryResults"), ("redshift-data", "GetStatementResult"), ("redshift-data", "GetStatementResultV2"),
    ("workmailmessageflow", "GetRawMessageContent"), ("mailmanager", "GetArchiveMessageContent"),
    ("mailmanager", "GetArchiveMessage"), ("iot-data", "GetThingShadow"), ("iot-data", "GetRetainedMessage"),
    ("iot-data", "ListRetainedMessages"), ("iotanalytics", "GetDatasetContent"), ("lakeformation", "GetWorkUnitResults"),
    ("glue", "GetEntityRecords"), ("support", "DescribeAttachment"), ("codeartifact", "GetPackageVersionAsset"),
    ("omics", "GetReadSet"), ("omics", "GetReference"), ("medical-imaging", "GetImageFrame"),
    ("kinesis-video-media", "GetMedia"), ("kinesis-video-archived-media", "GetClip"),
    ("kinesis-video-archived-media", "GetMediaForFragmentList"), ("kinesis-video-archived-media", "GetImages"),
    ("qbusiness", "GetMedia"), ("qbusiness", "GetDocumentContent"), ("socialmessaging", "GetWhatsAppMessageMedia"),
    ("connect", "GetAttachedFile"), ("connectparticipant", "GetAttachment"), ("qconnect", "GetContent"),
    ("wisdom", "GetContent"), ("rekognition", "GetFaceLivenessSessionResults"),
    # change something although named like a read
    ("stepfunctions", "GetActivityTask"),  # takes the task: the worker that waits for it never gets it
    ("cognito-identity", "GetId"),  # creates an identity
    ("appconfig", "GetConfiguration"), ("appconfigdata", "GetLatestConfiguration"),  # a billed client poll
}
# Read parameters that would make the answer carry a secret: always sent with this value
SAFE_PARAMS = {("ssm", "WithDecryption"): False, ("apigateway", "includeValue"): False,
               ("apigateway", "includeValues"): False, ("glue", "HidePassword"): True, ("datazone", "withSecret"): False}
# Secret values under a generic field name, redacted in the answers of these operations only
OP_SECRET_FIELDS = {("apigateway", "GetUsagePlanKey"): {"value"}, ("apigateway", "GetUsagePlanKeys"): {"value"},
                    ("apigateway", "GetApiKey"): {"value"}, ("apigateway", "GetApiKeys"): {"value"},
                    ("appsync", "ListApiKeys"): {"id"}, ("ivs", "GetStreamKey"): {"value"},
                    ("ivs", "BatchGetStreamKey"): {"value"}, ("iot", "GetTopicRule"): {"token"},
                    ("eks", "DescribeEksAnywhereSubscription"): {"token"}, ("eks", "ListEksAnywhereSubscriptions"): {"token"}}
# --write never runs what deletes, takes away or undoes: that needs --delete
DESTROY = re.compile(r"Delete|Deletion|Terminate|Remove|Deregister|Detach|Disassociate|Unassociate|Revoke|Purge|Cancel|"
                     r"Destroy|Leave|Close|Unsubscribe|Unregister|Release|Abort|Discard|Erase|Wipe|Drop|Reject|"
                     r"Disconnect|Unlink|Unassign|Unshare|Untag|Unlabel|Unpeer|Reset|Deactivate|Expire|Retire|"
                     r"Clear|Flush|Truncate|Evict|Deprovision|Decommission|Withdraw")
# … nor what blinds the audit trail
AUDIT = {"cloudtrail": None, "config": re.compile(r"^(Stop|Put)ConfigurationRecorder|^PutDeliveryChannel"),
         "guardduty": re.compile(r"^(Update|Disable)"), "securityhub": re.compile(r"^(Disable|Update)"),
         "access-analyzer": re.compile(r"^Update")}
AUDIT_OK = {("cloudtrail", "StartLogging"), ("cloudtrail", "AddTags")}
# Runs commands on instances: --ssm, not --write
EXEC = {("ssm", "SendCommand"), ("ssm", "StartAutomationExecution"), ("ssm", "SendAutomationSignal")}
# Opens a session whose token would reach the page: only through the bridge's own shell relay
NEVER = {("ssm", "StartSession"), ("ssm", "ResumeSession"), ("ecs", "ExecuteCommand"),
         ("ec2-instance-connect", "SendSSHPublicKey"), ("ec2-instance-connect", "SendSerialConsoleSSHPublicKey"),
         ("ssm", "StartAccessRequest"),
         # would create a secret the bridge masks (useless) or hand one out
         ("iam", "CreateAccessKey"), ("iam", "CreateLoginProfile"), ("iam", "UpdateLoginProfile"),
         ("iam", "CreateServiceSpecificCredential"), ("iam", "UploadSSHPublicKey"), ("lightsail", "CreateKeyPair"),
         ("ec2", "CreateKeyPair"), ("kms", "GenerateDataKey"), ("kms", "GenerateDataKeyPair"),
         # not even with --delete: the account or the organization itself
         ("organizations", "CloseAccount"), ("organizations", "LeaveOrganization"),
         ("organizations", "DeleteOrganization"), ("organizations", "RemoveAccountFromOrganization"),
         ("account", "DisableRegion"), ("iam", "DeleteAccountAlias")}
SECRET_KEYS = re.compile(r"^(SecretAccessKey|SessionToken|\w*Password|SecretString|SecretBinary|Secret|"
                         r"PrivateKeys?|KeyMaterial|AuthToken|AuthorizationToken|Plaintext|ClientSecret|"
                         r"CertificateChainPrivateKey|UserData|PasswordData|TokenValue|StreamUrl|"
                         r"ApiKey|ApiKeyValue|AuthKey|SharedSecret|Passphrase|Credential|BasicAuthCredentials|"
                         r"SecurityToken|JoinToken|SecretToken|HECToken|GrafanaToken|TaskToken|CallbackToken|"
                         r"DeviceToken|VoipDeviceToken|Base32StringSeed|QRCodePNG|SignedConnectionString|"
                         r"SessionKeys|ArtifactCredentials)$"
                         r"|(signed|download|upload)ur[li]", re.I)  # signed links: a download, an upload, a session
# Environment variables (name -> value), redacted unless --show-env: CodeBuild, Amplify, App Runner, SageMaker, Batch…
ENV_KEYS = {"Environment", "environmentVariables", "EnvironmentVariables", "RuntimeEnvironmentVariables",
            "environment"}
# Read calls AWS bills per request (beyond free tiers) or per data scanned / minute: counted apart
BILLED = {"secretsmanager", "kms", "s3", "sqs", "cloudwatch", "ce", "pricing", "athena", "logs:StartQuery",
          "logs:StartLiveTail", "cloudtrail:StartQuery", "s3control", "macie2", "comprehend", "translate",
          "ec2:StartNetworkInsightsAnalysis", "ec2:StartNetworkInsightsAccessScopeAnalysis"}


def billed(service, op):
    return service in BILLED or f"{service}:{op}" in BILLED


REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def allowed(op, service=""):
    """A read operation the bridge runs without --write."""
    if (service, op) in READ_EXTRA:
        return True
    if op in DENY or (service, op) in DENY_OPS:
        return False
    if not READ.match(op):
        return False
    return op in ALLOW_ANYWAY or not DENY_WORDS.search(op)


def op_kind(service, op):
    """read (always), write (--write), exec (--ssm), delete (--delete) or denied (never)."""
    if allowed(op, service):
        return "read"
    if (service, op) in NEVER or (service, op) in DENY_OPS or READ.match(op):
        return "denied"
    if service in AUDIT and (service, op) not in AUDIT_OK and (AUDIT[service] is None or AUDIT[service].search(op)
                                                             or DESTROY.search(op)):
        return "denied"
    if DESTROY.search(op):  # deleting a secret or a key reveals nothing
        return "delete"
    if DENY_WORDS.search(op):
        return "denied"
    if (service, op) in EXEC:
        return "exec"
    return "write"


def now():
    return time.strftime("%H:%M:%S")


def redact(v, show_env, parent="", extra=frozenset()):
    """Secret values never leave the bridge."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if (SECRET_KEYS.search(str(k)) or k in extra) and x:
                out[k] = "<redacted>"
            elif not show_env and k == "Variables" and parent == "Environment" and isinstance(x, dict):
                out[k] = {n: "<redacted>" for n in x}
            elif not show_env and k in ENV_KEYS and isinstance(x, dict) and x and all(isinstance(y, str) for y in x.values()):
                out[k] = {n: "<redacted>" for n in x}  # SageMaker, Amplify, App Runner: {name: value}
            elif k == "Location" and parent in ("Code", "Content"):  # Lambda function and layer: a signed link
                out[k] = "<redacted>"
            else:
                out[k] = redact(x, show_env, k, extra)
        return out
    if isinstance(v, list):
        # ECS, Batch: environment = [{name, value}]; CodeBuild: environmentVariables = [{name, value, type}]
        if not show_env and parent in ENV_KEYS:
            return [{**e, "value": "<redacted>"} if isinstance(e, dict) and "value" in e and e.get("type") not in
                    ("PARAMETER_STORE", "SECRETS_MANAGER") else e for e in v]
        return [redact(x, show_env, parent, extra) for x in v]
    return v


def plain(v):
    """boto3 answer -> JSON: dates in ISO 8601, bytes as base64 (short) or a size."""
    if isinstance(v, dict):
        return {k: plain(x) for k, x in v.items() if k != "ResponseMetadata"}
    if isinstance(v, (list, tuple)):
        return [plain(x) for x in v]
    if isinstance(v, (datetime.datetime, datetime.date)):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray)):
        return base64.b64encode(v).decode() if len(v) <= 65536 else f"<{len(v)} bytes>"
    if hasattr(v, "read"):
        return "<stream>"
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)


# --tfstate: a Terraform state holds every attribute of every resource in clear, passwords included. The page gets the
# address, type, id, ARN and name of each resource, and the routing attributes of the network ones; nothing else leaves.
TF_MAX, TF_MAX_FILES = 200 * 1024 * 1024, 100
TF_URL = re.compile(r"^(?:(?P<profile>[^@/]+)@)?s3://(?P<bucket>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/(?P<key>.*)$")
TF_IDS = ("id", "arn", "name", "bucket", "identifier",
          "vpc_id", "subnet_id", "availability_zone", "region")
TF_LISTS = ("subnet_ids", "subnets", "vpc_zone_identifier")  # where a resource stands, for the map
TF_NET = re.compile(r"^aws_(default_)?(vpc|subnet|route|route_table|main_route_table_association|route_table_association|"
                    r"internet_gateway|internet_gateway_attachment|nat_gateway|vpc_ipv4_cidr_block_association|"
                    r"vpc_peering_connection|vpc_peering_connection_accepter|networkfirewall_firewall|ec2_transit_gateway\w*)$")
TF_ROUTE = {"cidr_block", "ipv6_cidr_block", "destination_prefix_list_id", "gateway_id", "nat_gateway_id", "transit_gateway_id",
            "vpc_endpoint_id", "vpc_peering_connection_id", "egress_only_gateway_id", "network_interface_id",
            "core_network_arn", "local_gateway_id", "carrier_gateway_id"}
TF_NET_KEEP = TF_ROUTE | {
    "cidr_blocks", "vpc_id", "peer_vpc_id", "auto_accept", "accept_status", "availability_zone", "route_table_id",
    "default_route_table_id", "subnet_id", "subnet_ids", "transit_gateway_attachment_id", "transit_gateway_route_table_id",
    "transit_gateway_default_route_table_association", "transit_gateway_default_route_table_propagation",
    "default_route_table_association", "default_route_table_propagation", "association_default_route_table_id",
    "propagation_default_route_table_id", "appliance_mode_support", "destination_cidr_block",
    "destination_ipv6_cidr_block", "blackhole", "connectivity_type", "public_ip", "main_route_table_id", "owner_id", "state",
    "region"}
TF_NESTED = {"route": TF_ROUTE, "subnet_mapping": {"subnet_id"}, "tags": {"Name", "env", "environment", "Environment"},
             "firewall_status": {"sync_states"}}


def tf_strip(state):
    """A state (format 4) reduced to what the page needs; an unknown format is refused rather than passed on."""
    if not isinstance(state, dict) or state.get("version") != 4 or not isinstance(state.get("resources"), list):
        raise ValueError("not a Terraform state in format 4 (Terraform 0.12 or later)")

    def attributes(t, a):
        if not t.startswith("aws_") or not isinstance(a, dict):
            return {}  # the id of a random_string is its value: ids are kept for AWS only
        out = {k: a[k] for k in TF_IDS if isinstance(a.get(k), str)}
        for k in TF_LISTS:
            if isinstance(a.get(k), list):
                out[k] = [x for x in a[k] if isinstance(x, str) and x.startswith("subnet-")]
        for k in ("vpc_config", "network_configuration"):
            c = a[k][0] if isinstance(a.get(k), list) and a[k] else None
            if isinstance(c, dict):
                out[k] = [{y: [x for x in c[y] if isinstance(x, str) and x.startswith("subnet-")]
                           for y in ("subnet_ids", "subnets") if isinstance(c.get(y), list)}]
        if isinstance(a.get("tags"), dict) and isinstance(a["tags"].get("Name"), str):
            out["tags"] = {"Name": a["tags"]["Name"]}
        if TF_NET.match(t):
            out.update({k: a[k] for k in TF_NET_KEEP if k in a})
            for k, only in TF_NESTED.items():
                cut = lambda x, only=only: {y: z for y, z in x.items() if y in only} if isinstance(x, dict) else None
                if isinstance(a.get(k), dict):
                    out[k] = cut(a[k])
                elif isinstance(a.get(k), list):
                    out[k] = [cut(x) for x in a[k]]
        return out

    res = []
    for r in state["resources"]:
        if r.get("mode") != "managed":
            continue
        t = str(r.get("type", ""))
        ins = [{**({"index_key": i["index_key"]} if "index_key" in i else {}), "attributes": attributes(t, i.get("attributes")),
                "dependencies": [str(d) for d in i.get("dependencies") or []]}
               for i in r.get("instances") or [] if not i.get("deposed")]
        res.append({"mode": "managed", "type": t, "name": str(r.get("name", "")), "instances": ins,
                    **({"module": str(r["module"])} if r.get("module") else {})})
    return {"version": 4, "terraform_version": str(state.get("terraform_version", "")), "serial": state.get("serial") or 0,
            "resources": res}


class States:
    """The states named at launch with --tfstate: the page picks one by its number, it can never name an object."""

    def __init__(self, aws, urls):
        self.aws, self.src, self.found = aws, [], []
        for u in urls:
            m = TF_URL.match(u)
            if not m:
                sys.exit(f"--tfstate {u}: expected s3://bucket/key.tfstate or s3://bucket/folder/ (PROFILE@s3://… for another profile)")
            if m["profile"] and m["profile"] not in aws.accounts:
                sys.exit(f"--tfstate {u}: profile {m['profile']!r} is not open, add --profile {m['profile']}")
            self.src.append((m["profile"] or "", m["bucket"], m["key"]))

    def client(self, profile):
        a = self.aws.acct(profile)
        return self.aws.client("s3", a.region, a.key)

    def list(self):
        found, out = [], []
        for prof, bucket, key in self.src:
            try:
                if key and not key.endswith("/"):
                    h = self.client(prof).head_object(Bucket=bucket, Key=key)
                    objs = [{"Key": key, "Size": h["ContentLength"], "LastModified": h["LastModified"]}]
                else:
                    pages = self.client(prof).get_paginator("list_objects_v2").paginate(
                        Bucket=bucket, Prefix=key, PaginationConfig={"MaxItems": 5000})
                    objs = [o for p in pages for o in p.get("Contents", []) if o["Key"].endswith(".tfstate")]
                for o in objs:
                    if len(found) >= TF_MAX_FILES:
                        break
                    found.append((prof, bucket, o["Key"]))
                    out.append({"i": len(found) - 1, "name": f"{bucket}/{o['Key']}", "size": o["Size"],
                                "modified": o["LastModified"].isoformat()})
            except (ClientError, BotoCoreError) as e:
                out.append({"i": -1, "name": f"{bucket}/{key}", "error": str(e)[:300]})
        self.found = found
        return out

    def read(self, i, name):
        if not self.found:
            self.list()
        if not 0 <= i < len(self.found) or "/".join(self.found[i][1:]) != name:  # the list changed since the page read it
            raise ValueError("unknown state: read the list again")
        prof, bucket, key = self.found[i]
        o = self.client(prof).get_object(Bucket=bucket, Key=key)
        if o["ContentLength"] > TF_MAX:
            raise ValueError("state larger than 200 MB")
        try:
            state = json.loads(o["Body"].read())
        except ValueError:  # its message could quote the file
            raise ValueError("not a Terraform state in JSON (encrypted by OpenTofu?)") from None
        print(f"{now()} TFSTATE s3://{bucket}/{key} read; ids, names and routing sent to the page, the rest dropped here")
        return tf_strip(state)


def parse_args():
    p = argparse.ArgumentParser(description="Bridge between duvoux.net/aws and your AWS account (read-only by default).")
    p.add_argument("--port", type=int, default=8792, help="local port (default 8792)")
    p.add_argument("--profile", action="append", help="AWS profile; repeat it for several accounts "
                   "(default: AWS_PROFILE or the default chain)")
    p.add_argument("--all-profiles", action="store_true", help="every profile of ~/.aws/config (one account each)")
    p.add_argument("--assume-role", metavar="ROLE_NAME", help="let the page open the accounts of your organization that "
                   "have no profile by assuming this role (e.g. OrganizationAccountAccessRole); read-only there")
    p.add_argument("--region", help="default region (default: the profile's, else us-east-1)")
    p.add_argument("--endpoint-url", help="send every call to this endpoint (LocalStack, moto server…)")
    p.add_argument("--max-items", type=int, default=1000, help="items kept per paginated call (default 1000)")
    p.add_argument("--show-env", action="store_true", help="send environment variable values (Lambda, ECS) to the page")
    p.add_argument("--write", action="store_true",
                   help="allow the operations that change something (never those that delete), each printed here")
    p.add_argument("--ssm", action="store_true", help="allow a shell in instances (SSM Session Manager) and SSM Run Command")
    p.add_argument("--delete", action="store_true", help="allow the operations that delete, terminate, detach, revoke… "
                   "(each confirmed in the page by typing the resource's name)")
    p.add_argument("--environment", metavar="PATH",
                   help="image for the reflections of the 3D view (.env, .hdr, or an equirectangular .jpg/.png, 32 MB max), "
                        "served read-only to the page on GET /environment; default: ~/.config/aws-explorer/environment.env|hdr|jpg|png if it exists")
    p.add_argument("--background", metavar="PATH",
                   help="picture behind the sphere and 3D views (.jpg/.png, 32 MB max), served read-only to the page on "
                        "GET /background; default: ~/.config/aws-explorer/background.jpg|jpeg|png if it exists")
    p.add_argument("--tfstate", metavar="S3_URL", action="append", default=[],
                   help="let duvoux.net/terraform read this Terraform state, or every *.tfstate of a folder: "
                        "s3://bucket/key.tfstate, s3://bucket/folder/, PROFILE@s3://… for another profile; repeatable. "
                        "Only addresses, ids, names and routing are sent to the page, never the other attributes")
    p.add_argument("--origin", action="append", default=[],
                   help="extra allowed page origin, e.g. http://localhost:4321 for `make dev`")
    p.add_argument("--no-default-origin", action="store_true",
                   help="do not allow https://duvoux.net: only the --origin pages (your own build of the page)")
    p.add_argument("--exit-on-stdin-eof", action="store_true",
                   help="stop when standard input closes (used by the desktop app, so the bridge never outlives it)")
    p.add_argument("--all", action="store_true", help="every action the bridge offers, as --write --delete --ssm (not --show-env: give it yourself)")
    a = p.parse_args()
    if a.all:  # a shortcut, said out loud: what it turns on is printed at startup and shown in the page
        for k in ('write', 'delete', 'ssm'):
            setattr(a, k, True)
        print("--all: --write --delete --ssm" + (" (not --show-env)"))
    return a


class Account:
    """One identity the bridge calls AWS with: a profile, or a role assumed from a profile (read-only)."""

    def __init__(self, key, session, profile="", via="", role_arn=""):
        self.key, self.session, self.profile, self.via, self.role_arn = key, session, profile, via, role_arn
        self.region = session.region_name or "us-east-1"
        self.account, self.arn, self.error, self.ok = "", "", "", False
        self.expires = 0.0
        self.gen = 0  # bumped when the credentials change (re-assumed role): cached clients are rebuilt

    @property
    def readonly(self):
        return bool(self.role_arn)

    def public(self):
        return {"key": self.key, "profile": self.profile, "account": self.account, "arn": self.arn, "region": self.region,
                "ok": self.ok, "error": self.error, "readonly": self.readonly, "via": self.via}


class Aws:
    def count(self, service, op, params):
        """one more request to AWS; the billed ones are kept per service:op (units: metrics asked for by GetMetricData)"""
        with self.count_lock:
            self.calls += 1
            if billed(service, op):
                self.billed += 1
                v = self.billed_ops.setdefault(f"{service}:{op}", [0, 0])
                v[0] += 1
                v[1] += max(1, len((params or {}).get("MetricDataQueries") or []) if op == "GetMetricData" else 1)

    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.clients = {}
        self.catalog = None
        self.calls, self.billed = 0, 0
        self.count_lock = threading.Lock()
        self.cache, self.flights, self.cache_lock, self.epoch = {}, {}, threading.Lock(), 0
        self.billed_ops = {}  # "service:op" -> [calls, units] (units: metrics asked for by GetMetricData), for the page's cost estimate
        self.config = Config(retries={"max_attempts": 4, "mode": "adaptive"}, connect_timeout=8, read_timeout=40,
                             user_agent_extra="duvoux-aws-bridge/" + VERSION)
        self.accounts = {}
        names = list(args.profile or [])
        if args.all_profiles:
            names += [p for p in boto3.Session().available_profiles if p not in names]
        for p in names or [None]:
            s = boto3.Session(profile_name=p, region_name=args.region)
            key = p or s.profile_name or "default"
            self.accounts[key] = Account(key, s, profile=key)
        self.default = next(iter(self.accounts.values()))
        self.session = self.default.session  # service models (catalog): any session will do
        self.region = self.default.region

    def check(self, keys=None):
        """sts get-caller-identity of each account (in parallel): which ones the page can use"""
        def one(a):
            try:
                r = self.client("sts", a.region, a.key).get_caller_identity()
                a.account, a.arn, a.error, a.ok = r.get("Account", ""), r.get("Arn", ""), "", True
            except Exception as e:  # noqa: BLE001 - expired SSO session, no credentials…
                a.ok, a.error = False, f"{type(e).__name__}: {str(e)[:300]}"
        ts = [threading.Thread(target=one, args=(a,)) for a in self.accounts.values() if keys is None or a.key in keys]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        ok = [a for a in self.accounts.values() if a.ok]
        if ok and not self.default.ok:
            self.default = ok[0]
            self.region = self.default.region

    def acct(self, key=""):
        if not key:
            return self.default
        a = self.accounts.get(key)
        if a is None:
            raise ValueError(f"unknown account {key!r} (one of {', '.join(self.accounts)})")
        if a.role_arn and a.expires - time.time() < 300:
            self.assume(a.account, a.via, renew=a)
        return a

    def client(self, service, region, key=""):
        a = self.acct(key) if key else self.default
        k = (a.key, a.gen, service, region)
        with self.lock:
            c = self.clients.get(k)
            if c is None:
                kw = {"region_name": region, "config": self.config}
                if self.args.endpoint_url:
                    kw["endpoint_url"] = self.args.endpoint_url
                c = self.clients[k] = a.session.client(service, **kw)
                # every request sent to AWS is counted here, pages of a listing included
                c.meta.events.register("before-parameter-build", lambda params, model, _s=service, **_: self.count(_s, model.name, params))
            return c

    def assume(self, account_id, via, renew=None):
        """--assume-role NAME: the role NAME of another account (OrganizationAccountAccessRole…), assumed from the
        profile `via`; the account it opens is read-only, whatever --write and --ssm say."""
        if not self.args.assume_role:
            raise PermissionError("restart the bridge with --assume-role ROLE_NAME to open accounts without a profile")
        if not re.fullmatch(r"\d{12}", account_id or ""):
            raise ValueError("account must be a 12-digit account id")
        src = self.acct(via)
        if src.role_arn:
            raise ValueError("assume from a profile, not from an assumed role")
        arn = f"arn:aws:iam::{account_id}:role/{self.args.assume_role}"
        r = self.client("sts", src.region, src.key).assume_role(RoleArn=arn, RoleSessionName="duvoux-aws-bridge", DurationSeconds=3600)
        cr = r["Credentials"]
        s = boto3.Session(aws_access_key_id=cr["AccessKeyId"], aws_secret_access_key=cr["SecretAccessKey"],
                          aws_session_token=cr["SessionToken"], region_name=src.region)
        with self.lock:
            a = renew or Account(f"{account_id}:{self.args.assume_role}", s, via=src.key, role_arn=arn)
            a.session, a.expires, a.gen = s, cr["Expiration"].timestamp(), a.gen + 1
            a.account, a.arn, a.ok, a.error = account_id, r["AssumedRoleUser"]["Arn"], True, ""
            self.accounts[a.key] = a
        print(f"{now()} ROLE {arn} assumed from profile {src.key} (read-only){' — renewed' if renew else ''}")
        return a

    def regions(self):
        try:
            r = self.client("ec2", self.default.region, self.default.key).describe_regions(AllRegions=False)
            out = sorted(x["RegionName"] for x in r.get("Regions", []))
            if out:
                return out
        except (ClientError, BotoCoreError):
            pass
        return sorted(self.session.get_available_regions("ec2"))

    def services(self):
        """Every service botocore knows, with its read operations (what the page may call)."""
        with self.lock:
            if self.catalog is None:
                bs = self.session._session
                out = []
                for name in self.session.get_available_services():
                    try:
                        m = bs.get_service_model(name)
                    except Exception:  # noqa: BLE001 - a broken model must not stop the catalog
                        continue
                    ops = []
                    for op in m.operation_names:
                        k = op_kind(name, op)
                        if k == "denied":
                            continue
                        om = m.operation_model(op)
                        req = list(om.input_shape.required_members) if om.input_shape else []
                        ops.append({"name": op, "required": req, "kind": k, "billed": billed(name, op)})
                    md = m.metadata
                    out.append({"name": name, "full": md.get("serviceFullName", name), "global": bool(md.get("globalEndpoint")),
                                "protocol": md.get("protocol", ""), "ops": ops, "all": len(m.operation_names)})
                self.catalog = out
            return self.catalog

    def describe_op(self, service, op):
        m = self.session._session.get_service_model(service)
        om = m.operation_model(op)
        shape = om.input_shape

        def walk(s, depth):
            if s is None:
                return None
            d = {"type": s.type_name}
            if getattr(s, "enum", None):
                d["enum"] = list(s.enum)
            if s.type_name == "structure" and depth < 3:
                d["members"] = {k: walk(v, depth + 1) for k, v in s.members.items()}
                d["required"] = list(s.required_members)
            elif s.type_name == "list" and depth < 3:
                d["member"] = walk(s.member, depth + 1)
            return d

        doc = re.sub(r"<[^>]+>", "", om.documentation or "").strip()
        paged = self.client(service, self.region).can_paginate(self.method(service, op))
        return {"service": service, "op": op, "input": walk(shape, 0), "doc": doc[:1500], "paged": paged,
                "kind": op_kind(service, op)}

    def method(self, service, op):
        """API operation name -> boto3 method name (DescribeDBInstances -> describe_db_instances)"""
        c = self.client(service, self.region)
        return next((k for k, v in c.meta.method_to_api_mapping.items() if v == op), None) or op

    def read(self, service, op, region, params, max_items, account="", ttl=0, fresh=False):
        """call(), or the same call's answer if it is less than ttl seconds old ("cached": its age). Several tabs
        asking at once make one request to AWS. fresh: ask AWS again, and keep the answer for the others. Any change
        made through the bridge empties the cache; errors are not kept."""
        if ttl <= 0:
            return self.call(service, op, region, params, max_items, account=account)
        a = self.acct(account)
        k = (a.key, a.gen, service, op, region, json.dumps(params, sort_keys=True, default=str), max_items)
        asked = time.monotonic()
        with self.cache_lock:
            flight = self.flights.setdefault(k, [threading.Lock(), 0])
            flight[1] += 1
        try:
            with flight[0]:
                with self.cache_lock:
                    hit, epoch = self.cache.get(k), self.epoch
                t = time.monotonic()
                # fresh: an answer that arrived while waiting for the same call is fresh enough
                if hit and (hit[0] >= asked if fresh else t - hit[0] < ttl):
                    return {**hit[1], "cached": int(t - hit[0])}
                out = self.call(service, op, region, params, max_items, account=account)
                with self.cache_lock:
                    if epoch == self.epoch:
                        if len(self.cache) >= CACHE_MAX:
                            for old in sorted(self.cache, key=lambda x: self.cache[x][0])[:CACHE_MAX // 4]:
                                del self.cache[old]
                        self.cache[k] = (time.monotonic(), out)
                return out
        finally:
            with self.cache_lock:
                flight[1] -= 1
                if not flight[1]:
                    self.flights.pop(k, None)

    def forget(self):
        with self.cache_lock:
            self.cache.clear()
            self.epoch += 1

    def call(self, service, op, region, params, max_items, write=False, account="", confirm=""):
        if service not in self.session.get_available_services():
            raise ValueError("unknown service " + service)
        m = self.session._session.get_service_model(service)
        if op not in m.operation_names:
            raise ValueError(f"unknown operation {service}:{op}")
        k = op_kind(service, op)
        if not write and k == "denied":
            raise PermissionError(f"{service}:{op} is never run by the bridge: it hands out a secret or access, reads the "
                                  "content of your data, or changes something although named like a read")
        if not write and k != "read":
            raise PermissionError(f"{service}:{op} is not a read operation: POST /write (bridge started with --write)")
        if write:
            if k == "denied":
                raise PermissionError(f"{service}:{op} is never run by the bridge (it deletes, takes away, reveals a "
                                      "secret, opens a session or blinds the audit trail)")
            if k == "write" and not self.args.write:
                raise PermissionError("read-only bridge: restart it with --write to change resources")
            if k == "exec" and not self.args.ssm:
                raise PermissionError("restart the bridge with --ssm to run commands on instances")
            if k == "delete" and not self.args.delete:
                raise PermissionError(f"{service}:{op} deletes or takes away: restart the bridge with --delete to allow it")
            if k == "delete" and confirm != op:
                raise PermissionError(f"{service}:{op} deletes or takes away: confirm it in the page")
            if self.acct(account).readonly:
                raise PermissionError("accounts opened with --assume-role are read-only")
        m_in = m.operation_model(op).input_shape
        for (svc, p), val in SAFE_PARAMS.items():
            if svc == service and m_in is not None and p in m_in.members:
                params = {**params, p: val}
        a = self.acct(account)
        c = self.client(service, region, a.key)
        name = next((k for k, v in c.meta.method_to_api_mapping.items() if v == op), op)
        t = time.time()
        truncated = False
        if write:
            line = json.dumps(params, separators=(",", ":"), default=str)
            who = f"{a.key} {a.account}" if len(self.accounts) > 1 else region
            print(f"{now()} {'RUN  ' if k == 'exec' else 'DEL  ' if k == 'delete' else 'WRITE'} {service}:{op} [{who}{' ' + region if len(self.accounts) > 1 else ''}] {line[:600]}")
            try:
                res = getattr(c, name)(**params)
            except Exception as e:  # noqa: BLE001 - printed, then handled by the caller
                print(f"         ✗ {getattr(e, 'response', {}).get('Error', {}).get('Code', type(e).__name__)}: {str(e)[:300]}")
                raise
            print(f"         ✓ {int((time.time() - t) * 1000)} ms")
            for key, v in list(res.items()):  # Lambda Invoke: Payload is a stream
                if hasattr(v, "read"):
                    res[key] = v.read(262144).decode("utf-8", errors="replace")
        elif c.can_paginate(name):
            pg = c.get_paginator(name)
            res = pg.paginate(**params, PaginationConfig={"MaxItems": max_items, "PageSize": None}).build_full_result()
            truncated = bool(res.pop("NextToken", None))
        else:
            res = getattr(c, name)(**params)
        extra = frozenset(OP_SECRET_FIELDS.get((service, op), ()))
        return {"result": redact(plain(res), self.args.show_env, "", extra), "truncated": truncated, "ms": int((time.time() - t) * 1000)}


# ── Live Tail (CloudWatch Logs): the event stream is relayed to the page as JSON lines ──

def live_tail(aws, region, body, out):
    groups = body.get("groups")
    if not (isinstance(groups, list) and 0 < len(groups) <= 10 and all(isinstance(g, str) and g.startswith("arn:") for g in groups)):
        raise ValueError("groups: 1 to 10 log group ARNs")
    kw = {"logGroupIdentifiers": [g[:-2] if g.endswith(":*") else g for g in groups]}
    for k, api in (("streams", "logStreamNames"), ("prefixes", "logStreamNamePrefixes")):
        v = body.get(k)
        if v:
            if not (isinstance(v, list) and len(v) <= 100 and all(isinstance(x, str) for x in v)):
                raise ValueError(k + " must be a list of names")
            kw[api] = v
    if body.get("pattern"):
        kw["logEventFilterPattern"] = str(body["pattern"])[:1024]
    r = aws.client("logs", region, body.get("account") or "").start_live_tail(**kw)
    stream = r["responseStream"]
    print(f"{now()} live tail {', '.join(g.split(':log-group:')[-1].rstrip(':*') for g in groups)} [{region}]")
    try:
        for ev in stream:
            if "sessionStart" in ev:
                line = {"start": ev["sessionStart"].get("sessionId", "")}
            elif "sessionUpdate" in ev:
                u = ev["sessionUpdate"]
                line = {"sampled": bool((u.get("sessionMetadata") or {}).get("sampled")),
                        "events": [{"t": e.get("timestamp"), "g": e.get("logGroupIdentifier", ""), "s": e.get("logStreamName", ""),
                                    "m": e.get("message", "")} for e in u.get("sessionResults") or []]}
            else:
                line = {"error": next(iter(ev), "unknown"), "message": str(next(iter(ev.values()), ""))[:500]}
            out(json.dumps(plain(line)) + "\n")
    finally:
        try:
            stream.close()
        except Exception:  # noqa: BLE001
            pass
        print(f"{now()} live tail ended")


# ── SSM Session Manager: minimal WebSocket client + the session-manager data channel protocol ──

class Ws:
    """WebSocket client (RFC 6455), just what the SSM data channel needs."""

    def __init__(self, url, timeout=20):
        u = urlsplit(url)
        host, port = u.hostname, u.port or (443 if u.scheme == "wss" else 80)
        sock = socket.create_connection((host, port), timeout=timeout)
        if u.scheme == "wss":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        self.f = sock.makefile("rb")
        status = self.f.readline()
        if b" 101 " not in status:
            raise OSError("SSM data channel: " + status.decode(errors="replace").strip())
        while self.f.readline() not in (b"\r\n", b""):
            pass
        sock.settimeout(None)
        self.sock, self.lock = sock, threading.Lock()

    def send(self, data, opcode=2):
        n = len(data)
        hdr = bytearray([0x80 | opcode])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        body = (int.from_bytes(data, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big") if n else b""
        with self.lock:
            self.sock.sendall(bytes(hdr) + mask + body)

    def _read(self, n):
        d = self.f.read(n)
        if len(d) < n:
            raise EOFError
        return d

    def recv(self):
        """(opcode, data) of the next text / binary / close message"""
        buf, op0 = b"", None
        while True:
            h = self._read(2)
            op, n = h[0] & 0x0F, h[1] & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if h[1] & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 9:
                self.send(data, 10)
                continue
            if op == 10:
                continue
            if op == 8:
                return 8, data
            if op:
                op0 = op
            buf += data
            if h[0] & 0x80:
                return op0, buf

    def close(self):
        try:
            self.send(struct.pack(">H", 1000), 8)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def ssm_msg(mtype, seq, flags, ptype, payload, mid=None):
    """One session-manager ClientMessage: 116-byte header, payload length, payload"""
    b = (mid or uuid.uuid4()).bytes
    return (struct.pack(">I", 116) + mtype.encode().ljust(32, b" ")
            + struct.pack(">IQqQ", 1, int(time.time() * 1000), seq, flags) + b[8:] + b[:8]
            + hashlib.sha256(payload).digest() + struct.pack(">I", ptype) + struct.pack(">I", len(payload)) + payload)


def ssm_parse(d):
    hl = struct.unpack(">I", d[:4])[0]
    plen = struct.unpack(">I", d[hl:hl + 4])[0]
    return {"type": d[4:36].decode(errors="replace").strip(" \x00"), "seq": struct.unpack(">q", d[48:56])[0],
            "id": uuid.UUID(bytes=d[72:80] + d[64:72]), "ptype": struct.unpack(">I", d[112:116])[0],
            "payload": d[hl + 4:hl + 4 + plen]}


# ── AES-GCM for sessions encrypted with KMS (Session Manager preferences: kmsKeyId). The `cryptography`
# package when it is installed, else this plain-Python AES (encryption only, which is all GCM needs). ──
def _aes_tables():
    sbox, p, q = [0] * 256, 1, 1
    while True:  # S-box from the multiplicative inverse in GF(2^8) and the affine map
        p ^= ((p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        q ^= 0x09 if q & 0x80 else 0
        r = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF  # noqa: E731
        sbox[p] = q ^ r(q, 1) ^ r(q, 2) ^ r(q, 3) ^ r(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    x2 = lambda v: ((v << 1) ^ (0x1B if v & 0x80 else 0)) & 0xFF  # noqa: E731
    t0 = [(x2(s) << 24) | (s << 16) | (s << 8) | (x2(s) ^ s) for s in sbox]
    rot = lambda t, n: [((v >> n) | (v << (32 - n))) & 0xFFFFFFFF for v in t]  # noqa: E731
    return sbox, t0, rot(t0, 8), rot(t0, 16), rot(t0, 24)


class _Aes:
    TABLES = None

    def __init__(self, key):
        if _Aes.TABLES is None:
            _Aes.TABLES = _aes_tables()
        sb = _Aes.TABLES[0]
        nk = len(key) // 4
        self.nr = nk + 6
        w = list(struct.unpack(f">{nk}I", key))
        rc = 1
        for i in range(nk, 4 * (self.nr + 1)):
            t = w[i - 1]
            if i % nk == 0:
                t = ((sb[(t >> 16) & 255] << 24) | (sb[(t >> 8) & 255] << 16) | (sb[t & 255] << 8) | sb[t >> 24]) ^ (rc << 24)
                rc = ((rc << 1) ^ (0x1B if rc & 0x80 else 0)) & 0xFF
            elif nk > 6 and i % nk == 4:
                t = (sb[t >> 24] << 24) | (sb[(t >> 16) & 255] << 16) | (sb[(t >> 8) & 255] << 8) | sb[t & 255]
            w.append(w[i - nk] ^ t)
        self.w = w

    def block(self, b):
        sb, t0, t1, t2, t3 = _Aes.TABLES
        w = self.w
        s0, s1, s2, s3 = (v ^ w[i] for i, v in enumerate(struct.unpack(">4I", b)))
        k = 4
        for _ in range(self.nr - 1):
            s0, s1, s2, s3 = (
                t0[s0 >> 24] ^ t1[(s1 >> 16) & 255] ^ t2[(s2 >> 8) & 255] ^ t3[s3 & 255] ^ w[k],
                t0[s1 >> 24] ^ t1[(s2 >> 16) & 255] ^ t2[(s3 >> 8) & 255] ^ t3[s0 & 255] ^ w[k + 1],
                t0[s2 >> 24] ^ t1[(s3 >> 16) & 255] ^ t2[(s0 >> 8) & 255] ^ t3[s1 & 255] ^ w[k + 2],
                t0[s3 >> 24] ^ t1[(s0 >> 16) & 255] ^ t2[(s1 >> 8) & 255] ^ t3[s2 & 255] ^ w[k + 3])
            k += 4
        f = lambda a, b, c, d: (sb[a >> 24] << 24) | (sb[(b >> 16) & 255] << 16) | (sb[(c >> 8) & 255] << 8) | sb[d & 255]  # noqa: E731
        return struct.pack(">4I", f(s0, s1, s2, s3) ^ w[k], f(s1, s2, s3, s0) ^ w[k + 1],
                           f(s2, s3, s0, s1) ^ w[k + 2], f(s3, s0, s1, s2) ^ w[k + 3])


class AesGcm:
    """AES-GCM with a 12-byte nonce and no associated data (what the session-manager protocol uses)."""

    def __init__(self, key):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            self.fast = AESGCM(key)
            return
        except ImportError:
            self.fast = None
        self.aes = _Aes(key)
        v = [int.from_bytes(self.aes.block(bytes(16)), "big")]  # H·x^i, i = 0..127
        for _ in range(127):
            h = v[-1]
            v.append((h >> 1) ^ (0xE1 << 120 if h & 1 else 0))
        self.tab = []  # per byte position, the product of H by each of the 256 byte values
        for p in range(16):
            t = [0] * 256
            for j in range(7, -1, -1):  # smallest bit first: t[b] is ready for every b < bit
                bit, vj = 0x80 >> j, v[8 * p + j]
                for b in range(bit):
                    t[bit | b] = t[b] ^ vj
            self.tab.append(t)

    def _ghash(self, data):
        y, tab = 0, self.tab
        for i in range(0, len(data), 16):
            x = (y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big")).to_bytes(16, "big")
            y = 0
            for p in range(16):
                y ^= tab[p][x[p]]
        x = (y ^ (len(data) * 8)).to_bytes(16, "big")  # length block: 0 bits of associated data, then the text's
        y = 0
        for p in range(16):
            y ^= tab[p][x[p]]
        return y

    def _ctr(self, nonce, data):
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = self.aes.block(nonce + struct.pack(">I", 2 + i // 16))
            c = data[i:i + 16]
            out += (int.from_bytes(c, "big") ^ int.from_bytes(ks[:len(c)], "big")).to_bytes(len(c), "big")
        return bytes(out)

    def _tag(self, nonce, ct):
        return (self._ghash(ct) ^ int.from_bytes(self.aes.block(nonce + b"\0\0\0\1"), "big")).to_bytes(16, "big")

    def seal(self, data):
        nonce = os.urandom(12)
        if self.fast:
            return nonce + self.fast.encrypt(nonce, data, None)
        ct = self._ctr(nonce, data)
        return nonce + ct + self._tag(nonce, ct)

    def open(self, data):
        if len(data) < 28:
            raise ValueError("encrypted payload too short")
        nonce, ct, tag = data[:12], data[12:-16], data[-16:]
        if self.fast:
            return self.fast.decrypt(nonce, ct + tag, None)
        if not hmac.compare_digest(self._tag(nonce, ct), tag):
            raise ValueError("encrypted payload: bad tag")
        return self._ctr(nonce, ct)


class SsmShell:
    """A shell in an instance: StartSession, then the data channel; the page reads the output and sends keys."""
    sessions = {}
    slock = threading.Lock()

    def __init__(self, aws, region, target, cols, rows, account=""):
        self.aws, self.region, self.target, self.account = aws, region, target, account
        self.size = (cols, rows)
        r = aws.client("ssm", region, account).start_session(Target=target)
        self.id = r["SessionId"]
        self.out = queue.Queue()
        self.seq, self.expect, self.pending = 0, 0, {}
        self.sized, self.closed = False, False
        self.enc = self.dec = None  # AES-GCM keys when the session is encrypted with KMS
        self.slock_in = threading.Lock()
        try:
            self.ws = Ws(r["StreamUrl"])
            self.ws.send(json.dumps({"MessageSchemaVersion": "1.0", "RequestId": str(uuid.uuid4()), "TokenValue": r["TokenValue"],
                                     "ClientId": str(uuid.uuid4()), "ClientVersion": "1.2.0.0"}).encode(), 1)
        except Exception:
            self.terminate()
            raise
        self.key = secrets.token_urlsafe(12)
        with SsmShell.slock:
            SsmShell.sessions[self.key] = self
        print(f"{now()} SSM  shell {target} [{region}] session {self.id}")
        threading.Thread(target=self.reader, daemon=True).start()
        threading.Thread(target=self.keepalive, daemon=True).start()

    def send_input(self, data, ptype=1):
        if self.enc and ptype == 1:  # only the keys are encrypted, not the size nor the handshake
            data = self.enc.seal(data)
        with self.slock_in:
            self.ws.send(ssm_msg("input_stream_data", self.seq, 1 if self.seq == 0 else 0, ptype, data))
            self.seq += 1

    def resize(self, cols, rows):
        self.size = (cols, rows)
        self.sized = True
        self.send_input(json.dumps({"cols": cols, "rows": rows}).encode(), 3)

    def kms_keys(self, params):
        """Session encrypted with KMS: a 64-byte data key from kms:GenerateDataKey (with your rights) bound to this
        session and instance; its first half decrypts what the agent sends, the second encrypts what goes to it.
        The agent gets the encrypted copy and asks KMS for the plaintext with the instance role."""
        key_id = (params or {}).get("KMSKeyId") or ""
        try:
            r = self.aws.client("kms", self.region, self.account).generate_data_key(
                KeyId=key_id, NumberOfBytes=64,
                EncryptionContext={"aws:ssm:SessionId": self.id, "aws:ssm:TargetId": self.target})
        except ClientError as e:
            err = e.response.get("Error", {})
            code = err.get("Code", "")
            why = (f"you are not allowed kms:GenerateDataKey on {key_id} (key policy or IAM): {err.get('Message', '')}"
                   if code in ("AccessDeniedException", "AccessDenied") else f"kms:GenerateDataKey on {key_id}: {code} {err.get('Message', '')}")
            raise RuntimeError(why) from None
        except BotoCoreError as e:
            raise RuntimeError(f"kms:GenerateDataKey on {key_id}: {e}") from None
        plain = r["Plaintext"]
        half = len(plain) // 2
        self.dec, enc = AesGcm(plain[:half]), AesGcm(plain[half:])
        print(f"{now()} SSM  session {self.id} encrypted with KMS key {key_id}")
        return r["CiphertextBlob"], enc

    def handle(self, m):
        p, pt = m["payload"], m["ptype"]
        if self.dec and pt in (1, 11, 12):  # output, stderr, exit code
            try:
                p = self.dec.open(p)
            except Exception:  # noqa: BLE001
                self.out.put(b"\r\n\x1b[31m[aws-bridge: an encrypted message from the agent cannot be decrypted]\x1b[0m\r\n")
                return
        if pt in (1, 11):  # output, stderr
            if not self.sized:
                self.resize(*self.size)
            self.out.put(p)
        elif pt == 5:  # handshake request
            req = json.loads(p or b"{}")
            done, errors, enc = [], [], None
            for a in req.get("RequestedClientActions") or []:
                t = a.get("ActionType")
                if t == "SessionType":
                    done.append({"ActionType": t, "ActionStatus": 1})
                elif t == "KMSEncryption":
                    try:
                        blob, enc = self.kms_keys(a.get("ActionParameters"))
                        done.append({"ActionType": t, "ActionStatus": 1,
                                     "ActionResult": {"KMSCipherTextKey": base64.b64encode(blob).decode()}})
                    except RuntimeError as e:
                        done.append({"ActionType": t, "ActionStatus": 2, "Error": str(e)})
                        errors.append(str(e))
                        print(f"{now()} SSM  session {self.id}: {e}")
                        self.out.put(f"\r\n\x1b[31m[aws-bridge: this session is encrypted with KMS (Session Manager preferences) "
                                     f"and the key cannot be made: {e}]\x1b[0m\r\n".encode())
                else:
                    done.append({"ActionType": t, "ActionStatus": 3, "Error": f"{t} is not supported by aws-bridge"})
                    errors.append(f"{t} is not supported by aws-bridge")
                    self.out.put(f"\r\n[aws-bridge: the session asks for {t}, which the bridge does not support]\r\n".encode())
            self.send_input(json.dumps({"ClientVersion": "1.2.0.0", "ProcessedClientActions": done, "Errors": errors}).encode(), 6)
            self.enc = enc  # what goes to the agent is encrypted from now on
        elif pt == 8 and self.dec and self.enc:  # encryption challenge: decrypt it, encrypt it again, send it back
            try:
                c = self.enc.seal(self.dec.open(base64.b64decode(json.loads(p)["Challenge"])))
            except Exception:  # noqa: BLE001 - wrong key: the agent closes the session
                self.out.put(b"\r\n\x1b[31m[aws-bridge: the agent's encryption challenge cannot be decrypted]\x1b[0m\r\n")
                return
            self.send_input(json.dumps({"Challenge": base64.b64encode(c).decode()}).encode(), 9)
        elif pt == 7:  # handshake complete
            self.resize(*self.size)
            msg = (json.loads(p or b"{}").get("CustomerMessage") or "").strip()
            if msg:
                self.out.put((msg + "\r\n").encode())

    def reader(self):
        try:
            while not self.closed:
                op, d = self.ws.recv()
                if op == 8:
                    break
                if op != 2 or len(d) < 120:
                    continue
                m = ssm_parse(d)
                if m["type"] == "output_stream_data":
                    self.ws.send(ssm_msg("acknowledge", 0, 3, 0, json.dumps({
                        "AcknowledgedMessageType": m["type"], "AcknowledgedMessageId": str(m["id"]),
                        "AcknowledgedMessageSequenceNumber": m["seq"], "IsSequentialMessage": True}).encode()))
                    if m["seq"] < self.expect:
                        continue  # resent
                    self.pending[m["seq"]] = m
                    while self.expect in self.pending:
                        self.handle(self.pending.pop(self.expect))
                        self.expect += 1
                elif m["type"] == "channel_closed":
                    try:
                        txt = json.loads(m["payload"] or b"{}").get("Output") or ""
                    except ValueError:
                        txt = ""
                    self.out.put(f"\r\n{txt}\r\n".encode() if txt else b"")
                    break
        except (EOFError, OSError, ValueError, struct.error):
            pass
        self.close()

    def keepalive(self):
        while not self.closed:
            time.sleep(60)
            try:
                self.ws.send(b"keepalive", 9)
            except OSError:
                break

    def terminate(self):
        try:
            self.aws.client("ssm", self.region, self.account).terminate_session(SessionId=self.id)
        except Exception:  # noqa: BLE001 - the session ends anyway after its idle timeout
            pass

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.out.put(None)
        self.ws.close()
        self.terminate()
        with SsmShell.slock:
            SsmShell.sessions.pop(self.key, None)
        print(f"{now()} SSM  shell {self.target} closed")

    @classmethod
    def get(cls, key):
        with cls.slock:
            return cls.sessions.get(key)


# ── Images of the views (served read-only on GET /environment and GET /background) ──
ENV_TYPES = {".env": "application/octet-stream", ".hdr": "image/vnd.radiance", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}
ENV_MAGIC = {".env": (b"\x86\x16\x87\x96\xf6\xd6\x96\x36",), ".hdr": (b"#?RADIANCE", b"#?RGBE"), ".jpg": (b"\xff\xd8\xff",),
             ".jpeg": (b"\xff\xd8\xff",), ".png": (b"\x89PNG\r\n\x1a\n",)}
ENV_MAX = 32 * 2**20
BG_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}


def env_path(arg, name, stem="environment", types=ENV_TYPES):
    """--environment / --background, else ~/.config/<name>/<stem>.<ext> if one exists, else None"""
    if arg:
        return os.path.abspath(os.path.expanduser(arg))
    base = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), name)
    for ext in types:
        p = os.path.join(base, stem + ext)
        if os.path.isfile(p):
            return p
    return None


def env_read(path, types=ENV_TYPES, what="environment"):
    """(bytes, content type), or (None, why): only that one file, of a known type, under 32 MB"""
    if not path:
        return None, f"no {what} image (--{what} PATH, or {what}.{'|'.join(t.lstrip('.') for t in types)} in the bridge's config folder)"
    ext = os.path.splitext(path)[1].lower()
    if ext not in types:
        return None, f"{what} image: {', '.join(types)} only"
    try:
        with open(path, "rb") as f:
            data = f.read(ENV_MAX + 1)
    except OSError as e:
        return None, f"{what} image: {e.strerror}"
    if len(data) > ENV_MAX:
        return None, f"{what} image over 32 MB"
    if not data.startswith(ENV_MAGIC[ext]):
        return None, f"{what} image: not a {ext} file"
    return data, types[ext]


def make_handler(cfg, aws):
    class Handler(BaseHTTPRequestHandler):
        server_version = "aws-bridge/" + VERSION
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *a):
            pass

        def origin_ok(self):
            return self.headers.get("Origin") in cfg["origins"]

        def host_ok(self):
            return self.headers.get("Host", "") in cfg["hosts"]

        def token_ok(self):
            auth = self.headers.get("Authorization", "")
            return hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode())

        def reply(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            if self.origin_ok():
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def fail(self, code, msg, aws_code=""):
            if msg.lstrip().startswith("<"):  # an HTML error page (endpoint, proxy): its text only
                msg = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", msg)).strip()[:300]
            self.reply(code, {"status": "Failure", "code": code, "awsCode": aws_code, "message": msg})

        def guard(self):
            if not self.host_ok():
                self.fail(403, "host not allowed")
            elif not self.origin_ok():
                self.fail(403, "origin not allowed (start the bridge with --origin for another page)")
            elif not self.token_ok():
                self.fail(401, "bad or missing bridge token")
            else:
                return True
            return False

        def do_OPTIONS(self):
            if not (self.host_ok() and self.origin_ok()):
                return self.fail(403, "origin not allowed")
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Accept, Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_GET(self):
            if not self.guard():
                return
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/bridge":
                if "recheck" in q:  # after an `aws sso login`: profiles that failed are tried again
                    aws.check([a.key for a in aws.accounts.values() if not a.ok and not a.role_arn])
                d = aws.default
                return self.reply(200, {**cfg["info"], "account": d.account, "arn": d.arn, "profile": d.profile, "region": d.region,
                                        "default": d.key, "accounts": [a.public() for a in aws.accounts.values()],
                                        "assumeRole": aws.args.assume_role or "", "regions": cfg["regions"],
                                        "calls": aws.calls, "billed": aws.billed, "billedOps": dict(aws.billed_ops)})
            if u.path in ("/environment", "/background"):
                data, kind = (env_read(cfg["environment"]) if u.path == "/environment"
                              else env_read(cfg["background"], BG_TYPES, "background"))
                if data is None:
                    return self.fail(404, kind)
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                return
            if u.path == "/services":
                return self.reply(200, {"services": aws.services()})
            if u.path == "/op":
                s, o = q.get("service", ""), q.get("op", "")
                if not (NAME.match(s) and NAME.match(o)) or op_kind(s, o) == "denied":
                    return self.fail(400, "bad service or operation")
                try:
                    return self.reply(200, aws.describe_op(s, o))
                except Exception as e:  # noqa: BLE001
                    return self.fail(404, str(e))
            if u.path == "/tfstate":
                try:
                    if "i" not in q:
                        return self.reply(200, {"states": cfg["states"].list()})
                    return self.reply(200, cfg["states"].read(int(q["i"]), q.get("name", "")))
                except (ValueError, TypeError) as e:
                    return self.fail(400, str(e)[:300])
                except (ClientError, BotoCoreError) as e:
                    return self.aws_error(e)
                except Exception as e:  # noqa: BLE001 - never the message: it could quote the state
                    return self.fail(502, f"unreadable state ({type(e).__name__})")
            if u.path == "/ssm/out":
                return self.ssm_out(q.get("id", ""))
            self.fail(404, "unknown path: /bridge, /services, /op, /ssm/out or POST /call, /write, /tail, /ssm/*")

        def stream_head(self, ctype):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.close_connection = True

        def ssm_out(self, key):
            sh = SsmShell.get(key)
            if not sh:
                return self.fail(404, "no such shell")
            self.stream_head("application/octet-stream")
            try:
                while True:
                    try:
                        d = sh.out.get(timeout=30)
                    except queue.Empty:
                        continue
                    if d is None:
                        break
                    if d:
                        self.wfile.write(d)
                        self.wfile.flush()
            except OSError:  # the page went away
                sh.close()

        def body(self):
            """JSON object of a POST, or None after an error reply"""
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                return self.fail(415, "Content-Type must be application/json")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self.fail(400, "bad Content-Length")
            if not 0 < length <= MAX_BODY:
                return self.fail(413, "bad body size")
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self.fail(400, "body is not JSON")
            if not isinstance(body, dict):
                return self.fail(400, "body must be an object")
            return body

        def aws_error(self, e):
            if isinstance(e, PermissionError):
                return self.fail(403, str(e), "BridgeDenied")
            if isinstance(e, ValueError):
                return self.fail(400, str(e))
            if isinstance(e, ClientError):
                err = e.response.get("Error", {})
                st = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 502)
                return self.fail(st if 400 <= st < 600 else 502, err.get("Message") or str(e), err.get("Code", ""))
            return self.fail(502, str(e), type(e).__name__)

        def region_of(self, body):
            region = str(body.get("region") or aws.region)
            if not REGION.match(region):
                raise ValueError("bad region")
            return region

        def tail(self, body):
            try:
                region = self.region_of(body)
                started = []

                def out(line):
                    if not started:
                        self.stream_head("application/x-ndjson")
                        started.append(1)
                    self.wfile.write(line.encode())
                    self.wfile.flush()
                live_tail(aws, region, body, out)
            except OSError:  # the page stopped reading
                pass
            except Exception as e:  # noqa: BLE001
                if not started:
                    return self.aws_error(e)
                try:
                    self.wfile.write((json.dumps({"error": type(e).__name__, "message": str(e)[:500]}) + "\n").encode())
                except OSError:
                    pass

        def ssm(self, path, body):
            if not cfg["info"]["ssm"]:
                return self.fail(403, "restart the bridge with --ssm to open a shell in instances", "BridgeDenied")
            if path == "/ssm/start":
                target = str(body.get("target", ""))
                if not re.fullmatch(r"(i|mi)-[0-9a-f]{8,17}", target):
                    return self.fail(400, "target must be an instance id (i-… or mi-…)")
                try:
                    account = str(body.get("account") or "")
                    if aws.acct(account).readonly:
                        return self.fail(403, "accounts opened with --assume-role are read-only (no shell)", "BridgeDenied")
                    cols, rows = int(body.get("cols") or 120), int(body.get("rows") or 30)
                    sh = SsmShell(aws, self.region_of(body), target, max(20, min(cols, 500)), max(5, min(rows, 200)), account)
                except (TypeError, ValueError) as e:
                    return self.fail(400, str(e))
                except Exception as e:  # noqa: BLE001
                    return self.aws_error(e)
                return self.reply(200, {"id": sh.key, "session": sh.id})
            sh = SsmShell.get(str(body.get("id", "")))
            if not sh:
                return self.fail(404, "no such shell")
            try:
                if path == "/ssm/in":
                    data = body.get("data")
                    if not isinstance(data, str) or len(data) > 16384:
                        return self.fail(400, "data must be a string")
                    sh.send_input(data.encode())
                elif path == "/ssm/size":
                    sh.resize(max(20, min(int(body.get("cols")), 500)), max(5, min(int(body.get("rows")), 200)))
                elif path == "/ssm/stop":
                    sh.close()
                else:
                    return self.fail(404, "unknown path")
            except (TypeError, ValueError):
                return self.fail(400, "bad cols / rows")
            except OSError as e:
                sh.close()
                return self.fail(502, f"SSM data channel: {e}")
            return self.reply(200, {"ok": True})

        def do_POST(self):
            if not self.guard():
                return
            path = urlsplit(self.path).path
            if path not in ("/call", "/write", "/tail", "/assume", "/ssm/start", "/ssm/in", "/ssm/size", "/ssm/stop"):
                return self.fail(404, "unknown path")
            body = self.body()
            if body is None:
                return
            if path == "/tail":
                return self.tail(body)
            if path == "/assume":
                try:
                    return self.reply(200, aws.assume(str(body.get("account", "")), str(body.get("via") or "")).public())
                except Exception as e:  # noqa: BLE001
                    return self.aws_error(e)
            if path.startswith("/ssm/"):
                return self.ssm(path, body)
            service, op = str(body.get("service", "")), str(body.get("op", ""))
            region = str(body.get("region") or aws.region)
            params = body.get("params") or {}
            if not (NAME.match(service) and NAME.match(op)) or not REGION.match(region) or not isinstance(params, dict):
                return self.fail(400, "bad service, operation, region or params")
            try:
                max_items = max(1, min(int(body.get("maxItems") or aws.args.max_items), 20000))
            except (TypeError, ValueError):
                max_items = aws.args.max_items
            account = str(body.get("account") or "")
            try:
                ttl = max(0, min(int(body.get("cache") or 0), CACHE_MAX_TTL))
            except (TypeError, ValueError):
                ttl = 0
            try:
                if path == "/call":
                    return self.reply(200, aws.read(service, op, region, params, max_items, account, ttl, body.get("fresh") is True))
                try:
                    return self.reply(200, aws.call(service, op, region, params, max_items, write=True, account=account,
                                                    confirm=str(body.get("confirm") or "")))
                finally:
                    aws.forget()
            except (PermissionError, ValueError, ClientError, BotoCoreError, TypeError) as e:
                return self.aws_error(e)
            except Exception as e:  # noqa: BLE001 - an unreadable answer (endpoint error page…) must still get a reply
                return self.fail(502, f"{type(e).__name__}: {str(e)[:300]}")

        def do_PUT(self):
            self.fail(405, "method not allowed")

        do_PATCH = do_DELETE = do_PUT

    return Handler


def main():
    # A Windows console or pipe may use a code page without ✓, ✗ or —: never crash on a character
    sys.stdout.reconfigure(line_buffering=True, errors="replace")
    sys.stderr.reconfigure(errors="replace")
    args = parse_args()
    if args.exit_on_stdin_eof:  # the app holds our stdin: when it quits or crashes, so do we
        def watch():
            try:
                while sys.stdin.buffer.read(4096):
                    pass
            except (OSError, ValueError):
                pass
            os._exit(0)
        threading.Thread(target=watch, daemon=True).start()
    try:
        aws = Aws(args)
    except BotoCoreError as e:  # unknown profile…
        sys.exit(str(e))
    aws.check()
    if not any(a.ok for a in aws.accounts.values()):
        for a in aws.accounts.values():
            print(f"  {a.key}: {a.error}")
        sys.exit("no usable AWS credentials: give --profile, set AWS_PROFILE, or run `aws sso login` first")
    regions = aws.regions()
    threading.Thread(target=aws.services, daemon=True).start()
    token = secrets.token_urlsafe(24)
    default_origins = set() if args.no_default_origin else {"https://duvoux.net", "https://www.duvoux.net"}
    origins = {*default_origins, *[o.rstrip("/") for o in args.origin]}
    if not origins:
        sys.exit("--no-default-origin: give the page that may use the bridge with --origin (e.g. http://localhost:4321)")
    info = {"version": VERSION, "endpoint": args.endpoint_url or "", "showEnv": args.show_env, "maxItems": args.max_items,
            "write": args.write, "ssm": args.ssm, "delete": args.delete, "all": args.all, "tfstate": len(args.tfstate)}
    cfg = {"token": token, "states": States(aws, args.tfstate), "origins": origins, "info": info, "regions": regions, "environment": env_path(args.environment, "aws-explorer"),
        "background": env_path(args.background, "aws-explorer", "background", BG_TYPES),
           "hosts": {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}}
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(cfg, aws))
    except OSError as e:
        sys.exit(f"port {args.port}: {e} (choose another one with --port)")
    server.daemon_threads = True
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    mode = " + ".join(m for m, on in (("READ-WRITE", args.write), ("DELETE", args.delete), ("SSM shell + Run Command", args.ssm))
                      if on) or "read-only"
    print(f"aws-bridge {VERSION} — {mode}" + (f" — endpoint {args.endpoint_url}" if args.endpoint_url else ""))
    for a in aws.accounts.values():
        print(f"  {'✓' if a.ok else '✗'} {a.key:<24} {a.account or '-':<12} {a.arn or a.error[:120]}")
    if args.assume_role:
        print(f"  --assume-role {args.assume_role}: other accounts of the organization can be opened from the page (read-only)")
    if args.delete:
        print("  --delete: deletions are allowed, each one confirmed in the page by typing the resource's name.")
    if args.write or args.ssm or args.delete:
        print("Every change, command and shell started from the page is printed below.")
    print(f"3D reflections: {cfg['environment']}" if cfg["environment"] else "3D reflections: the page's own image (--environment PATH to serve another)")
    for u in args.tfstate:
        print(f"Terraform state offered to the page (ids, names and routing only): {u}")
    if cfg["background"]:
        print(f"View background: {cfg['background']}")
    links = ([PAGE] if default_origins else []) + [f"{o}/aws" for o in sorted(origins - default_origins)]
    for i, page in enumerate(links):
        print(f"{'Open:' if i == 0 else '  or:'} {page}#bridge=127.0.0.1:{args.port}&token={token}")
    if args.tfstate and default_origins:
        print(f"Terraform states: {PAGE.replace('/aws', '/terraform')}#bridge=127.0.0.1:{args.port}&token={token}")
    print("Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
