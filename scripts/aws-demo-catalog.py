#!/usr/bin/env python3
"""Writes public/aws/demo-catalog.json (site/public/… in the duvoux.net repository): the operation catalog of the /aws demo (#demo).

The demo simulates the bridge in the page; its catalog of operations is the bridge's own (same kinds: read,
write, delete, exec, same denied operations), limited to the services of the fictitious account, with the
required members of each operation's input. Run it again after changing the bridge's rules or boto3."""
import importlib.util
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The duvoux.net repository keeps the site in site/; the public aws-explorer repository is the site itself
SITE = ROOT / "site" if (ROOT / "site").is_dir() else ROOT
spec = importlib.util.spec_from_file_location("bridge", SITE / "public/aws/aws-bridge.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
import botocore.session  # noqa: E402

SERVICES = ["acm", "autoscaling", "cloudformation", "cloudfront", "cloudtrail", "cloudwatch", "dynamodb", "ec2", "ecr",
            "ecs", "elbv2", "events", "iam", "kms", "lambda", "logs", "network-firewall", "organizations", "rds", "route53", "s3",
            "secretsmanager", "sns", "sqs", "ssm", "sts"]


def shape(s, depth):
    d = {"type": s.type_name}
    if getattr(s, "enum", None):
        d["enum"] = list(s.enum)
    if s.type_name == "structure" and depth < 2:
        d["members"] = {k: shape(v, depth + 1) for k, v in s.members.items() if k in s.required_members}
        d["required"] = list(s.required_members)
    elif s.type_name == "list" and depth < 2:
        d["member"] = shape(s.member, depth + 1)
    return d


def main():
    s = botocore.session.get_session()
    out = []
    for name in SERVICES:
        m = s.get_service_model(name)
        ops = []
        for op in m.operation_names:
            k = bridge.op_kind(name, op)
            if k == "denied":
                continue
            om = m.operation_model(op)
            doc = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", om.documentation or "")).strip()
            doc = doc.split(". ")[0][:200]
            ops.append({"name": op, "required": list(om.input_shape.required_members) if om.input_shape else [], "kind": k,
                        "billed": bridge.billed(name, op), "input": shape(om.input_shape, 0) if om.input_shape else None,
                        "doc": doc})
        md = m.metadata
        out.append({"name": name, "full": md.get("serviceFullName", name), "global": bool(md.get("globalEndpoint")),
                    "protocol": md.get("protocol", ""), "ops": ops, "all": len(m.operation_names)})
    p = SITE / "public/aws/demo-catalog.json"
    p.write_text(json.dumps({"services": out}, separators=(",", ":")))
    print(f"{p.relative_to(ROOT)}: {len(out)} services, {sum(len(x['ops']) for x in out)} operations, {p.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()
