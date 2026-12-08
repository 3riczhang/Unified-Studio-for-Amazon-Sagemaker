"""Build the project's permission to pass a job role to Glue."""
from __future__ import annotations

import re

from . import discover


def plan(iam, datazone, domain_id: str, project_id: str, job_role: str) -> dict:
    project_role = discover.resolve_project_role(datazone, domain_id, project_id)
    if not project_role:
        raise LookupError(f"No project execution role found for project {project_id}")
    if not job_role.startswith("arn:"):
        job_role = iam.get_role(RoleName=job_role.rsplit("/", 1)[-1])["Role"]["Arn"]
    prefix = project_role.split(":role/", 1)[0] + ":role/"
    if (not job_role.startswith(prefix)
            or not re.fullmatch(r"[A-Za-z0-9+=,.@_/-]+", job_role[len(prefix):])):
        raise ValueError("Job role must be an exact IAM role ARN in the project's account")

    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "iam:PassRole", "Resource": job_role,
            "Condition": {"StringEquals": {"iam:PassedToService": "glue.amazonaws.com"}},
        }],
    }
    return {
        "projectRoleArn": project_role, "roleName": project_role.rsplit("/", 1)[-1],
        "policyDocument": document,
    }
