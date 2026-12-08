"""Pack exact Glue migration grants into role-owned IAM managed policies."""
from __future__ import annotations

import copy
import hashlib
import json
import time
from dataclasses import dataclass

from botocore.exceptions import ClientError


_POLICY_SIZE_LIMIT = 6144


def policy_path(role_id: str) -> str:
    return f"/SMUSGlueMigration/{role_id}/"


def _resources(statement: dict) -> list[str]:
    if statement["Action"] == "kms:Decrypt":
        return statement["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"]
    resource = statement["Resource"]
    if isinstance(resource, str):
        resource = statement["Resource"] = [resource]
    return resource


def _groups(statements: list[dict]) -> dict[str, set[str]]:
    groups = {}
    for statement in copy.deepcopy(statements):
        resources = _resources(statement)
        values = set(resources)
        resources.clear()
        groups.setdefault(json.dumps(statement, sort_keys=True), set()).update(values)
    return groups


def _document(groups: dict[str, set[str]]) -> str:
    statements = []
    for template, resources in groups.items():
        if resources:
            statement = json.loads(template)
            _resources(statement).extend(sorted(resources))
            statements.append(statement)
    return json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))


@dataclass(frozen=True)
class Update:
    arn: str
    document: str
    actions: set[str]


class Policies:
    def __init__(self, iam, role_arn: str):
        self.iam = iam
        self.role_name = role_arn.rsplit("/", 1)[-1]
        role = iam.get_role(RoleName=self.role_name)["Role"]
        if role["Arn"] != role_arn:
            raise ValueError(f"Project role does not match {role_arn}")
        self.role_id = role["RoleId"]
        self.path = policy_path(self.role_id)
        self.prefix = role_arn.split(":role/", 1)[0] + ":policy" + self.path
        self.description = f"Glue migration grants for IAM role {self.role_id}"
        self.attached = {item["PolicyArn"]
                         for page in iam.get_paginator("list_attached_role_policies").paginate(
                             RoleName=self.role_name)
                         for item in page["AttachedPolicies"]}
        self.shards = {}
        self.defaults = {}
        for arn in sorted(self.attached):
            if arn.startswith(self.prefix):
                version, document = self._read(arn, 1)
                self.defaults[arn] = version
                self.shards[arn] = _groups(document["Statement"])

    def _read(self, arn: str, attachment_count: int) -> tuple[str, dict]:
        policy = self.iam.get_policy(PolicyArn=arn)["Policy"]
        if (policy.get("Description") not in (
                self.description, f"Glue migration log grants for IAM role {self.role_id}")
                or policy["AttachmentCount"] != attachment_count
                or policy.get("PermissionsBoundaryUsageCount", 0)):
            raise ValueError(f"Conflicting IAM policy ownership for {arn}")
        version = policy["DefaultVersionId"]
        document = self.iam.get_policy_version(
            PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
        return version, document

    def _versions(self, arn: str, candidate: str | None = None) -> list[dict]:
        expected = self.defaults[arn]
        for delay in (0, 0.5, 1, 2, 4):
            if delay:
                time.sleep(delay)
            versions = [v for page in self.iam.get_paginator("list_policy_versions").paginate(PolicyArn=arn)
                        for v in page["Versions"]]
            if candidate and not any(v["VersionId"] == candidate for v in versions):
                continue
            if [v["VersionId"] for v in versions if v["IsDefaultVersion"]] == [expected]:
                return versions
        raise ValueError(f"Could not verify the default version of {arn}; retry the migration")

    def plan(self, statements: list[dict]) -> list[Update]:
        pending = _groups(statements)
        for groups in self.shards.values():
            for key, resources in pending.items():
                resources.difference_update(groups.get(key, ()))
        pending = {key: resources for key, resources in pending.items() if resources}
        if not pending:
            return []

        batches = [pending]
        if len(_document(pending)) > _POLICY_SIZE_LIMIT:
            # Preserve support for log grants that fit on their own.
            roles = {key: resources for key, resources in pending.items()
                     if json.loads(key)["Action"] == "iam:PassRole"}
            batches = [{key: resources for key, resources in pending.items() if key not in roles}, roles]
        updates = [self._plan(batch) for batch in batches if batch]
        new_policies = sum(update.arn not in self.attached for update in updates)
        if new_policies:
            quota = self.iam.get_account_summary()["SummaryMap"]["AttachedPoliciesPerRoleQuota"]
            if len(self.attached) + new_policies > quota:
                raise ValueError(f"No managed policy attachment slots remain on {self.role_name} "
                                 f"({len(self.attached)}/{quota} used, {new_policies} needed)")
        return updates

    def _plan(self, pending: dict[str, set[str]]) -> Update:
        actions = {json.loads(key)["Action"] for key in pending}
        for arn, groups in self.shards.items():
            merged = {**groups, **{key: groups.get(key, set()) | values
                                   for key, values in pending.items()}}
            document = _document(merged)
            if len(document) <= _POLICY_SIZE_LIMIT:
                return Update(arn, document, actions)
        document = _document(pending)
        if len(document) > _POLICY_SIZE_LIMIT:
            raise ValueError(f"Glue migration grants exceed the managed policy size limit for {self.role_name}")
        digest = hashlib.sha256(document.encode()).hexdigest()[:20]
        return Update(f"{self.prefix}SMUSGlueJobAccess-{self.role_id}-{digest}", document, actions)

    def apply(self, updates: list[Update]) -> None:
        for update in updates:
            self._apply(update)

    def _apply(self, update: Update) -> None:
        arn, document = update.arn, update.document
        if arn in self.shards:
            versions = self._versions(arn)
            if len(versions) >= 5:
                oldest = min((v for v in versions if not v["IsDefaultVersion"]), key=lambda v: v["CreateDate"])
                self.iam.delete_policy_version(PolicyArn=arn, VersionId=oldest["VersionId"])
            version = self.iam.create_policy_version(
                PolicyArn=arn, PolicyDocument=document, SetAsDefault=False)["PolicyVersion"]["VersionId"]
            self._versions(arn, candidate=version)
            # IAM rejects deletion of the actual default even when a version list is stale.
            for number in range(int(self.defaults[arn][1:]) + 1, int(version[1:])):
                try:
                    self.iam.delete_policy_version(PolicyArn=arn, VersionId=f"v{number}")
                except ClientError as error:
                    code = error.response["Error"]["Code"]
                    if code == "NoSuchEntity":
                        continue
                    if code == "DeleteConflict":
                        raise ValueError(f"The default version of {arn} changed; retry the migration") from error
                    raise
            self.iam.set_default_policy_version(PolicyArn=arn, VersionId=version)
        else:
            try:
                version, existing = self._read(arn, 0)
            except ClientError as error:
                if error.response["Error"]["Code"] != "NoSuchEntity":
                    raise
                policy = self.iam.create_policy(PolicyName=arn.rsplit("/", 1)[-1], Path=self.path,
                                                Description=self.description, PolicyDocument=document)["Policy"]
                version = policy["DefaultVersionId"]
            else:
                if existing != json.loads(document):
                    raise ValueError(f"Conflicting IAM policy document for {arn}")
            self.iam.attach_role_policy(RoleName=self.role_name, PolicyArn=arn)
            self.attached.add(arn)
        # Bulk apply reuses the successful write without waiting for IAM reads to catch up.
        self.defaults[arn] = version
        self.shards[arn] = _groups(json.loads(document)["Statement"])
