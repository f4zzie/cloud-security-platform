"""AWS policy evaluation for a single request.

Implements the documented enforcement logic (IAM User Guide, "How AWS enforcement
code logic evaluates requests" and "Cross-account policy evaluation logic") over
three-valued logic. Order of precedence:

1. an applicable explicit deny in any policy wins;
2. RCPs (resource's account) and SCPs (principal's account) must allow at every level;
3. same account: a resource policy naming a user or session, or ``*``, grants on its own;
   naming a role grants subject to the boundary and session policy; otherwise the
   identity policy, boundary and session policy must all allow. Role trust policies
   and KMS key policies must additionally allow the principal or its account;
4. cross account: the principal's side and the resource policy must both allow.

If any deciding input is unknown the outcome is CONDITIONAL and lists what must hold.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from analyzers.iam.conditions import ConditionResult, evaluate_block, substitute
from analyzers.iam.context import Context
from analyzers.iam.patterns import escape_wildcards, resource_match
from analyzers.iam.policy import Policy, PrincipalSpec, Statement
from analyzers.iam.tri import Tri, all3, any3

PrincipalKind = Literal["user", "role", "root", "service", "federated", "anonymous"]
# None stands for a policy that exists or may exist but could not be read.
PolicySet = Sequence[Policy | None]


class OrgLevels(tuple[PolicySet, ...]):
    """The organisation policies of one account, level by level.

    Most of them, such as AWS's FullAWSAccess, answer the same for every resource. Such an answer is
    worked out once per action.
    """

    _fixed: dict[str, tuple[Tri, tuple[Match, ...]] | None]

    def __new__(cls, levels: Iterable[PolicySet]) -> OrgLevels:
        made = super().__new__(cls, levels)
        made._fixed = {}
        return made

    def fixed(self, action: str, layer: str) -> tuple[Tri, tuple[Match, ...]] | None:
        """Result and matching statements if they depend on nothing but the action, else None."""
        if action not in self._fixed:
            self._fixed[action] = self._work_out(action, layer)
        return self._fixed[action]

    def _work_out(self, action: str, layer: str) -> tuple[Tri, tuple[Match, ...]] | None:
        result, matches = Tri.TRUE, list[Match]()
        for level in self:
            found: list[Match] = []
            for policy in level:
                if policy is None:
                    return None
                for statement in policy.naming(action):
                    if statement.resources != ("*",) or statement.condition:
                        return None
                    found.append(_certain_match(policy, layer, statement, ""))
            result = result & _allows(found)
            matches.extend(found)
        return result, tuple(matches)


class Outcome(Enum):
    ALLOW = "allow"
    CONDITIONAL = "conditional"
    EXPLICIT_DENY = "explicit_deny"
    IMPLICIT_DENY = "implicit_deny"


@dataclass(frozen=True)
class Principal:
    """Who makes the request, with every policy that limits or grants on their side."""

    kind: PrincipalKind
    id: str  # ARN, service name, provider ARN, or "*" for anonymous
    account_id: str | None = None
    identity_policies: PolicySet = ()
    boundary: Policy | None = None
    has_boundary: bool | None = False  # None: not known
    session_policies: PolicySet = ()
    session_arn: str | None = None  # a specific role or federated-user session
    scp_levels: Sequence[PolicySet] | None = ()  # None: could not be read
    service_linked: bool = False
    context: Context = field(default_factory=Context)


@dataclass(frozen=True)
class Request:
    principal: Principal
    action: str
    resource: str
    resource_account: str | None = None
    resource_policy: Policy | None = None
    resource_policy_unknown: bool = False
    rcp_levels: Sequence[PolicySet] | None = ()
    context: Context = field(default_factory=Context)


@dataclass(frozen=True)
class Match:
    """A statement that applies, or may apply, to the request."""

    layer: str
    policy: str
    policy_arn: str | None
    sid: str
    statement: int
    effect: str
    result: Tri
    grant: str = ""  # how a resource policy names the principal
    conditions: tuple[ConditionResult, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def source(self) -> str:
        """The policy as a reader would call it, e.g. "identity policy DeveloperAccess"."""
        return (
            self.policy
            if " policy of " in self.policy
            else f"{self.layer.replace('_', ' ')} policy {self.policy}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "policy": self.policy,
            "policy_arn": self.policy_arn,
            "statement": self.sid,
            "statement_index": self.statement,
            "effect": self.effect,
            "result": self.result.name.lower(),
            "grant": self.grant,
            "conditions": [
                {"text": c.describe(), "result": c.result.name.lower(), "note": c.note}
                for c in self.conditions
            ],
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class Layer:
    name: str
    result: Tri
    note: str = ""


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    allowed: Tri
    layers: tuple[Layer, ...]
    matches: tuple[Match, ...]
    requirements: tuple[str, ...] = ()  # what must hold for a conditional result
    reason: str = ""

    @property
    def possible(self) -> bool:
        return self.allowed is not Tri.FALSE

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "reason": self.reason,
            "layers": [
                {"name": la.name, "result": la.result.name.lower(), "note": la.note} for la in self.layers
            ],
            "statements": [m.to_dict() for m in self.matches],
            "requirements": list(self.requirements),
        }


def _account_of(principal: str) -> str | None:
    """The account a ``Principal.AWS`` entry delegates to, if it names a whole account."""
    if principal.isdigit() and len(principal) == 12:
        return principal
    parts = principal.split(":", 5)
    if len(parts) == 6 and parts[2] == "iam" and parts[5] == "root":
        return parts[4]
    return None


def principal_grant(spec: PrincipalSpec, principal: Principal) -> str | None:
    """How a Principal element names this caller, most specific first; None if it does not."""
    if principal.kind == "service":
        return "service" if principal.id in spec.service or spec.everyone else None
    if principal.kind == "federated":
        return "federated" if principal.id in spec.federated or spec.everyone else None
    if principal.kind == "anonymous":
        return "everyone" if spec.everyone else None
    if principal.session_arn and principal.session_arn in spec.aws:
        return "session"
    if principal.id in spec.aws:
        return principal.kind
    if spec.everyone:
        return "everyone"
    if principal.account_id and any(_account_of(a) == principal.account_id for a in spec.aws):
        return "account"
    return None


def _principal_applies(statement: Statement, principal: Principal) -> tuple[Tri, str, tuple[str, ...]]:
    if statement.principal is not None:
        grant = principal_grant(statement.principal, principal)
        return Tri.of(grant is not None), grant or "", ()
    if statement.not_principal is None:
        return Tri.FALSE, "", ("resource policy statement has no Principal",)
    if statement.effect == "Allow":
        return Tri.UNKNOWN, "everyone", ("NotPrincipal with Allow is not supported by AWS",)
    if principal.has_boundary:
        return Tri.TRUE, "", ("NotPrincipal with Deny always denies principals that have a boundary",)
    named = principal_grant(statement.not_principal, principal)
    if named is None:
        return Tri.TRUE, "", ()
    if named in ("user", "role", "session") and not any(
        _account_of(a) == principal.account_id for a in statement.not_principal.aws
    ):
        return Tri.UNKNOWN, "", ("NotPrincipal names the caller but not its account, so AWS may still deny",)
    return Tri.FALSE, "", ()


def _resource_applies(
    statement: Statement, resource: str, context: Context, variables: bool
) -> tuple[Tri, list[str]]:
    patterns = statement.resources if statement.resources is not None else statement.not_resources
    if patterns is None:  # trust policies have no Resource element
        return Tri.TRUE, []
    results: list[Tri] = []
    notes: list[str] = []
    if not any("${" in pattern for pattern in patterns):
        named = any(resource_match(pattern, resource) for pattern in patterns)
        return Tri.of(named is (statement.resources is not None)), []
    for pattern in patterns:
        sub = substitute(pattern, context, variables, escape_wildcards)
        if sub.text is not None:
            results.append(Tri.of(resource_match(sub.text, resource)))
        elif sub.state is Tri.UNKNOWN and resource_match(_loosen(pattern), resource):
            results.append(Tri.UNKNOWN)
            notes.append(f"policy variable {', '.join(sub.missing)} is not known")
        else:
            # A variable with no value matches nothing.
            results.append(Tri.FALSE)
    hit = any3(results)
    return (hit if statement.resources is not None else ~hit), notes


def _loosen(pattern: str) -> str:
    """Replace every variable by ``*`` to test whether any value could match."""
    out, rest = "", pattern
    while "${" in rest:
        head, _, tail = rest.partition("${")
        _, _, rest = tail.partition("}")
        out += head + "*"
    return out + rest


def _certain_match(policy: Policy, layer: str, statement: Statement, grant: str) -> Match:
    """The match of a statement that applies without conditions; one object serves every request."""
    key = (layer, statement.index, grant)
    if key not in policy.certain:
        policy.certain[key] = Match(
            layer,
            policy.name,
            policy.arn,
            statement.label,
            statement.index,
            statement.effect,
            Tri.TRUE,
            grant,
        )
    found: Match = policy.certain[key]
    return found


def match_policy(
    policy: Policy, layer: str, request: Request, context: Context, resource_based: bool
) -> list[Match]:
    """Statements of ``policy`` that apply (TRUE) or may apply (UNKNOWN)."""
    matches: list[Match] = []
    for statement in policy.naming(request.action):
        grant, notes = "", list[str]()
        applies = Tri.TRUE
        if resource_based:
            applies, grant, principal_notes = _principal_applies(statement, request.principal)
            notes.extend(principal_notes)
        if applies is Tri.FALSE:
            continue
        on_resource, resource_notes = _resource_applies(
            statement, request.resource, context, policy.variables
        )
        if on_resource is Tri.FALSE:
            continue
        notes.extend(resource_notes)
        if applies is Tri.TRUE and on_resource is Tri.TRUE and not statement.condition and not notes:
            matches.append(_certain_match(policy, layer, statement, grant))
            continue
        conditions = evaluate_block(statement.condition, context, policy.variables)
        result = applies & on_resource & all3(c.result for c in conditions)
        if result is Tri.FALSE:
            continue
        matches.append(
            Match(
                layer=layer,
                policy=policy.name,
                policy_arn=policy.arn,
                sid=statement.label,
                statement=statement.index,
                effect=statement.effect,
                result=result,
                grant=grant,
                conditions=tuple(conditions),
                notes=tuple(notes),
            )
        )
    return matches


def _allows(matches: Iterable[Match]) -> Tri:
    return any3(m.result for m in matches if m.effect == "Allow")


class _Collector:
    """Accumulates matches and unreadable inputs while the layers are evaluated."""

    def __init__(self, request: Request, context: Context) -> None:
        self.request = request
        self.context = context
        self.matches: list[Match] = []
        self.unreadable: list[str] = []

    def policies(
        self, policies: PolicySet, layer: str, resource_based: bool = False
    ) -> tuple[Tri, list[Match]]:
        found: list[Match] = []
        allow = Tri.FALSE
        for policy in policies:
            if policy is None:
                self.unreadable.append(f"a policy in the {layer} layer could not be read")
                allow = allow | Tri.UNKNOWN
                continue
            found.extend(match_policy(policy, layer, self.request, self.context, resource_based))
        self.matches.extend(found)
        return allow | _allows(found), found

    def levels(self, levels: Sequence[PolicySet] | None, layer: str) -> Tri:
        """Organisation policies must allow at every level of the hierarchy."""
        if levels is None:
            self.unreadable.append(f"{layer.replace('_', ' ')} policies could not be read")
            return Tri.UNKNOWN
        if isinstance(levels, OrgLevels) and (fixed := levels.fixed(self.request.action, layer)):
            self.matches.extend(fixed[1])
            return fixed[0]
        return all3(self.policies(level, layer)[0] for level in levels)


# Service prefixes RCPs apply to (AWS Organizations User Guide, "List of AWS services that
# support RCPs", read 2026-12-23).
RCP_SERVICES = frozenset(
    """
    acm-pca agent-registry amplify aoss app-integrations appconfig appflow application-autoscaling
    appstream auditmanager autoscaling autoscaling-plans backup bedrock-agentcore budgets cleanrooms
    clouddirectory cloudfront cloudsearch cloudtrail-data cloudwatch codeartifact codebuild codecommit
    codepipeline cognito-identity cognito-idp comprehend comprehendmedical compute-optimizer
    cost-optimization-hub dax devops-guru dsql dynamodb ebs ecr ecr-public elasticfilesystem events firehose
    fis fms gamelift grafana health inspector-scan internetmonitor kendra kinesisvideo kms logs macie2
    managedblockchain memorydb networkmonitor notifications opensearch pca-connector-ad personalize
    polly pricing refactor-spaces resiliencehub resource-groups rolesanywhere rum s3 schemas
    secretsmanager securitylake servicediscovery signer signin sns sqs ssm-incidents sts support swf
    textract timestream-influxdb transcribe transfer translate wafv2 workspaces xray
    """.split()
)


def _rcp_applies(request: Request) -> bool:
    service = request.action.partition(":")[0].lower()
    return (
        service in RCP_SERVICES
        and request.action.lower() != "kms:retiregrant"
        and not request.principal.service_linked
    )


def _needs_resource_policy(request: Request) -> bool:
    """Trust policies and KMS key policies must themselves allow the caller."""
    service, _, operation = request.action.lower().partition(":")
    if service == "kms":
        return ":key/" in request.resource
    return service == "sts" and operation.startswith("assumerole")


def evaluate(request: Request) -> Decision:
    principal = request.principal
    context = principal.context.merged(request.context)
    collect = _Collector(request, context)
    layers: list[Layer] = []

    def layer(name: str, result: Tri, note: str = "") -> Tri:
        layers.append(Layer(name, result, note))
        return result

    # Resource side
    resource_matches: list[Match] = []
    policy_known = Tri.UNKNOWN if request.resource_policy_unknown else Tri.FALSE
    if request.resource_policy is not None:
        _, resource_matches = collect.policies([request.resource_policy], "resource", resource_based=True)
    if request.resource_policy_unknown:
        collect.unreadable.append("the resource policy could not be read")

    def granted(*kinds: str) -> Tri:
        return policy_known | _allows(m for m in resource_matches if m.grant in kinds)

    rcp = Tri.TRUE
    if _rcp_applies(request):
        rcp = collect.levels(request.rcp_levels, "resource_control")
        layer("resource_control", rcp)

    # Principal side
    is_aws = principal.kind in ("user", "role", "root")
    scp = identity = boundary = session = Tri.TRUE
    if is_aws:
        if not principal.service_linked:
            scp = layer("service_control", collect.levels(principal.scp_levels, "service_control"))
        if principal.kind == "root":
            identity = layer("identity", Tri.TRUE, "the account root user has full access to its own account")
        else:
            identity = layer("identity", collect.policies(principal.identity_policies, "identity")[0])
        if principal.has_boundary is None or (principal.has_boundary and principal.boundary is None):
            collect.unreadable.append("the permissions boundary could not be read")
            boundary = layer("boundary", Tri.UNKNOWN, "permissions boundary not readable")
        elif principal.boundary is not None:
            boundary = layer("boundary", collect.policies([principal.boundary], "boundary")[0])
        if principal.session_policies:
            session = layer("session", collect.policies(principal.session_policies, "session")[0])

    same_account = (
        is_aws and principal.account_id is not None and principal.account_id == request.resource_account
    )
    needs_policy = _needs_resource_policy(request)

    if not is_aws:
        allowed = rcp & granted("service", "federated", "everyone")
        layer("resource", granted("service", "federated", "everyone"))
    elif same_account:
        direct = granted("user", "session", "everyone", "root")
        as_role = granted("role")
        any_grant = granted("user", "session", "everyone", "root", "role", "account")
        note = ""
        if needs_policy:
            note = "this resource type requires its own policy to allow the caller"
        if request.resource_policy is not None or request.resource_policy_unknown or needs_policy:
            layer("resource", any_grant, note)
        through_identity = identity & boundary & session & (any_grant if needs_policy else Tri.TRUE)
        allowed = scp & rcp & (direct | (as_role & boundary & session) | through_identity)
    else:
        any_grant = granted("user", "session", "everyone", "root", "role", "account")
        layer("resource", any_grant, "cross-account access also needs the resource policy to allow it")
        allowed = scp & rcp & identity & boundary & session & any_grant

    denied = any3(m.result for m in collect.matches if m.effect == "Deny")
    if collect.unreadable:
        denied = denied | Tri.UNKNOWN  # a policy nobody could read may contain a deny
    allowed = allowed & ~denied

    if allowed is Tri.TRUE:
        outcome, reason = Outcome.ALLOW, "allowed by every applicable policy layer"
    elif allowed is Tri.UNKNOWN:
        outcome, reason = Outcome.CONDITIONAL, "allowed only if the listed requirements hold"
    elif denied is Tri.TRUE:
        blocker = next(m for m in collect.matches if m.effect == "Deny" and m.result is Tri.TRUE)
        outcome = Outcome.EXPLICIT_DENY
        reason = f"explicit deny in {blocker.layer} policy {blocker.policy!r} ({blocker.sid})"
    else:
        outcome = Outcome.IMPLICIT_DENY
        missing = [la.name for la in layers if la.result is Tri.FALSE]
        reason = f"no applicable allow in: {', '.join(missing) or 'any policy'}"
    requirements = _requirements(collect, layers) if outcome is Outcome.CONDITIONAL else ()
    return Decision(outcome, allowed, tuple(layers), tuple(collect.matches), requirements, reason)


def _requirements(collect: _Collector, layers: Sequence[Layer]) -> tuple[str, ...]:
    open_layers = {la.name for la in layers if la.result is Tri.UNKNOWN}
    out: list[str] = []
    for match in collect.matches:
        if match.result is not Tri.UNKNOWN or (match.effect == "Allow" and match.layer not in open_layers):
            continue
        verb = "must hold" if match.effect == "Allow" else "must not hold"
        unknown = [c for c in match.conditions if c.result is Tri.UNKNOWN]
        out.extend(f"{c.describe()} {verb} ({match.source})" for c in unknown)
        out.extend(f"{note} ({match.source})" for note in match.notes)
    out.extend(f"{text}; it must not block this request" for text in collect.unreadable)
    return tuple(dict.fromkeys(out))
