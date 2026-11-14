> **Provenance:** This is a de-branded adaptation (text only; tables flattened) of the source Security Architecture Document (SAD v0.1, 2026-09-28); the source .docx is kept outside the repository and remains authoritative for content. Organisation names were replaced with neutral terms or, in one place (the common agent client in section 11), dropped where the qualifier was redundant. Mapping: the organisation → "the organisation"; its platform organisation → "the platform team" where the text names the accountable party, and "the platform" (or "platform" as a modifier) where it names the system; a separately named operating party, distinct from Security and from the platform team, whose acronym the source does not expand → "runtime operations". Sections and section numbering follow the source.

# Federated Agentic AI Platform Security Architecture Document

High Level Target Design for Governed Enterprise Agents

Document type

Security Architecture Document

Status

Proposed target design for architecture review

Version

0.1

Date

28 September 2026

Document owner

Runtime operations and the platform team

Audience

Architecture, Security, Risk, Legal, DPO, Data and AI, platform and domain teams

This document defines a federated agentic AI platform in which domains own agent products and outcomes while the platform provides common execution, identity, policy, gateway and evidence controls. The design keeps developer interaction local, moves privileged execution into centrally governed ephemeral sandboxes, and makes model, tool, data and action access traceable and policy-bound.

Technology names describe target choices, not completed procurement or production approval. Preview capabilities, regulatory mappings, licences and operational readiness require validation through the organisation's normal architecture and assurance processes.

## Document Purpose and Decision

The document is intended to support an architecture decision on how the organisation should build, operate and govern enterprise agents. It consolidates the platform topology, security boundaries, ownership model, policy toolchain, developer-channel strategy and assurance evidence expected before agents can operate in production.

### Decision Requested

Approve the target direction with the following architectural commitments:

Domain and value-stream teams own each agent as a product, including purpose, outcome, acceptance criteria, lifecycle and operational response.

All production agent invocations use registered platform ingress. Agents do not call model providers, production tools, arbitrary MCP servers, databases or action APIs directly.

Production execution runs in registered central sandboxes with short-lived identities, constrained network routes and enforceable resource limits.

Policy is defined centrally as versioned code and control metadata, while evaluation and enforcement are distributed close to gateways, runtimes, data sources and domain APIs.

The organisation supports several IDEs through thin certified plugins and one common agent client rather than implementing independent agents in each IDE.

Every material decision and effect is reconstructable through correlated evidence linking actor, agent, policy, model, data, tool, approval, transaction and outcome.

### Document Map

Section

What the reader will find

1 to 3

Executive summary, scope, architectural principles and the overall target design

4 to 9

Layer-by-layer architecture for ingress, product ownership, platform, tools and data, model supply, and assurance

10 to 12

Policy tooling, developer channels, identity, data and execution controls

13 to 16

Threat controls, evidence, operating model, resilience and failure handling

17 to 19

Implementation roadmap, acceptance criteria, open decisions and authoritative references

## 1 Executive Summary

The recommended architecture is federated in ownership and centralised in control contracts. Domains decide what their agents do and remain accountable for business outcomes. The platform team operates the paved road that provides identity, registry, sandbox execution, gateways, policy distribution and telemetry. System and information owners remain authoritative for data and action permissions. Security, Risk, Legal and DPO define criteria and perform independent challenge.

The control is logically mandatory but physically distributed. Model calls, tool calls, retrieval and write operations pass through controlled gateways or domain APIs. Policy decisions are evaluated at each relevant transition. This avoids a single synchronous governance service becoming a bottleneck or single point of failure while still preventing bypass.

### Key Architectural Outcomes

Outcome

Target state

Developer choice

Several certified IDE integrations with a common client and identical platform contract

Execution isolation

Ephemeral sandbox per task or bounded session with CPU, memory, time, token and egress limits

Traffic control

Only approved gateways and domain APIs possess provider connectivity, tool credentials and production routes

Policy

Versioned, tested and signed policy bundles with contextual decisions and explicit obligations

Data protection

Source ACLs preserved; minimum context retrieved; classifications and retention remain authoritative

Human accountability

Approval is bound to exact operation, parameters, expiry, agent version and policy decision

Evidence

One correlation chain from request through model/tool activity to resulting business state

Resilience

Distributed data planes with cached verified policy and explicit fail-closed or read-only degradation

## 2 Scope Assumptions and Boundaries

### In Scope

Internally developed or configured enterprise agents used by employees, developers, services, events or schedules.

Agent ingress, registry, runtime, model gateway, MCP and tool gateway, knowledge access, approvals, audit and cost attribution.

Developer channels including JetBrains IDEs, VS Code, Visual Studio where justified, CLI, Teams, internal applications and service APIs.

Production and pre-production controls for agent code, prompts, configuration, evaluation evidence and dependencies.

Use of managed models and approved private open-weight inference through a common model-supply layer.

### Outside the Mandatory Agent Path

Ordinary user-interface and non-AI application traffic.

Local formatting, compilation, static analysis and other deterministic developer tooling.

Reviewing or applying a returned patch after the agent execution has completed.

Existing APIs called by non-agent applications under their established security architecture.

### Platform Assumptions

Azure DevOps is the authoritative code and policy version-control platform.

The platform team provides the internal developer platform and production paved road.

ARO and Azure Container Apps are candidate execution environments delivered through the platform.

APIM, Entra ID, Key Vault, ServiceNow, Purview, Splunk and Dynatrace are available or plausible enterprise integration points.

No public provider endpoint, personal API key or arbitrary MCP server is accepted as a production architecture pattern.

## 3 Architecture Principles

Principle

Meaning

Federated product ownership

Domains own purpose, workflow, business acceptance, lifecycle and outcome.

Mandatory registered ingress

Every production invocation has a known actor, agent, purpose and immutable version.

Intent is not authority

An agent may propose an action but cannot grant itself permissions or approval.

No direct credentials

Credentials and private endpoints belong to controlled gateways and domain APIs.

Minimum necessary context

Retrieval preserves source ACLs and returns only the context required for the task.

Evidence before autonomy

Higher autonomy requires stronger evaluation, monitoring, reversibility and approval evidence.

Immutable release inputs

Code, prompts, configuration, manifests, dependencies and evaluation evidence are versioned together.

Distributed enforcement

Central policies are enforced locally at ingress, runtime, gateways, retrieval and business APIs.

Fail safely

Writes fail closed; any read-only degradation is explicitly designed and tested.

Replaceable supply

Model and provider choice remains behind a governed interface and can change without rebuilding agents.

Overall Federated Agentic AI Platform

Figure 1  Overall high level target architecture and responsibility model

### 3.1 Overall Target Architecture

The architecture separates experience channels, domain-owned agent products, shared platform capabilities, controlled tools and data, and approved model supply. Policy, governance, identity, observability and assurance cut across every layer. Central governance defines contracts and desired state; runtime capacity and enforcement may be distributed by environment, region or platform.

#### Mandatory Traffic Rule

All traffic generated as part of an agent invocation must use the platform for model inference, retrieval, tool calls, approvals, write actions and evidence. Ordinary application traffic does not need to traverse the agent platform. This distinction keeps the control boundary enforceable without turning the platform into a universal enterprise proxy.

#### Anti Bypass Model

Provider and production-system credentials exist only in gateways or system-owned APIs.

Public model, search and arbitrary MCP endpoints are blocked or restricted through DNS, proxy and egress controls.

Private endpoints and receiving APIs admit only platform identities and registered correlation context.

Telemetry reconciles ingress, policy, model, tool, approval, transaction and outcome events.

Direct attempts, unknown agents, missing correlation and unapproved routes create security events.

## 4 Layer 1 Experience Channels and Mandatory Agent Ingress

Layer 1 establishes the mandatory trust boundary. Users and systems can invoke agents from multiple channels, but every channel uses a certified adapter and one registered ingress contract. Channels are not trusted policy sources; they may supply intent and selected context but cannot choose unapproved models, tools, permissions or runtime configuration.

Control point

Required behaviour

Example implementation

Certified adapter

Authenticate actor, capture agent ID and intent, select permitted context, show plan and approvals

Thin IDE extension, Teams adapter, internal app adapter or service SDK

Agent ingress

Validate actor and agent, normalise requests, enrich from registry, create correlation and execution IDs

APIM plus Entra ID and the platform registry

Policy decision

Evaluate role, risk tier, purpose, classification, environment, quota and time window

OPA or equivalent decision service

Execution admission

Issue short-lived identities and immutable policy-bound context

Platform control plane and sandbox scheduler

Onward routes

Re-authorise model, tool, knowledge and write operations independently

Model, MCP, retrieval and audit gateways

### Traffic that must use the platform

Agent invocation and execution.

Model inference and model routing.

Agent retrieval from enterprise knowledge.

MCP and enterprise tool calls.

Agent-initiated read or write operations against enterprise systems.

Agent audit, cost and outcome attribution.

Layer 1 Experience Channels and Mandatory Agent Ingress

Figure 2  Request path, mandatory onward routes and anti bypass controls

## 5 Layer 2 Federated Agent Products and Ownership

Each production agent is treated as a product rather than an informal prompt or script. A named domain owner defines purpose, scope, users, workflow, acceptance criteria, lifecycle and outcomes. Federation gives domains control of business value and domain knowledge, but not permission to replace shared identity, gateway, policy, runtime or evidence controls.

Lifecycle stage

Mandatory outcome

Use case intake

Value hypothesis, affected users, baseline, reversibility and failure impact

Product ownership

Named accountable owner, funding, runbook, incident responsibility and measurable outcome

Risk classification

Autonomy, human impact, data class, residency, customer or employee effect and regulatory relevance

Build and evaluate

Immutable code, prompts, configuration, manifest, dependencies and evaluation dataset

Release and operate

Registered version, control profile, runtime limits, rollback, kill switch and recertification

### Mandatory Product Artifacts

Agent manifest with owner, purpose, users, risk tier and dependencies.

Evaluation suite covering task success, safety, regressions, latency and cost.

Control profile binding models, tools, data classes, autonomy and approvals.

Runbook defining SLOs, incident handling, escalation, rollback, kill switch and retirement.

Layer 2 Federated Agent Products and Ownership

Figure 3  Agent product lifecycle, artifacts and federated responsibilities

## 6 Layer 3 Shared Agent Platform and the Platform Paved Road

The platform provides a centrally operated control plane and supported delivery path. Domain teams release immutable agent packages rather than constructing independent production runtimes. The platform resolves desired state, identity, policy bundles, model and tool bindings, capacity, rollout and rollback. Runtime and gateway data planes may be physically distributed while sharing the same signed contracts.

Capability group

Platform responsibility

Golden path

SDK, templates, pipelines and supported environments from Azure DevOps to production

Control plane

Registry, desired state, deployment, identity, policy and lifecycle management

Execution data plane

Ephemeral sandboxes, constrained egress, gateways, retrieval and tool calls

Evidence plane

Traces, evaluations, cost, audit, incidents and final outcome correlation

### Runtime Isolation Requirements

Approved hardened image, non-root execution and no host access.

Per-task or bounded-session CPU, memory, time, step and token limits.

Default-deny egress with explicit gateway routes.

Short-lived actor, task and agent identities.

No long-lived provider or system credentials in the agent container.

Controlled rollout, rollback, kill switch and emergency restriction.

Layer 3 Shared Agent Platform and the Platform Paved Road

Figure 4  Platform deployment, sandbox execution, shared gateways and operations

## 7 Layer 4 Controlled Tool Data and Action Plane

Agents never receive database access or unrestricted operational credentials. Each requested operation is a proposal containing actor, agent, tool, parameters, purpose, environment and correlation. The platform validates the registered tool contract, evaluates policy and approval, then invokes a system-owned API with a short-lived scoped identity.

Action class

Default control

Read or query

Automatic only when source ACL, purpose and classification permit; minimum result returned

Draft or create

Agent prepares a patch, message, ticket or change; a human remains accountable for submission

Change or write

Explicit approval unless pre-authorised, bounded and reversible; exact parameters are bound

Privileged or irreversible

Prohibited by default or subject to exceptional multi-party approval and enhanced evidence

### System of Record Protection

Domain APIs validate current state and business rules independently of the agent.

Writes use idempotency keys, transaction limits, timeouts and rollback where possible.

MCP catalogues are allowlists; production servers are registered and versioned.

Tool descriptions, schemas and server metadata are controlled content and cannot be supplied by arbitrary endpoints.

The final system state, not the agent response, is the authoritative outcome evidence.

Layer 4 Controlled Tool Data and Action Plane

Figure 5  Per-operation authorisation, domain API execution and evidence

## 8 Layer 5 Approved Model Supply Routing and Cost

The model layer is a governed supply function. Agents request capabilities, quality, latency and cost constraints; the gateway selects only policy-approved models for the purpose, data class, region and entitlement. Provider credentials, private endpoints, retry, quota and cost attribution remain in the gateway.

Catalogue tier

Intended use

Control

Standard

Economical models for most approved work

Broad entitlement, normal quota and automatic routing

Premium

Frontier capability for difficult or high-value tasks

Use-case entitlement, higher quota and explicit showback

Private or restricted

Sensitive, specialised or sovereignty-constrained workloads

Private inference and limited data, region and agent scopes

Denied or unavailable

Unapproved provider, model, region, contract or data use

Fail closed or route only to a policy-equivalent approved model

### Model Hosting Position

The architecture does not assume that the organisation will train a frontier model. Managed model supply should remain the default where contracts, residency and risk allow. Private open-weight inference is an additional catalogue tier for restricted or specialised workloads, not a parallel unmanaged platform. Model quality must be measured by task outcomes rather than parameter count or headline benchmark alone.

### Cost Control

Attribute cost to actor, agent, version, task, cost centre and completed outcome.

Apply request, token, step, concurrency and time budgets.

Use premium models only where measured task success justifies the cost.

Keep provider fallback within equivalent data, residency and contractual policy.

Layer 5 Approved Model Supply Routing and Cost Control

Figure 6  Governed model request, routing, catalogue tiers and evidence

## 9 Cross Cutting Policy Governance and Assurance

Policy, governance and assurance are not a sixth delivery layer. They define and verify the rules that apply across ingress, agent products, the platform, tools and data, and model supply. Governance sets decision rights and risk appetite; policy turns them into enforceable rules; assurance independently tests design and operating effectiveness.

Lifecycle step

Required output

Obligations and appetite

Applicable regulation, enterprise policy, prohibited uses, materiality and autonomy boundaries

Control design

Control objectives, owner, RACI, evidence, testing, approval and escalation thresholds

Policy as code

Versioned Rego or equivalent rules, schemas, tests, signed bundles and deployment bindings

Evidence and oversight

Control dashboards, KRIs, traces, evaluations, incidents, overrides and owner attestations

Assure and improve

Independent challenge, red teaming, audit findings, remediation, restriction or stop decision

### Lines of Responsibility

First line: domain teams own agent risk and outcomes; the platform team owns shared platform controls; system owners authorise data and actions.

Second line: Security, Risk, Legal and DPO set criteria, challenge classifications and approve or reject exceptions.

Third line: Internal Audit independently assures material risks and control effectiveness.

Architecture governs target standards and deviations without replacing risk ownership.

Cross Cutting Policy Governance and Assurance

Figure 7  Governance lifecycle, mandatory artifacts, three lines and assurance guardrails

## 10 Policy Governance and Assurance Tooling

No single product should be expected to provide governance records, executable policy, enforcement and independent evidence. The target toolchain gives each component a clear authority and prevents the governance system of record from becoming a synchronous runtime dependency.

Capability

Preferred tooling

Authority or function

Disposition

Governance record

ServiceNow IRM and AI Risk and Compliance

Agent inventory, ownership, risk assessments, controls, exceptions, findings and remediation

Integrate

Policy source

Azure DevOps Repos

Authoritative policy, manifests, control mappings, schemas and tests

Adopt

Policy change

ADO branch policies and required reviewers

Separation of duties and traceable policy approval

Adopt

Policy test

ADO Pipelines, OPA tests and Conftest

Positive, negative, regression and configuration checks before release

Adopt

Policy decision

OPA and Rego

Contextual allow, require approval or deny decision with obligations

Adopt

Policy distribution

Signed OPA bundles through the platform

Central desired state with local verified evaluation

Build

Gateway enforcement

APIM core policies

Identity, route, rate, quota, model, API and MCP enforcement

Adopt

AI gateway enhancements

APIM AI Gateway tier

Unified model and tool gateway capabilities

Pilot until production status is confirmed

Cloud compliance

Azure Policy

Resource configuration, private networking, identity, logging and regulatory initiatives

Adopt

ARO admission

OPA Gatekeeper or approved equivalent

Signed package, security context, limits and network admission

Evaluate then standardise

Identity

Entra workload identities and managed identities

Secretless short-lived workload access

Adopt

Agent identity

Entra Agent ID

Agent-specific lifecycle, ownership and protection

Pilot until maturity is approved

Data governance

Microsoft Purview

Ownership, classification, sensitivity, lineage and retention metadata

Integrate

Evaluation

Microsoft Foundry evaluations plus domain suites

Task success, quality, safety, regression, latency and cost

Integrate

Red teaming

PyRIT or Foundry AI Red Teaming Agent

Automated adversarial scenarios plus manual testing

Pilot and assure

Supply chain

Cosign, SBOM tooling and ACR

Sign and attest agent packages, images, policies and evidence

Adopt

Evidence transport

OpenTelemetry

Common traces, metrics, logs and correlation contract

Adopt

Operational evidence

Splunk and Dynatrace

Security events, operational telemetry, dashboards and incident investigation

Integrate

### 10.1 Policy Decision Contract

Every enforcement point should use the same logical decision contract even when the transport differs. The input contains actor, agent and version, purpose, risk and autonomy tier, data class, requested resource and operation, target environment, budget and approval evidence. The result contains effect, obligations, policy version, reason codes, required evidence and a unique decision ID.

Decision

Meaning

Typical obligations

ALLOW

The operation may proceed within the returned constraints

Route, quota, redaction, retention and required audit fields

REQUIRE APPROVAL

The operation is paused until exact approval evidence is supplied

Named role, exact parameters, expiry and single-use transaction binding

DENY

The requested effect is prohibited in the current context

Reason code, safe user message and security event where relevant

OPA should normally run close to the enforcement point and consume centrally signed bundles. A single remote OPA cluster for every runtime decision would create avoidable latency and a central point of failure. Decision logs must be redacted before export when policy inputs contain sensitive data.

## 11 Developer Channels and IDE Integration

The organisation should not standardise on a single IDE solely to support agentic AI. The platform should normalise the invocation contract, identity, policy, telemetry, approval semantics and patch provenance. A small set of certified IDE plugins provides native user experience while sharing one common agent client or local broker.

### Recommended Channel Architecture

Component

Responsibilities

Must not contain

IDE plugin

Selected context, prompt, plan display, approval UI, diff review and patch application

Provider keys, production MCP definitions, direct model or tool endpoints

Shared agent client or CLI

Entra sign-in, context envelope, size limits, local secret checks, streaming, cancellation and correlation

Business authorization logic or provider-specific credentials

Platform ingress

Registry lookup, identity validation, policy enrichment, quota and execution admission

Trust in client-supplied risk, approval or entitlements

Central sandbox

Reasoning loop, model use, knowledge, tools, limits, evidence and safe termination

Developer personal credentials or unrestricted egress

### IDE Support Tiers

Tier

Treatment

Examples

Tier 1 certified

Full security review, compatibility testing, managed distribution and support

JetBrains platform, VS Code, and Visual Studio if justified by .NET usage

Tier 2 compatible

Supported through the common CLI or client with a lighter editor experience

Less common but approved editors

Tier 3 unmanaged

Editor use may be allowed but no direct production-agent integration

Niche or personal extensions

### Built In Vendor AI

IDE-native AI products are separate governed channels. The organisation may approve bounded coding assistance under enterprise tenancy, model and telemetry controls. Personal keys, arbitrary extensions and unapproved MCP endpoints should be blocked. Access to the organisation's enterprise knowledge, internal tools or autonomous production actions requires registered platform ingress even when the user interface is supplied by an IDE vendor.

## 12 Local and Central Execution Boundary

Runs on developer computer

Runs in platform controlled environment

IDE interface and approved plugin

Agent orchestration and reasoning loop

User authentication initiation

Policy-bound task and agent identity

Selection of local context

Model gateway and provider access

Plan, approval and diff review

Enterprise knowledge retrieval

Applying an approved returned patch

MCP and enterprise tool execution

Deterministic formatting, build and static analysis

Production API calls, evidence, quota and cost attribution

Production agents should not execute on developer computers. Central sandboxing gives consistent network controls, identity, evidence, resource limits and incident response. Local experimentation with small models may be permitted for non-sensitive content, but it is a separate development mode and cannot receive production credentials, enterprise tools or privileged data routes.

## 13 Security Threats and Primary Controls

Threat

Primary controls

Minimum evidence

Direct provider or MCP bypass

Gateway-only credentials, private endpoints, egress and DNS controls, receiving API allowlists

Egress deny, gateway logs, direct-attempt alerts

Prompt injection and tool confusion

Content boundaries, trusted tool catalogue, schema validation, contextual policy and approval

Injection tests, denied calls, red-team results

Excessive data disclosure

Source ACLs, minimum retrieval, classification, redaction, retention and output controls

Retrieved source IDs, classification and redaction trace

Over-privileged agent

Short-lived task and agent identity, scoped routes, least privilege and domain API authorization

Token claims, access decision and API authorization log

Unapproved or irreversible action

Action classes, exact approval binding, transaction limits, idempotency and kill switch

Approval record and resulting system state

Supply-chain tampering

Immutable packages, SBOM, signed images and policy bundles, admission verification

Signature and attestation verification

Cross-agent leakage

Per-task isolation, context partitioning, separate identities and controlled memory

Sandbox, memory and access logs

Untraceable outcome

Mandatory correlation from ingress to transaction and state change

Complete evidence chain and reconciliation

Cost or resource exhaustion

Token, step, time, concurrency and budget limits with throttling

Quota decision, usage and cost outcome

Provider or gateway failure

Equivalent-policy fallback, circuit breakers, distributed gateways and explicit degradation

Failover decision and recovery test

Policy error or stale policy

Peer review, tests, signed version, staged rollout, status reporting and rollback

Bundle version, test evidence and rollback record

Compromised IDE plugin

Managed distribution, signing, minimal permissions, common client and no production credentials

Extension inventory, signature and ingress anomaly alerts

## 14 Identity Secrets and Data Controls

### Identity Model

Preserve the human or workload actor identity through the full invocation chain.

Give every registered agent and released version an immutable platform identity and named sponsor or owner.

Create a short-lived task identity for each execution or bounded session.

Use managed or workload identity wherever the receiving service supports Entra authentication.

Use Key Vault only when an external service cannot use Entra; the gateway retrieves the secret, not the agent.

Authorise at the receiving domain API as well as at the agent gateway.

### Data Controls

Purview and information owners define classification, ownership, lineage, residency and retention metadata.

Retrieval preserves source-system ACLs and user entitlement; the agent does not receive a broader search identity.

Context is purpose-bound and minimised before model submission.

Sensitive inputs in OPA decision logs and observability must be masked or omitted.

Memory is classified, partitioned, time-limited and disabled by default for higher-risk data unless explicitly approved.

Provider routing respects contractual no-training, retention, region and version requirements.

## 15 Evidence Evaluation and Assurance

Every production execution should emit one correlated evidence chain: actor, channel, agent and version, policy decisions, model and version, retrieved sources, proposed tools, approvals, domain API transaction, resulting state, evaluation result, cost and incident status. OpenTelemetry provides the common transport and correlation model; Splunk and Dynatrace remain operational and security analysis destinations.

Evidence class

Examples

Primary consumer

Release evidence

Manifest, owner, risk tier, SBOM, signatures, evaluation suite and approval

Platform release gate and assurance

Runtime evidence

Invocation, policy, model, retrieval, tool, approval, transaction and outcome trace

Operations, Security and incident response

Control evidence

Policy version, decision logs, denied attempts, exceptions, attestations and monitoring

Risk, Compliance, Legal, DPO and Internal Audit

Outcome evidence

Task success, user acceptance, error, latency, quality, cost and business KPI

Domain owner and portfolio governance

### Evaluation Requirements

Domain-owned task and business acceptance cases.

Platform regression packs covering identity, policy, routing, limits, evidence and safe failure.

Security testing for prompt injection, indirect injection, data leakage and tool misuse.

Model quality, groundedness, format adherence, latency, failure mode and cost comparisons.

Manual red teaming for material agents supported by automated adversarial scans.

Production sampling, drift review and recertification based on risk and change.

## 16 Operating Model and Responsibilities

Decision or control

Responsible

Accountable

Consulted

Informed

Agent purpose, outcome and lifecycle

Domain or value stream

Domain leadership

The platform team, Architecture, Risk

System owner and users

Agent runtime, registry and gateways

Runtime operations and the platform team

Runtime operations service owner

Security, Architecture, domains

Risk and operations

Model catalogue and routing standards

Data and AI with the platform team

Designated model service owner

Security, Architecture, Risk, domains

Procurement and users

Data and action permissions

System or information owner

System or information owner

Domain, Security, DPO

The platform team and Risk

Risk criteria and independent challenge

Security, Risk, Legal and DPO

Relevant control owner

Domain, the platform team, Architecture

Internal Audit

Policy code implementation

The platform team and control owners

Named policy owner

Security, Risk and affected domains

Architecture and Internal Audit

Incidents and remediation

Domain for agent incidents; the platform team for platform incidents

Corresponding service owner

Security, Risk and system owner

Affected stakeholders

### Governance Cadence

Continuous: automated policy, evaluation, telemetry and exception-expiry monitoring.

Per release: evidence review and release gate appropriate to risk tier.

Monthly or agreed cadence: portfolio, control, incident, cost and model-catalogue review.

Per PI: roadmap, capacity, control improvements and material risk decisions.

Annually or on material change: recertification of agents, models, tools, policies and critical suppliers.

## 17 Availability Resilience and Failure Behaviour

Failure

Required behaviour

Policy control plane unavailable

Continue only with last verified unexpired bundle where explicitly permitted; block changes and high-risk writes

Policy evaluator unavailable

Fail closed for writes and privileged actions; optional designed read-only degradation

Model provider unavailable

Use only an approved policy-equivalent route; otherwise return controlled failure

Tool or domain API unavailable

Do not fabricate success; return partial or failed state and preserve retry or idempotency context

Telemetry destination unavailable

Buffer bounded evidence locally or stop high-risk operations when audit loss would be unacceptable

Sandbox compromise suspected

Terminate task, revoke identity, quarantine evidence and invoke incident response

Agent quality or cost drift

Throttle, restrict model tier, require approval, roll back or suspend the agent

Material control failure

Global or scoped kill switch prevents invocation or selected capabilities across all channels

The control plane should be logically central but highly available. Gateways and runtimes should be deployable as multiple data-plane instances. Emergency controls must be tested, not merely documented, and must support restriction by agent, version, model, tool, environment, data class or entire channel.

## 18 Implementation Roadmap and Acceptance Criteria

Phase

Indicative duration

Exit outcome

0  Decisions and standards

0 to 6 weeks

Approve control boundary, ownership, risk tiers, invocation contract, evidence schema and first supported channels

1  Platform foundation

6 to 12 weeks

Registry, ingress, identity, sandbox, APIM routes, OPA policy pipeline and core telemetry

2  First low risk agents

12 to 20 weeks

Read-only or draft agents with domain evaluation, runbook, cost and operational evidence

3  Controlled actions

20 to 32 weeks

Registered tools, exact approval binding, domain API patterns and write-action reconciliation

4  Scale and assurance

Continuous

Multiple IDEs, policy catalogue, red teaming, recertification, model optimisation and automated control monitoring

### Minimum Production Acceptance Criteria

Every production agent has a registered immutable version, named owner, risk tier, control profile, evaluation suite and runbook.

All agent model, enterprise knowledge, MCP, tool and action traffic uses approved routes.

No long-lived provider or production-system credentials exist in agent packages, plugins or developer configuration.

Every write operation is attributable to actor, agent, policy decision, approval where required, API transaction and resulting state.

Policy bundles, images and agent packages are signed and verified before production admission.

Kill switch, rollback, denial, quota and critical failure behaviour have been tested.

Cost, latency, task success, safety, incidents and business outcome are measurable by agent and version.

Exceptions are named, time-bound, risk-accepted and protected by compensating controls.

## 19 Open Architecture Decisions

Decision

Question to resolve

Decision owners

Runtime topology

When to use ARO versus ACA; isolation unit; regional and active-active pattern

Runtime operations, Security and Architecture

OPA operating model

Embedded, sidecar or service pattern; bundle distribution; cache and expiry behaviour

The platform team and Security

Governance system integration

ServiceNow record model and synchronization with the platform registry and Azure DevOps

Risk, runtime operations and ServiceNow owners

Agent identity

Production baseline for workload identities and adoption criteria for Entra Agent ID

IAM and Security

MCP control plane

APIM core versus AI Gateway capabilities; catalogue ownership and server onboarding

The platform team, API platform and Security

IDE Tier 1 scope

Usage threshold and initial JetBrains, VS Code and Visual Studio support commitment

Developer Experience and domain representatives

### 19 Open Architecture Decisions Continued

Decision

Question to resolve

Decision owners

Evidence retention

Data classes, masking, storage, retention, legal hold and auditor access

Security, Legal, DPO and Information owners

Autonomy tiers

Definitions, permitted action classes and evidence required to progress between tiers

Risk, Architecture and domains

Model supply

Approved catalogue, private inference criteria, provider contracts and fallback equivalence

Data and AI, Procurement, Security and the platform team

## Authoritative References

The target design should be maintained against the organisation's applicable policies and regulatory interpretation. The following external sources support the technology and control assumptions in this document. Accessed 28 September 2026.

1. NIST AI Risk Management Framework  https://www.nist.gov/itl/ai-risk-management-framework

2. European Union Artificial Intelligence Act Regulation 2024 1689  https://eur-lex.europa.eu/eli/reg/2024/1689/oj

3. Digital Operational Resilience Act Regulation 2022 2554  https://eur-lex.europa.eu/eli/reg/2022/2554/oj

4. Azure API Management AI Gateway overview  https://learn.microsoft.com/en-us/azure/api-management/ai-gateway-overview

5. Azure API Management MCP server overview  https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview

6. Microsoft Purview data governance  https://learn.microsoft.com/en-us/purview/data-governance-get-started

7. Microsoft Purview secure AI applications  https://learn.microsoft.com/en-us/purview/developer/secure-ai-with-purview

8. Microsoft Foundry agent evaluation  https://learn.microsoft.com/en-us/azure/foundry/observability/how-to/evaluate-agent

9. Microsoft Foundry AI Red Teaming Agent  https://learn.microsoft.com/en-us/azure/ai-foundry/concepts/ai-red-teaming-agent

10. Open Policy Agent bundles  https://www.openpolicyagent.org/docs/management-bundles

11. Open Policy Agent decision logs  https://www.openpolicyagent.org/docs/management-decision-logs

12. Conftest configuration policy testing  https://www.conftest.dev/

13. Azure DevOps branch policies  https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies?view=azure-devops

14. Azure DevOps pipeline approvals and checks  https://learn.microsoft.com/en-us/azure/devops/pipelines/process/approvals?view=azure-devops

15. ServiceNow AI Risk and Compliance  https://www.servicenow.com/docs/r/governance-risk-compliance/ai-risk-management/ai-risk-and-compliance.html

16. Sigstore Cosign attestations  https://docs.sigstore.dev/cosign/verifying/attestation/

17. OpenTelemetry documentation  https://opentelemetry.io/docs/

18. Microsoft Entra workload identities  https://learn.microsoft.com/en-us/azure/active-directory/develop/workload-identities-overview

19. Microsoft Entra Agent ID  https://learn.microsoft.com/en-us/entra/agent-id/

### Document Maintenance

The document owner should update this SAD when the mandatory ingress contract, supported runtimes, model catalogue, tool gateway, identity pattern, autonomy tiers, regulatory interpretation or evidence requirements materially change. Individual agent designs should reference this SAD and document only their deviations and use-case-specific risk controls.
<!-- DEFERRED: AB#63 — de-branded wording polish (party names, platform/platform-team split, provenance header) deferred from the AB#60 round-3 review. -->
