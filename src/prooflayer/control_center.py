from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import quote


def _escape(value: Any) -> str:
    return html.escape(str(value))


def _hidden_token(token: str) -> str:
    if not token:
        return ""
    return f'<input type="hidden" name="token" value="{_escape(token)}">'


def _status_class(status: str) -> str:
    if status in {"fulfilled", "active", "compensated"}:
        return "good"
    if status in {"failed", "expired", "revoked", "disputed"}:
        return "bad"
    if status in {"paused", "approved", "recovering"}:
        return "warn"
    return "neutral"


def _format_bytes(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "0 B"


def _layout(title: str, content: str, *, refresh: bool = False) -> str:
    refresh_tag = '<meta http-equiv="refresh" content="15">' if refresh else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{refresh_tag}
<title>{_escape(title)} · ProofLayer</title>
<style>
:root{{--ink:#13221f;--muted:#5f716d;--paper:#f4f7f5;--card:#fff;--line:#dce6e2;--brand:#0b6b57;--brand2:#d7f4e8;--amber:#a86700;--red:#a83838}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 Inter,Segoe UI,system-ui,sans-serif}}
a{{color:var(--brand);text-decoration:none}} a:hover{{text-decoration:underline}} code{{font-family:Consolas,monospace;font-size:.9em}}
.shell{{max-width:1160px;margin:auto;padding:28px 24px 64px}} .top{{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:28px}}
.brand{{display:flex;align-items:center;gap:12px;font-weight:800;font-size:20px;letter-spacing:-.02em}} .mark{{display:grid;place-items:center;width:38px;height:38px;border-radius:12px;background:var(--brand);color:white}}
.subtle{{color:var(--muted)}} .grid{{display:grid;grid-template-columns:repeat(12,1fr);gap:18px}} .card{{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 8px 24px rgba(20,55,47,.045)}}
.span-12{{grid-column:span 12}} .span-8{{grid-column:span 8}} .span-7{{grid-column:span 7}} .span-6{{grid-column:span 6}} .span-5{{grid-column:span 5}} .span-4{{grid-column:span 4}} .span-3{{grid-column:span 3}}
h1{{font-size:34px;line-height:1.15;margin:0 0 8px;letter-spacing:-.035em}} h2{{font-size:18px;margin:0 0 14px}} h3{{font-size:15px;margin:0 0 6px}} p{{margin:6px 0 14px}}
.metric{{font-size:30px;font-weight:760;letter-spacing:-.04em}} .eyebrow{{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:700}}
.badge{{display:inline-flex;align-items:center;padding:5px 10px;border-radius:999px;font-size:12px;font-weight:750;text-transform:uppercase;letter-spacing:.04em}} .badge.good{{background:#d9f5e8;color:#086048}} .badge.warn{{background:#fff0cf;color:#8a5600}} .badge.bad{{background:#ffe1df;color:#9b2f2f}} .badge.neutral{{background:#e9efec;color:#50615d}}
.row{{display:flex;align-items:center;justify-content:space-between;gap:16px}} .stack{{display:grid;gap:12px}} .item{{border:1px solid var(--line);border-radius:14px;padding:15px}}
.button,button{{border:0;border-radius:10px;background:var(--brand);color:#fff;padding:10px 15px;font:inherit;font-weight:700;cursor:pointer}} .button.secondary,button.secondary{{background:#e7efec;color:var(--ink)}} .button.danger,button.danger{{background:#f7e3e1;color:var(--red)}}
input,select,textarea{{width:100%;border:1px solid #cbd9d4;border-radius:10px;padding:10px 12px;font:inherit;background:white}} textarea{{min-height:112px;resize:vertical;font-family:Consolas,monospace}} label{{display:grid;gap:6px;color:var(--muted);font-size:13px}} form.inline{{display:flex;align-items:end;gap:10px;flex-wrap:wrap}} form.inline label{{min-width:180px;flex:1}}
.progress{{height:9px;background:#e8eeeb;border-radius:99px;overflow:hidden}} .progress>span{{display:block;height:100%;background:var(--brand)}}
.event{{display:grid;grid-template-columns:150px 1fr;gap:14px;padding:12px 0;border-bottom:1px solid var(--line)}} .event:last-child{{border-bottom:0}} .hash{{word-break:break-all;font-family:Consolas,monospace;font-size:12px;color:var(--muted)}}
.hero{{padding:28px;background:linear-gradient(135deg,#0a493d,#0b6b57);color:#fff;border-radius:22px}} .hero .subtle{{color:#cce4dd}} .empty{{text-align:center;padding:45px 20px;color:var(--muted)}}
@media(max-width:780px){{.span-8,.span-7,.span-6,.span-5,.span-4,.span-3{{grid-column:span 12}}.top,.row{{align-items:flex-start;flex-direction:column}}h1{{font-size:28px}}.event{{grid-template-columns:1fr}}}}
</style>
</head>
<body><main class="shell">
<header class="top"><a class="brand" href="/ui"><span class="mark">PL</span><span>ProofLayer Control Center</span></a><form method="post" action="/ui/logout"><button class="secondary" type="submit">Lock dashboard</button></form></header>
{content}
</main></body></html>"""


def login_page(message: str = "") -> str:
    alert = f'<p class="badge bad">{_escape(message)}</p>' if message else ""
    content = f"""<section class="hero" style="max-width:680px;margin:8vh auto 22px">
<div class="eyebrow" style="color:#bfe1d8">Local operator access</div><h1>Control execution, not the agent.</h1>
<p class="subtle">Inspect contracts, approve sensitive actions, verify evidence, and download signed receipts from one local dashboard.</p></section>
<section class="card" style="max-width:680px;margin:auto"><h2>Unlock Control Center</h2>{alert}
<form method="post" action="/ui/login" class="stack"><label>Local admin token<input name="token" type="password" autocomplete="current-password" required></label><button type="submit">Open dashboard</button></form>
<p class="subtle">The token stays in a local, HTTP-only browser session and is never written to the page.</p></section>"""
    return _layout("Unlock", content)


def dashboard_page(
    states: list[dict[str, Any]],
    *,
    storage_info: dict[str, Any] | None = None,
    public_verification: dict[str, Any] | None = None,
) -> str:
    storage = storage_info or {"mode": "memory", "recoveredContracts": 0}
    durable = storage.get("mode") == "sqlite"
    storage_label = "Durable SQLite" if durable else "Memory only"
    storage_detail = (
        f"{int(storage.get('recoveredContracts', 0))} contract(s) recovered at startup"
        if durable
        else "State resets when the service stops"
    )
    integrity = storage.get("integrity", {})
    integrity_known = isinstance(integrity, dict) and "ok" in integrity
    integrity_ok = bool(integrity.get("ok")) if integrity_known else False
    maintenance_enabled = durable and bool(storage.get("backupDirectory"))
    if maintenance_enabled:
        last_backup = storage.get("lastBackupAt") or "No backup created yet"
        staged = (
            '<span class="badge warn">Restore staged for next start</span>'
            if storage.get("restoreStaged")
            else ""
        )
        maintenance_html = f"""<article class="card span-12"><div class="row"><div><div class="eyebrow">Durable storage</div><h2 style="margin-top:4px">Backup and recovery</h2></div><span class="badge {'good' if integrity_ok else 'bad'}">{'Integrity OK' if integrity_ok else 'Integrity problem'}</span></div>
<div class="grid"><div class="span-4"><p class="subtle">Database</p><p class="hash">{_escape(storage.get('databasePath', ''))}</p><strong>{_escape(_format_bytes(storage.get('databaseSizeBytes', 0)))}</strong></div><div class="span-4"><p class="subtle">Validated backups</p><div class="metric">{int(storage.get('backupCount', 0))}</div></div><div class="span-4"><p class="subtle">Last backup</p><p>{_escape(last_backup)}</p>{staged}</div></div>
<div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px"><form method="post" action="/ui/storage/check"><button class="secondary" type="submit">Run integrity check</button></form><form method="post" action="/ui/storage/backup"><button type="submit">Create backup now</button></form><form method="post" action="/ui/storage/restore-latest"><button class="danger" type="submit">Stage latest backup restore</button></form></div><p class="subtle">Restore is applied only after a safe restart. A pre-restore safety copy is created automatically.</p></article>"""
    else:
        maintenance_html = ""
    witness = storage.get("witness")
    witness_html = ""
    if isinstance(witness, dict):
        witness_ok = witness.get("status") == "ok"
        witness_html = f"""<article class="card span-12"><div class="row"><div><div class="eyebrow">Control C03</div><h2 style="margin-top:4px">External witness</h2></div><span class="badge {'good' if witness_ok else 'bad'}">{'Witness OK' if witness_ok else 'Witness degraded — new events blocked'}</span></div>
<div class="grid"><div class="span-4"><p class="subtle">Witnessed events</p><div class="metric">{int(witness.get('witnessedEventCount', 0))}</div></div><div class="span-4"><p class="subtle">Signed receipts</p><div class="metric">{int(witness.get('receiptCount', 0))}</div></div><div class="span-4"><p class="subtle">Witness key fingerprint</p><p class="hash">{_escape(witness.get('publicKeyFingerprint', ''))}</p></div></div>
<p class="subtle">{_escape(witness.get('reason') or 'Every event is followed by a signed receipt stored outside the database. Deleting or rolling back events is rejected at startup.')}</p></article>"""
    verification_html = ""
    if public_verification:
        verification_html = f"""<article class="card span-12"><div class="row"><div><div class="eyebrow">Public verification</div><h2 style="margin-top:4px">Ed25519 receipt identity</h2></div><span class="badge good">Publicly verifiable</span></div>
<div class="grid"><div class="span-4"><p class="subtle">Active key ID</p><p class="hash">{_escape(public_verification.get('activeKeyId', ''))}</p></div><div class="span-4"><p class="subtle">SHA-256 fingerprint</p><p class="hash">{_escape(public_verification.get('fingerprint', ''))}</p></div><div class="span-4"><p class="subtle">Key history</p><p><strong>{int(public_verification.get('keyCount', 0))}</strong> key(s) · <strong>{int(public_verification.get('rotationCount', 0))}</strong> rotation(s) · <strong>{int(public_verification.get('revocationCount', 0))}</strong> revocation(s)</p></div></div>
<div style="display:flex;gap:10px;flex-wrap:wrap"><a class="button secondary" href="/ui/public-keyring.json">Download public keyring</a><a class="button secondary" href="/ui/trust-anchor.json">Download trust anchor</a></div><p class="subtle">Distribute the trust anchor through a separate trusted channel. Neither public file contains a private key or shared verification secret.</p></article>"""
    total = len(states)
    active = sum(item["status"] == "active" for item in states)
    pending = sum(len(item.get("pendingApprovals", [])) for item in states)
    fulfilled = sum(item["status"] == "fulfilled" for item in states)
    cards = []
    for state in states:
        criteria = state.get("criteria", [])
        evidence = state.get("evidence", {})
        verified = sum(bool(evidence.get(item["id"], {}).get("verified")) for item in criteria)
        percent = round((verified / len(criteria)) * 100) if criteria else 0
        description = state.get("goal", {}).get("description", "No goal description")
        cards.append(f"""<article class="card span-6"><div class="row"><div><div class="eyebrow">Contract</div><h2 style="margin-top:3px"><a href="/ui/contracts/{quote(str(state['contractId']), safe='')}">{_escape(state['contractId'])}</a></h2></div><span class="badge {_status_class(state['status'])}">{_escape(state['status'])}</span></div>
<p>{_escape(description)}</p><div class="progress"><span style="width:{percent}%"></span></div><p class="subtle">{verified} of {len(criteria)} criteria verified · {state['toolCalls']} authorized calls</p></article>""")
    contract_content = "".join(cards) or '<section class="card span-12 empty">No contracts are loaded.</section>'
    content = f"""<section class="hero"><div class="row"><div><div class="eyebrow" style="color:#bfe1d8">Operator overview</div><h1>Execution accountability at a glance.</h1><p class="subtle">Live local state. This page refreshes every 15 seconds.</p></div><div style="text-align:right"><span class="badge {'good' if durable else 'warn'}">{_escape(storage_label)}</span><p class="subtle">{_escape(storage_detail)}</p><a class="button" style="background:white;color:#0b6b57;display:inline-block" href="/ui/contracts/new">Create or import contract</a></div></div></section>
<section class="grid" style="margin-top:18px"><article class="card span-3"><div class="eyebrow">Contracts</div><div class="metric">{total}</div></article><article class="card span-3"><div class="eyebrow">Active</div><div class="metric">{active}</div></article><article class="card span-3"><div class="eyebrow">Waiting approvals</div><div class="metric">{pending}</div></article><article class="card span-3"><div class="eyebrow">Fulfilled</div><div class="metric">{fulfilled}</div></article>{maintenance_html}{witness_html}{verification_html}{contract_content}</section>"""
    return _layout("Dashboard", content, refresh=True)


def contract_wizard_page(states: list[dict[str, Any]]) -> str:
    active_parents = [state for state in states if state.get("status") == "active"]
    parent_options = ['<option value="">None — create a root contract</option>']
    for state in active_parents:
        parent_options.append(
            f'<option value="{_escape(state["contractId"])}">'
            f'{_escape(state["contractId"])} · issuer {_escape(state.get("issuerId", ""))}'
            "</option>"
        )
    options_html = "".join(parent_options)
    content = f"""<section class="row" style="margin-bottom:20px"><div><div class="eyebrow"><a href="/ui">Dashboard</a> / New contract</div><h1>Create or import a governed contract</h1><p class="subtle">Nothing is saved or activated until ProofLayer validates the document and you confirm its authority summary.</p></div><span class="badge warn">Preview first</span></section>
<section class="grid"><article class="card span-12"><h2>Guided builder</h2><form method="post" action="/ui/contracts/wizard/preview" class="stack"><input type="hidden" name="source" value="builder"><div class="grid">
<label class="span-6">Parent contract (optional)<select name="parentContractId">{options_html}</select></label><label class="span-6">Delegated by (required only for a child)<input name="delegatedBy" placeholder="Must equal the parent issuer"></label>
<label class="span-6">Contract ID<input name="contractId" value="prooflayer.contract.new-001" required></label><label class="span-3">Issuer type<select name="issuerType"><option value="human">Human</option><option value="agent">Agent</option><option value="service">Service</option><option value="organization">Organization</option></select></label><label class="span-3">Issuer ID<input name="issuerId" value="repository-owner" required></label>
<label class="span-12">Goal description<textarea name="goalDescription" required>Describe the bounded result this contract must produce.</textarea></label>
<label class="span-4">Allowed tools (one per line)<textarea name="allowedTools" required>github.read_issue</textarea></label><label class="span-4">Denied tools<textarea name="deniedTools">github.delete_*&#10;github.merge_pull_request</textarea></label><label class="span-4">Simulation-only tools<textarea name="simulateOnlyTools"></textarea></label>
<label class="span-3">Maximum cost USD<input name="maximumCostUsd" type="number" min="0" step="0.01" value="1.00" required></label><label class="span-3">Maximum tool calls<input name="maximumToolCalls" type="number" min="1" value="5" required></label><label class="span-3">Delegation depth<input name="maximumDelegationDepth" type="number" min="0" value="0" required></label><label class="span-3">Deadline (UTC, optional)<input name="deadline" placeholder="2027-12-31T23:59:59Z"></label>
<label class="span-3">Criterion ID<input name="criterionId" value="operator_acceptance" required></label><label class="span-3">Criterion type<select name="criterionType"><option value="human">Human</option><option value="deterministic">Deterministic</option><option value="external_attestation">External attestation</option><option value="semantic">Semantic</option></select></label><label class="span-6">Success criterion description<input name="criterionDescription" value="The issuer accepts the bounded result." required></label>
</div><button type="submit">Validate and review authority</button></form></article>
<article class="card span-12"><h2>Import existing JSON</h2><p class="subtle">Use this for a portable ProofLayer contract. Credential-like fields are rejected so secrets cannot enter durable state or evidence bundles.</p><form method="post" action="/ui/contracts/wizard/preview" class="stack"><input type="hidden" name="source" value="json"><div class="grid"><label class="span-6">Parent contract (optional)<select name="parentContractId">{options_html}</select></label><label class="span-6">Delegated by<input name="delegatedBy" placeholder="Required only for a child"></label></div><label>Contract JSON<textarea name="document" style="min-height:260px" required>{{
  "specVersion": "0.2.0",
  "contractId": "prooflayer.imported.new-001"
}}</textarea></label><button type="submit">Validate imported JSON</button></form></article></section>"""
    return _layout("New contract", content)


def contract_preview_page(preview: dict[str, Any]) -> str:
    authority = preview["authority"]
    document = preview["effectiveDocument"]
    encoded_document = _escape(json.dumps(document, ensure_ascii=False, sort_keys=True))
    tools = "".join(
        f'<span class="badge neutral">{_escape(item)}</span> '
        for item in authority.get("allowedTools", [])
    )
    denials = "".join(
        f'<span class="badge bad">{_escape(item)}</span> '
        for item in authority.get("deniedTools", [])
    ) or '<span class="subtle">No explicit denials</span>'
    parent_id = authority.get("parentContractId") or ""
    delegated_by = document.get("delegation", {}).get("delegatedBy", "")
    content = f"""<section class="row" style="margin-bottom:20px"><div><div class="eyebrow"><a href="/ui/contracts/new">New contract</a> / Authority review</div><h1>Review before saving</h1><p class="subtle">Validation passed. This step creates only a draft; it does not approve, activate, or execute anything.</p></div><span class="badge good">Valid contract</span></section>
<section class="grid"><article class="card span-8"><div class="eyebrow">Contract</div><h2 style="margin-top:4px">{_escape(preview['contractId'])}</h2><p>{_escape(preview.get('goal', {}).get('description', ''))}</p><div class="grid"><div class="span-6"><div class="eyebrow">Issuer</div><p><strong>{_escape(preview.get('issuer', {}).get('id', ''))}</strong> · {_escape(preview.get('issuer', {}).get('type', ''))}</p></div><div class="span-6"><div class="eyebrow">Authority source</div><p><strong>{_escape(parent_id or 'Root contract')}</strong></p></div></div></article>
<article class="card span-4"><div class="eyebrow">Conserved budget</div><div class="metric">${_escape(authority['maximumCostUsd'])}</div><p>{_escape(authority['maximumToolCalls'])} tool calls · depth {_escape(authority['maximumDelegationDepth'])}</p><p class="subtle">Deadline: {_escape(authority.get('deadline') or 'No deadline')}</p></article>
<article class="card span-6"><h2>Effective allowed tools</h2><div>{tools}</div></article><article class="card span-6"><h2>Effective denials</h2><div>{denials}</div></article>
<article class="card span-12"><div class="row"><div><h2>Explicit confirmation</h2><p class="subtle">The saved contract starts in <strong>draft</strong>. Approval and activation remain separate human actions.</p></div><span class="badge warn">No execution authorized</span></div><form method="post" action="/ui/contracts/wizard/create" class="stack"><input type="hidden" name="parentContractId" value="{_escape(parent_id)}"><input type="hidden" name="delegatedBy" value="{_escape(delegated_by)}"><textarea name="document" style="display:none">{encoded_document}</textarea><label style="display:flex;grid-template-columns:auto 1fr;align-items:center;gap:10px"><input style="width:auto" type="checkbox" name="confirmAuthority" value="yes" required><span>I reviewed the effective tools, denials, budget, and delegation source.</span></label><div style="display:flex;gap:10px"><button type="submit">Create draft contract</button><a class="button secondary" href="/ui/contracts/new">Edit instead</a></div></form></article></section>"""
    return _layout("Authority review", content)


def recovery_dry_run_page(
    state: dict[str, Any],
    preview: dict[str, Any],
    *,
    token: str = "",
) -> str:
    contract_id = str(state["contractId"])
    encoded_id = quote(contract_id, safe="")
    hidden = _hidden_token(token)
    blockers = preview.get("blockers", [])
    blockers_html = "".join(
        f'<div class="item"><span class="badge bad">Blocked</span><p>{_escape(item)}</p></div>'
        for item in blockers
    )
    action_cards = []
    for index, action in enumerate(preview.get("actions", []), start=1):
        gates = "".join(f"<li>{_escape(gate)}</li>" for gate in action.get("gates", []))
        action_cards.append(
            f"""<div class="item"><div class="row"><div><div class="eyebrow">Step {index}</div><h3>{_escape(action.get('tool', ''))}</h3></div><span class="badge warn">{_escape(action.get('class', ''))}</span></div><p>{_escape(action.get('expectedEffect', ''))}</p><p class="subtle">Action ID: <code>{_escape(action.get('id', ''))}</code> · approval role: <code>{_escape(action.get('requiredRole', ''))}</code></p><ol>{gates}</ol></div>"""
        )
    actions_html = "".join(action_cards) or '<p class="subtle">No recovery actions are declared.</p>'
    if preview.get("eligibleToStart"):
        start_html = f"""<form method="post" action="/ui/contracts/{encoded_id}/start-recovery" class="stack">{hidden}<input type="hidden" name="actorId" value="{_escape(preview.get('issuerId', ''))}"><label style="display:flex;grid-template-columns:auto 1fr;align-items:center;gap:10px"><input style="width:auto" type="checkbox" name="confirmDryRun" value="yes" required><span>I reviewed every recovery step, gate, and budget. Start the approval workflow only.</span></label><div><button type="submit">Start governed recovery</button> <a class="button secondary" href="/ui/contracts/{encoded_id}">Cancel</a></div></form>"""
    else:
        start_html = f'<a class="button secondary" href="/ui/contracts/{encoded_id}">Return to contract</a>'
    content = f"""<section class="row" style="margin-bottom:20px"><div><div class="eyebrow"><a href="/ui/contracts/{encoded_id}">Contract</a> / Recovery dry run</div><h1>Review recovery before it can start</h1><p class="subtle">This page is read-only. It does not change contract state, authorize a tool, or execute an action.</p></div><span class="badge warn">Dry run · no effects</span></section>
<section class="grid"><article class="card span-8"><div class="row"><div><div class="eyebrow">Contract</div><h2 style="margin-top:4px">{_escape(contract_id)}</h2></div><span class="badge {_status_class(str(preview.get('currentStatus', '')))}">{_escape(preview.get('currentStatus', ''))}</span></div><p>Strategy: <strong>{_escape(preview.get('strategy', 'none'))}</strong></p><p class="subtle">Starting recovery creates an approval workflow only. Every step remains blocked until separately approved and authorized.</p></article>
<article class="card span-4"><div class="eyebrow">Recovery budget</div><div class="metric">{_escape(preview.get('limits', {}).get('maximumToolCalls', 0))}</div><p>maximum recovery tool call(s)</p><p class="subtle">Maximum cost: ${_escape(preview.get('limits', {}).get('maximumCostUsd', 0))}</p></article>
<article class="card span-12"><h2>Declared recovery steps</h2><div class="stack">{actions_html}</div></article>
{f'<article class="card span-12"><h2>Start blockers</h2><div class="stack">{blockers_html}</div></article>' if blockers_html else ''}
<article class="card span-12"><div class="row"><div><h2>Explicit operator confirmation</h2><p class="subtle">No recovery tool is executed by this confirmation.</p></div><span class="badge neutral">No authorization issued</span></div>{start_html}</article></section>"""
    return _layout("Recovery dry run", content)


def contract_page(state: dict[str, Any], events: list[dict[str, Any]], *, token: str = "") -> str:
    contract_id = str(state["contractId"])
    encoded_id = quote(contract_id, safe="")
    hidden = _hidden_token(token)
    status = str(state["status"])
    goal = state.get("goal", {}).get("description", "No goal description")
    criteria = state.get("criteria", [])
    evidence = state.get("evidence", {})
    verified_count = sum(bool(evidence.get(item["id"], {}).get("verified")) for item in criteria)
    percent = round((verified_count / len(criteria)) * 100) if criteria else 0
    ready_to_fulfill = bool(criteria) and all(
        not item.get("required", True)
        or bool(evidence.get(item["id"], {}).get("verified"))
        for item in criteria
    )

    lifecycle = []
    if status == "draft":
        lifecycle.append(f"""<form class="inline" method="post" action="/ui/contracts/{encoded_id}/approve-contract">{hidden}<label>Issuer identifier<input name="actorId" value="{_escape(state.get('issuerId', ''))}" required></label><button type="submit">Approve contract</button></form>""")
    elif status == "approved":
        lifecycle.append(f'<form method="post" action="/ui/contracts/{encoded_id}/activate">{hidden}<button type="submit">Activate enforcement</button></form>')
    elif status == "active":
        lifecycle.append(f'<form method="post" action="/ui/contracts/{encoded_id}/pause">{hidden}<input type="hidden" name="actorId" value="local-operator"><button class="secondary" type="submit">Pause contract</button></form>')
        if ready_to_fulfill:
            lifecycle.append(f'<form method="post" action="/ui/contracts/{encoded_id}/fulfill">{hidden}<button type="submit">Fulfill and issue receipt</button></form>')
        else:
            lifecycle.append('<span class="badge neutral">Fulfillment unlocks after required evidence passes</span>')
        lifecycle.append(f'<form class="inline" method="post" action="/ui/contracts/{encoded_id}/revoke">{hidden}<input type="hidden" name="actorId" value="{_escape(state.get("issuerId", ""))}"><label>Revocation reason<input name="reason" value="operator_revocation" required></label><button class="danger" type="submit">Revoke authority</button></form>')
    elif status == "paused":
        lifecycle.append(f'<form method="post" action="/ui/contracts/{encoded_id}/resume">{hidden}<input type="hidden" name="actorId" value="local-operator"><button type="submit">Resume contract</button></form>')
        lifecycle.append(f'<form class="inline" method="post" action="/ui/contracts/{encoded_id}/revoke">{hidden}<input type="hidden" name="actorId" value="{_escape(state.get("issuerId", ""))}"><label>Revocation reason<input name="reason" value="operator_revocation" required></label><button class="danger" type="submit">Revoke authority</button></form>')
    elif status in {"failed", "revoked"} and state.get("recovery", {}).get("declaredActions"):
        lifecycle.append(f'<a class="button" href="/ui/contracts/{encoded_id}/recovery/dry-run">Preview recovery plan</a>')
    elif status in {"fulfilled", "compensated", "revoked", "failed"}:
        lifecycle.append(f'<form class="inline" method="post" action="/ui/contracts/{encoded_id}/dispute">{hidden}<input type="hidden" name="actorId" value="{_escape(state.get("issuerId", ""))}"><label>Dispute reason<input name="reason" value="operator_dispute" required></label><button class="danger" type="submit">Open dispute</button></form>')
    lifecycle_html = '<div style="display:flex;gap:10px;flex-wrap:wrap">' + "".join(lifecycle) + "</div>"

    pending_cards = []
    for item in state.get("pendingApprovals", []):
        pending_cards.append(f"""<div class="item"><div class="row"><div><h3>{_escape(item['action'])}</h3><div class="subtle">Required role: <code>{_escape(item['requiredRole'])}</code></div></div><span class="badge warn">Needs human</span></div>
<form class="inline" method="post" action="/ui/contracts/{encoded_id}/approve-action" style="margin-top:12px">{hidden}<input type="hidden" name="action" value="{_escape(item['action'])}"><input type="hidden" name="role" value="{_escape(item['requiredRole'])}"><label>Approver identifier<input name="approverId" value="{_escape(state.get('issuerId','local-operator'))}" required></label><button type="submit">Approve once</button></form></div>""")
    pending_html = "".join(pending_cards) or '<p class="subtle">No sensitive action is waiting for approval.</p>'

    recovery_cards = []
    for item in state.get("recovery", {}).get("actions", []):
        action_id = quote(str(item.get("id", "")), safe="")
        action_status = str(item.get("status", "pending_approval"))
        action_form = ""
        if action_status == "pending_approval":
            action_form = f'<form class="inline" method="post" action="/ui/contracts/{encoded_id}/recovery/{action_id}/approve">{hidden}<input type="hidden" name="role" value="{_escape(item.get("requiredRole", ""))}"><label>Approver identifier<input name="approverId" value="{_escape(state.get("issuerId", ""))}" required></label><button type="submit">Approve recovery step</button></form>'
        elif action_status == "approved":
            action_form = f'<form method="post" action="/ui/contracts/{encoded_id}/recovery/{action_id}/authorize">{hidden}<button type="submit">Issue one-time recovery authorization</button></form>'
        elif action_status == "authorized":
            action_form = f'<form class="inline" method="post" action="/ui/contracts/{encoded_id}/recovery/{action_id}/complete">{hidden}<label>Operator evidence note<input name="confirmation" value="verified by local operator" required></label><button type="submit">Record completion evidence</button></form>'
        recovery_cards.append(f'<div class="item"><div class="row"><div><h3>{_escape(item.get("tool", ""))}</h3><div class="subtle">{_escape(item.get("class", ""))} · requires <code>{_escape(item.get("requiredRole", ""))}</code></div></div><span class="badge {_status_class("recovering" if action_status not in {"completed", "failed"} else ("compensated" if action_status == "completed" else "failed"))}">{_escape(action_status)}</span></div><div style="margin-top:12px">{action_form}</div></div>')
    recovery_html = "".join(recovery_cards) or '<p class="subtle">No recovery run is active.</p>'

    evidence_cards = []
    for criterion in criteria:
        record = evidence.get(criterion["id"])
        okay = bool(record and record.get("verified"))
        source = f" · {_escape(record.get('source'))}" if record else ""
        evidence_cards.append(f"""<div class="item row"><div><h3>{_escape(criterion['id'])}</h3><div class="subtle">{_escape(criterion.get('description',''))}{source}</div></div><span class="badge {'good' if okay else 'neutral'}">{'Verified' if okay else 'Pending'}</span></div>""")
    evidence_html = "".join(evidence_cards) or '<p class="subtle">No criteria declared.</p>'

    repository = state.get("input", {}).get("repository", "")
    evidence_forms = []
    pending_human = [
        item
        for item in criteria
        if "human" in item.get("evidenceFrom", [])
        and not bool(evidence.get(item["id"], {}).get("verified"))
    ]
    pending_github = [
        item
        for item in criteria
        if set(item.get("evidenceFrom", [])).intersection({"github", "ci"})
        and not bool(evidence.get(item["id"], {}).get("verified"))
    ]
    if status in {"active", "paused"}:
        for criterion in pending_human:
            evidence_forms.append(f"""<form class="stack item" method="post" action="/ui/contracts/{encoded_id}/record-human-evidence" style="margin-top:15px">{hidden}<input type="hidden" name="criterionId" value="{_escape(criterion['id'])}"><div class="row"><div><h3>Record human acceptance</h3><p class="subtle">For <code>{_escape(criterion['id'])}</code>. The local operator identity is recorded inside hashed evidence.</p></div><span class="badge warn">Human confirmation</span></div><label>Reviewer identifier<input name="reviewerId" value="{_escape(state.get('issuerId', ''))}" required></label><label>Acceptance note<input name="confirmation" value="Reviewed and accepted the bounded result." required></label><label style="display:flex;grid-template-columns:auto 1fr;align-items:center;gap:10px"><input style="width:auto" type="checkbox" name="confirmHumanEvidence" value="yes" required><span>I personally verified this criterion and accept responsibility for this evidence.</span></label><div><button type="submit">Record human evidence</button></div></form>""")
        if pending_github:
            evidence_forms.append(f"""<form class="inline" method="post" action="/ui/contracts/{encoded_id}/collect-github-evidence" style="margin-top:15px">{hidden}<label>GitHub repository<input name="repository" value="{_escape(repository)}" placeholder="owner/repository" required></label><label>Pull request number<input name="pullRequestNumber" type="number" min="1" required></label><button type="submit">Verify from GitHub</button></form>""")
    evidence_form = "".join(evidence_forms)
    evidence_description = (
        "Record evidence using only the sources declared by each criterion."
        if pending_human
        else "ProofLayer reads the pull request and CI state directly from GitHub."
    )

    receipt = state.get("receipt")
    if receipt:
        receipt_html = f"""<div class="item"><div class="row"><div><h3>{_escape(receipt['receiptId'])}</h3><div class="subtle">Issued {_escape(receipt['issuedAt'])}</div></div><span class="badge good">Signed</span></div><p class="hash">Events root: {_escape(receipt['eventsRootHash'])}</p><div style="display:flex;gap:10px;flex-wrap:wrap"><a class="button secondary" href="/ui/contracts/{encoded_id}/receipt.json">Download receipt JSON</a><a class="button" href="/ui/contracts/{encoded_id}/evidence-bundle.zip">Download evidence bundle</a></div></div>"""
    else:
        receipt_html = '<p class="subtle">A receipt will appear after every required criterion is verified and the contract is fulfilled.</p>'

    event_items = []
    for event in reversed(events[-12:]):
        event_items.append(f"""<div class="event"><div><div class="eyebrow">{_escape(event.get('timestamp',''))}</div></div><div><h3>{_escape(event.get('type','event'))}</h3><div class="hash">{_escape(event.get('hash',''))}</div></div></div>""")
    events_html = "".join(event_items) or '<p class="subtle">No events recorded.</p>'

    delegation = state.get("delegation", {})
    budget = state.get("budget", {})
    aggregate = budget.get("aggregate", {})
    parent_label = delegation.get("parentContractId") or "Root contract"
    children = delegation.get("childContractIds", [])
    authority = state.get("authority", {})
    delegation_html = f'<div class="grid"><div class="span-4"><div class="eyebrow">Authority source</div><p><strong>{_escape(parent_label)}</strong></p><p class="subtle">Depth {int(delegation.get("depth", 0))} · {len(children)} child contract(s)</p></div><div class="span-4"><div class="eyebrow">Conserved budget</div><p><strong>${_escape(aggregate.get("costUsd", state.get("costUsd", 0)))} / ${_escape(budget.get("maximumCostUsd", 0))}</strong></p><p class="subtle">{_escape(aggregate.get("toolCalls", state.get("toolCalls", 0)))} / {_escape(budget.get("maximumToolCalls", 0))} tool calls including reservations</p></div><div class="span-4"><div class="eyebrow">Outstanding authority</div><div class="metric">{int(authority.get("activeAuthorizationCount", 0))}</div><p class="subtle">short-lived authorization(s)</p></div></div>'

    content = f"""<section class="row" style="margin-bottom:20px"><div><div class="eyebrow"><a href="/ui">Dashboard</a> / Contract</div><h1>{_escape(contract_id)}</h1><p class="subtle">{_escape(goal)}</p></div><span class="badge {_status_class(status)}">{_escape(status)}</span></section>
<section class="grid"><article class="card span-4"><div class="eyebrow">Authorized calls</div><div class="metric">{state['toolCalls']}</div></article><article class="card span-4"><div class="eyebrow">Recorded cost</div><div class="metric">${state['costUsd']}</div></article><article class="card span-4"><div class="eyebrow">Evidence</div><div class="metric">{verified_count}/{len(criteria)}</div><div class="progress"><span style="width:{percent}%"></span></div></article>
<article class="card span-12"><h2>Lifecycle controls</h2>{lifecycle_html or '<p class="subtle">This contract is closed.</p>'}</article>
<article class="card span-12"><h2>Delegation and conserved budget</h2>{delegation_html}</article>
<article class="card span-7"><h2>Human approvals</h2><div class="stack">{pending_html}</div></article><article class="card span-5"><h2>Signed receipt</h2>{receipt_html}</article>
<article class="card span-12"><div class="row"><div><h2>Governed recovery</h2><p class="subtle">Recovery tools remain blocked until separately approved and authorized.</p></div><span class="badge neutral">{_escape(state.get("recovery", {}).get("strategy", "none"))}</span></div><div class="stack">{recovery_html}</div></article>
<article class="card span-12"><div class="row"><div><h2>Evidence</h2><p class="subtle">{_escape(evidence_description)}</p></div><span class="badge {'good' if percent == 100 and criteria else 'neutral'}">{percent}% verified</span></div><div class="stack">{evidence_html}</div>{evidence_form}</article>
<article class="card span-12"><h2>Tamper-evident event trail</h2>{events_html}<p class="hash">Current ledger root: {_escape(state.get('ledgerRootHash',''))}</p></article></section>"""
    return _layout(contract_id, content, refresh=status in {"active", "paused"})


def result_page(title: str, message: str, contract_id: str) -> str:
    encoded_id = quote(contract_id, safe="")
    content = f"""<section class="card" style="max-width:720px;margin:10vh auto"><span class="badge good">Recorded</span><h1 style="margin-top:14px">{_escape(title)}</h1><p>{_escape(message)}</p><a class="button" href="/ui/contracts/{encoded_id}">Return to contract</a></section>"""
    return _layout(title, content)


def maintenance_result_page(title: str, message: str, *, okay: bool = True) -> str:
    content = f"""<section class="card" style="max-width:720px;margin:10vh auto"><span class="badge {'good' if okay else 'bad'}">Storage maintenance</span><h1 style="margin-top:14px">{_escape(title)}</h1><p>{_escape(message)}</p><a class="button" href="/ui">Return to dashboard</a></section>"""
    return _layout(title, content)


def error_page(title: str, message: str, contract_id: str | None = None) -> str:
    href = f"/ui/contracts/{quote(contract_id, safe='')}" if contract_id else "/ui"
    label = "Return to contract" if contract_id else "Return to dashboard"
    content = f"""<section class="card" style="max-width:720px;margin:10vh auto"><span class="badge bad">Action blocked</span><h1 style="margin-top:14px">{_escape(title)}</h1><p>{_escape(message)}</p><a class="button secondary" href="{href}">{label}</a></section>"""
    return _layout(title, content)
