#!/usr/bin/env python3
"""
AWS IAM Least Privilege Policy Auditor.

Varre políticas IAM gerenciadas pelo cliente (Scope='Local') via AWS SDK (boto3)
ou arquivos JSON locais (--local-dir), detectando wildcards em Action/Resource,
ausência de blocos Condition e classificando achados por severidade
(CRÍTICA, ALTA, MÉDIA).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import boto3
    from botocore.exceptions import (
        BotoCoreError,
        ClientError,
        EndpointConnectionError,
        NoCredentialsError,
        PartialCredentialsError,
        ProfileNotFound,
    )
except ImportError:  # pragma: no cover - fallback caso boto3 não esteja instalado
    boto3 = None  # type: ignore[assignment]

    class _MissingBotocoreError(Exception):
        """Placeholder para exceções do botocore quando não instalado."""

    BotoCoreError = _MissingBotocoreError  # type: ignore[assignment,misc]
    ClientError = _MissingBotocoreError  # type: ignore[assignment,misc]
    EndpointConnectionError = _MissingBotocoreError  # type: ignore[assignment,misc]
    NoCredentialsError = _MissingBotocoreError  # type: ignore[assignment,misc]
    PartialCredentialsError = _MissingBotocoreError  # type: ignore[assignment,misc]
    ProfileNotFound = _MissingBotocoreError  # type: ignore[assignment,misc]

# Serviços com alto potencial de escalonamento de privilégios ou exfiltração quando usados com wildcard
HIGH_RISK_SERVICE_WILDCARDS = {
    "iam:*",
    "sts:*",
    "organizations:*",
    "kms:*",
    "secretsmanager:*",
    "ssm:*",
    "lambda:*",
    "ec2:*",
    "s3:*",
}

SEVERITY_ORDER = {"CRÍTICA": 3, "ALTA": 2, "MÉDIA": 1}


@dataclass
class StatementFinding:
    """Representa uma não conformidade identificada em um Statement IAM."""

    policy_name: str
    policy_arn: str
    statement_sid: str
    severity: str
    reasons: list[str]
    actions: list[str]
    resources: list[str]
    has_condition: bool
    recommendation: str


@dataclass
class AuditReport:
    """Estrutura consolidada do relatório de auditoria IAM."""

    generated_at: str
    source: str
    total_policies_scanned: int
    policies_with_findings: int
    total_findings: int
    severity_summary: dict[str, int] = field(
        default_factory=lambda: {"CRÍTICA": 0, "ALTA": 0, "MÉDIA": 0}
    )
    findings: list[StatementFinding] = field(default_factory=list)


def _as_list(value: Any) -> list[str]:
    """Normaliza campos Action/Resource (string única ou lista) para lista de strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _has_partial_wildcard(values: list[str]) -> bool:
    """Verifica se algum valor contém wildcard parcial (ex: s3:Get* ou arn:aws:s3:::*)."""
    return any("*" in item and item != "*" for item in values)


def _build_recommendation(
    has_full_action: bool,
    has_full_resource: bool,
    has_service_wildcard: bool,
    has_condition: bool,
) -> str:
    """Gera recomendação prática de remediação conforme os riscos encontrados."""
    actions_needed: list[str] = []
    if has_full_action or has_service_wildcard:
        actions_needed.append(
            "substituir wildcards em Action por ações específicas validadas via CloudTrail/Access Advisor"
        )
    if has_full_resource:
        actions_needed.append(
            "restringir Resource a ARNs específicos (conta, região, bucket ou prefixo)"
        )
    if not has_condition:
        actions_needed.append(
            "adicionar bloco Condition (ex: aws:MultiFactorAuthPresent, aws:ResourceTag, aws:SourceVpce)"
        )
    if not actions_needed:
        actions_needed.append(
            "revisar wildcards parciais e aplicar Permission Boundaries quando aplicável"
        )
    return "; ".join(actions_needed).capitalize() + "."


def analyze_policy_document(
    policy_name: str,
    policy_arn: str,
    document: dict[str, Any],
) -> list[StatementFinding]:
    """Analisa os statements de um documento de política IAM e retorna achados."""
    findings: list[StatementFinding] = []
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for index, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            continue

        # Políticas Deny são controles preventivos; auditamos foco em permissões Allow
        if stmt.get("Effect") != "Allow":
            continue

        sid = stmt.get("Sid") or f"Statement-{index + 1}"
        actions = _as_list(stmt.get("Action"))
        not_actions = _as_list(stmt.get("NotAction"))
        resources = _as_list(stmt.get("Resource"))
        not_resources = _as_list(stmt.get("NotResource"))
        condition = stmt.get("Condition")
        has_condition = isinstance(condition, dict) and len(condition) > 0

        has_full_action = "*" in actions
        has_full_resource = "*" in resources
        has_not_action = len(not_actions) > 0
        has_not_resource = len(not_resources) > 0

        normalized_actions = [a.lower() for a in actions]
        high_risk_wildcards = [
            a for a in normalized_actions if a in HIGH_RISK_SERVICE_WILDCARDS
        ]
        has_partial_action = _has_partial_wildcard(actions)
        has_partial_resource = _has_partial_wildcard(resources)

        reasons: list[str] = []
        severity = ""

        if (has_full_action and has_full_resource) or (has_not_action and has_full_resource):
            severity = "CRÍTICA"
            reasons.append(
                "Permissão administrativa irrestrita (Action='*' ou NotAction com Resource='*')."
            )
        elif has_full_action or high_risk_wildcards or has_not_action or has_not_resource:
            severity = "ALTA"
            if has_full_action:
                reasons.append("Wildcard total em Action ('*').")
            if high_risk_wildcards:
                reasons.append(
                    f"Wildcard em serviço crítico ({', '.join(sorted(set(high_risk_wildcards)))})."
                )
            if has_not_action:
                reasons.append("Uso de NotAction em statement Allow amplia superfície de ataque.")
            if has_not_resource:
                reasons.append("Uso de NotResource em statement Allow.")
        else:
            if has_full_resource:
                reasons.append("Wildcard total em Resource ('*').")
            if has_partial_action:
                reasons.append("Wildcard parcial detectado em Action.")
            if has_partial_resource:
                reasons.append("Wildcard parcial detectado em Resource.")
            if not has_condition:
                reasons.append("Ausência de bloco Condition (sem restrição de MFA, Tag, IP ou VPCe).")

            if reasons:
                severity = "MÉDIA"

        if not has_condition and severity in {"CRÍTICA", "ALTA"}:
            reasons.append("Ausência de bloco Condition agravando o risco do statement.")

        if not severity:
            continue

        displayed_actions = actions if actions else [f"NotAction:{a}" for a in not_actions]
        displayed_resources = resources if resources else [f"NotResource:{r}" for r in not_resources]

        findings.append(
            StatementFinding(
                policy_name=policy_name,
                policy_arn=policy_arn,
                statement_sid=sid,
                severity=severity,
                reasons=reasons,
                actions=displayed_actions,
                resources=displayed_resources,
                has_condition=has_condition,
                recommendation=_build_recommendation(
                    has_full_action=has_full_action or has_not_action,
                    has_full_resource=has_full_resource or has_not_resource,
                    has_service_wildcard=bool(high_risk_wildcards),
                    has_condition=has_condition,
                ),
            )
        )

    return findings


def fetch_aws_local_policies(
    profile: str | None = None,
    region: str | None = None,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Consulta políticas IAM gerenciadas pelo cliente (Scope='Local') na conta AWS."""
    if boto3 is None:
        raise RuntimeError(
            "Biblioteca 'boto3' não instalada. Execute: pip install -r requirements.txt"
        )

    session_kwargs: dict[str, Any] = {}
    if profile:
        session_kwargs["profile_name"] = profile
    if region:
        session_kwargs["region_name"] = region

    session = boto3.Session(**session_kwargs)
    iam_client = session.client("iam")

    policies_data: list[tuple[str, str, dict[str, Any]]] = []
    paginator = iam_client.get_paginator("list_policies")

    for page in paginator.paginate(Scope="Local"):
        for policy in page.get("Policies", []):
            policy_name = policy["PolicyName"]
            policy_arn = policy["Arn"]
            default_version_id = policy["DefaultVersionId"]

            version_resp = iam_client.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=default_version_id,
            )
            document = version_resp["PolicyVersion"]["Document"]
            policies_data.append((policy_name, policy_arn, document))

    return policies_data


def load_local_directory_policies(directory: Path) -> list[tuple[str, str, dict[str, Any]]]:
    """Carrega arquivos JSON de políticas IAM de um diretório local para auditoria offline."""
    if not directory.exists() or not directory.is_dir():
        raise FileNotFoundError(f"Diretório não encontrado: {directory}")

    policies_data: list[tuple[str, str, dict[str, Any]]] = []
    for json_file in sorted(directory.rglob("*.json")):
        try:
            content = json.loads(json_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(
                f"[AVISO] Ignorando JSON inválido ({json_file}): {exc}",
                file=sys.stderr,
            )
            continue

        # Ignora arquivos que não são documentos de política IAM (ex: eventos CloudTrail)
        if not isinstance(content, dict) or "Statement" not in content:
            continue

        policies_data.append((json_file.name, str(json_file), content))

    return policies_data


def build_report(
    policies: list[tuple[str, str, dict[str, Any]]],
    source: str,
) -> AuditReport:
    """Executa a análise em todas as políticas e compila o AuditReport."""
    all_findings: list[StatementFinding] = []
    affected_policies: set[str] = set()
    severity_counts = {"CRÍTICA": 0, "ALTA": 0, "MÉDIA": 0}

    for policy_name, policy_arn, document in policies:
        policy_findings = analyze_policy_document(policy_name, policy_arn, document)
        if policy_findings:
            affected_policies.add(policy_arn)
            for finding in policy_findings:
                severity_counts[finding.severity] += 1
                all_findings.append(finding)

    all_findings.sort(
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.policy_name, item.statement_sid)
    )

    return AuditReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        source=source,
        total_policies_scanned=len(policies),
        policies_with_findings=len(affected_policies),
        total_findings=len(all_findings),
        severity_summary=severity_counts,
        findings=all_findings,
    )


def render_terminal_report(report: AuditReport, use_color: bool = True) -> str:
    """Formata o relatório de auditoria para leitura limpa no terminal."""
    colors = {
        "CRÍTICA": "\033[91m" if use_color else "",
        "ALTA": "\033[93m" if use_color else "",
        "MÉDIA": "\033[96m" if use_color else "",
        "BOLD": "\033[1m" if use_color else "",
        "DIM": "\033[2m" if use_color else "",
        "GREEN": "\033[92m" if use_color else "",
        "RESET": "\033[0m" if use_color else "",
    }

    lines = [
        f"{colors['BOLD']}========================================================================{colors['RESET']}",
        f"{colors['BOLD']}  AWS IAM LEAST PRIVILEGE AUDITOR — RELATÓRIO DE CONFORMIDADE{colors['RESET']}",
        f"{colors['BOLD']}========================================================================{colors['RESET']}",
        f"Data (UTC)            : {report.generated_at}",
        f"Origem da varredura   : {report.source}",
        f"Políticas analisadas  : {report.total_policies_scanned}",
        f"Políticas com achados : {report.policies_with_findings}",
        f"Total de achados      : {report.total_findings}",
        (
            "Severidades           : "
            f"{colors['CRÍTICA']}CRÍTICA={report.severity_summary['CRÍTICA']}{colors['RESET']} | "
            f"{colors['ALTA']}ALTA={report.severity_summary['ALTA']}{colors['RESET']} | "
            f"{colors['MÉDIA']}MÉDIA={report.severity_summary['MÉDIA']}{colors['RESET']}"
        ),
        "------------------------------------------------------------------------",
    ]

    if not report.findings:
        lines.append(
            f"{colors['GREEN']}[OK] Nenhuma violação crítica, alta ou média detectada.{colors['RESET']}"
        )
        lines.append(
            f"{colors['BOLD']}========================================================================{colors['RESET']}"
        )
        return "\n".join(lines)

    for idx, finding in enumerate(report.findings, start=1):
        sev_color = colors[finding.severity]
        lines.append(
            f"\n[{idx}] {sev_color}[{finding.severity}]{colors['RESET']} "
            f"{colors['BOLD']}{finding.policy_name}{colors['RESET']} "
            f"(Sid: {finding.statement_sid})"
        )
        lines.append(f"    ARN/Caminho  : {colors['DIM']}{finding.policy_arn}{colors['RESET']}")
        lines.append(f"    Actions      : {', '.join(finding.actions)}")
        lines.append(f"    Resources    : {', '.join(finding.resources)}")
        lines.append(f"    Condition    : {'Presente' if finding.has_condition else 'Ausente'}")
        lines.append("    Achados      :")
        for reason in finding.reasons:
            lines.append(f"      - {reason}")
        lines.append(f"    Recomendação : {finding.recommendation}")

    lines.append(
        f"\n{colors['BOLD']}========================================================================{colors['RESET']}"
    )
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Configura e analisa os argumentos da linha de comando."""
    parser = argparse.ArgumentParser(
        description=(
            "Audita políticas IAM gerenciadas pelo cliente (Scope='Local') em busca "
            "de wildcards excessivos e ausência de blocos Condition."
        )
    )
    parser.add_argument(
        "--profile",
        help="Nome do AWS CLI profile a ser utilizado (opcional).",
    )
    parser.add_argument(
        "--region",
        help="Região AWS para inicialização da sessão boto3 (opcional).",
    )
    parser.add_argument(
        "--local-dir",
        type=Path,
        help=(
            "Modo offline: audita arquivos de política IAM (.json) em um diretório "
            "local em vez de consultar a API AWS IAM."
        ),
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        metavar="CAMINHO",
        help=(
            "Exporta o relatório em formato JSON. Sem valor, imprime no stdout; "
            "com caminho (ex: --json report.json), salva em arquivo."
        ),
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Desabilita códigos de cores ANSI na saída do terminal.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do CLI."""
    args = parse_args(argv)

    try:
        if args.local_dir is not None:
            source = f"Diretório local ({args.local_dir})"
            policies = load_local_directory_policies(args.local_dir)
        else:
            profile_label = args.profile or "default"
            source = f"AWS IAM (Scope='Local', profile='{profile_label}')"
            policies = fetch_aws_local_policies(profile=args.profile, region=args.region)
    except (NoCredentialsError, PartialCredentialsError):
        print(
            "[ERRO] Credenciais AWS não encontradas ou incompletas.\n"
            "Configure suas credenciais via 'aws configure', variáveis de ambiente "
            "(AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) ou utilize '--local-dir' para "
            "auditar políticas JSON locais.",
            file=sys.stderr,
        )
        return 2
    except ProfileNotFound as exc:
        print(f"[ERRO] Profile AWS não encontrado: {exc}", file=sys.stderr)
        return 2
    except EndpointConnectionError as exc:
        print(
            f"[ERRO] Falha de conexão com o endpoint AWS IAM: {exc}",
            file=sys.stderr,
        )
        return 2
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "Unknown")
        error_msg = exc.response.get("Error", {}).get("Message", str(exc))
        print(
            f"[ERRO] Erro retornado pela API AWS IAM ({error_code}): {error_msg}",
            file=sys.stderr,
        )
        return 2
    except BotoCoreError as exc:
        print(f"[ERRO] Erro interno do botocore/boto3: {exc}", file=sys.stderr)
        return 2
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        return 2

    report = build_report(policies=policies, source=source)

    if args.json is not None:
        payload = json.dumps(asdict(report), indent=2, ensure_ascii=False)
        if args.json == "-":
            print(payload)
        else:
            output_path = Path(args.json)
            output_path.write_text(payload + "\n", encoding="utf-8")
            print(f"[OK] Relatório JSON exportado para: {output_path}")
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        print(render_terminal_report(report, use_color=use_color))

    return 0


if __name__ == "__main__":
    sys.exit(main())
