# AWS IAM Least Privilege Lab

Laboratório prático de **Cloud Security** e **AWS Identity and Access Management (IAM)** focado em auditoria automatizada de políticas, investigação de eventos no AWS CloudTrail e remediação orientada ao **Princípio do Menor Privilégio (Least Privilege)**.

---

## Resumo Executivo

Políticas IAM superdimensionadas (`"Action": "*"`, `"Resource": "*"`) e ausência de condições contextuais continuam entre as principais causas de escalonamento de privilégios e movimentação lateral em ambientes AWS. Neste repositório, um ambiente vulnerável é auditado de ponta a ponta e remediado em três frentes complementares:

1. **Auditoria e Hardening de Identidade (Cenário 01):** Substituição de acesso administrativo total por permissões granulares de EC2 condicionadas a **MFA (`aws:MultiFactorAuthPresent`)** e **ABAC via Tag (`aws:ResourceTag/Environment = Staging`)**, somadas a `Deny` explícito contra ações de escalonamento IAM e análise de evidência `AccessDenied` no CloudTrail.
2. **Defesa em Profundidade para Dados no S3 (Cenário 02):** Combinação de *Identity-based Policy* restrita ao prefixo `app-logs/*` com *Resource-based Bucket Policy* impondo **TLS obrigatório (`aws:SecureTransport`)** e **restrição de rede privada (`aws:SourceVpce`)**.
3. **Delegação Segura com Guardrails (Cenário 03):** Implementação de **IAM Permission Boundary** para desenvolvedores gerenciarem recursos de workload (`ec2`, `s3`, `logs`) sem permitir a criação de novos usuários ou roles fora da mesma fronteira de permissões.

Além dos artefatos declarativos em JSON, o projeto inclui uma ferramenta CLI em Python ([`scripts/audit_iam_policies.py`](scripts/audit_iam_policies.py)) construída com `boto3` para varredura contínua de políticas locais (`Scope='Local'`) e classificação automatizada de risco.

---

## Arquitetura do Laboratório

```mermaid
flowchart LR
    subgraph C1["Cenário 01: Auditoria & Hardening"]
        V["vulnerable-policy.json<br/>(Allow *:*)"] -->|Auditoria + CloudTrail| R["remediated-policy.json<br/>(EC2 Staging + MFA + Deny IAM)"]
        CT["cloudtrail-sample.json<br/>(AccessDenied: iam:CreateUser)"] -.->|Evidência Blue Team| R
    end

    subgraph C2["Cenário 02: S3 Scoped Access"]
        ROLE["iam-role-app.json<br/>(app-logs/* + TLS)"] -->|Requisição via VPCe| VPCE["VPC Endpoint<br/>(vpce-0a1b2c3d4e5f67890)"]
        VPCE -->|Valida Bucket Policy| BP["s3-bucket-policy.json<br/>(Deny HTTP & fora do VPCe)"]
    end

    subgraph C3["Cenário 03: Permission Boundaries"]
        DEV["Developer Identity"] -->|Limitado por| PB["developer-boundary.json<br/>(EC2/S3/Logs + Boundary Lock)"]
        PB -->|Bloqueia criação sem boundary| IAM["IAM Users / Roles"]
    end

    CLI["scripts/audit_iam_policies.py<br/>(boto3 Scope='Local' / --local-dir)"] -->|Audita & Classifica| C1
    CLI -->|Audita & Classifica| C2
    CLI -->|Audita & Classifica| C3
```

### Estrutura do Repositório

```text
aws-iam-least-privilege-lab/
├── README.md
├── requirements.txt
├── .gitignore
├── scenarios/
│   ├── 01-overprivileged-audit/
│   │   ├── vulnerable-policy.json      # Política crítica com Action="*" e Resource="*"
│   │   ├── cloudtrail-sample.json      # Evento CloudTrail AccessDenied (iam:CreateUser)
│   │   └── remediated-policy.json      # Menor privilégio EC2 + ABAC + MFA + Explicit Deny
│   ├── 02-s3-scoped-access/
│   │   ├── s3-bucket-policy.json       # Guardrail TLS + restrição estrita a aws:SourceVpce
│   │   └── iam-role-app.json           # Role EC2 restrita ao prefixo app-logs/*
│   └── 03-permission-boundaries/
│       └── developer-boundary.json     # Boundary impedindo escalonamento via IAM
├── scripts/
│   └── audit_iam_policies.py           # CLI Python (boto3) para auditoria e relatório JSON
└── docs/
    ├── methodology.md                  # Guia de CloudTrail, Access Advisor e Policy Simulator
    └── images/
        └── .gitkeep                    # Diretório reservado para evidências visuais
```

---

## Tabela Comparativa dos Cenários

| Cenário | Problema / Risco Inicial | Controles Implementados | Arquivos |
| :--- | :--- | :--- | :--- |
| **01 — Overprivileged Audit** | Política com `Effect: Allow`, `Action: "*"`, `Resource: "*"` expondo toda a conta a comprometimento de credenciais | Separação entre leitura (`DescribeInstances`, `DescribeSecurityGroups`) e ciclo de vida (`StartInstances`, `StopInstances`) no ARN da conta/região, `Condition` exigindo `aws:ResourceTag/Environment = "Staging"` e `aws:MultiFactorAuthPresent = "true"`, além de `Deny` explícito para `iam:CreateUser`, `iam:AttachUserPolicy`, `iam:PutUserPolicy` e `iam:PassRole` | [`vulnerable-policy.json`](scenarios/01-overprivileged-audit/vulnerable-policy.json)<br>[`cloudtrail-sample.json`](scenarios/01-overprivileged-audit/cloudtrail-sample.json)<br>[`remediated-policy.json`](scenarios/01-overprivileged-audit/remediated-policy.json) |
| **02 — S3 Scoped Access** | Acesso amplo a buckets S3 pela rede pública ou sem criptografia em trânsito | `Bucket Policy` negando tráfego não HTTPS (`aws:SecureTransport = "false"`) e requisições fora do VPC Endpoint aprovado (`aws:SourceVpce`); `Role Policy` limitando `GetObject`/`PutObject` a `corp-app-logs-prod/app-logs/*` e `ListBucket` via condição `s3:prefix` | [`s3-bucket-policy.json`](scenarios/02-s3-scoped-access/s3-bucket-policy.json)<br>[`iam-role-app.json`](scenarios/02-s3-scoped-access/iam-role-app.json) |
| **03 — Permission Boundaries** | Desenvolvedores com delegação IAM podendo criar usuários/roles administradores (escalonamento indireto) | Permission Boundary autorizando `ec2:*`, `s3:*` e `logs:*` na região autorizada, porém exigindo `iam:PermissionsBoundary` idêntico na criação/alteração de identidades IAM e aplicando `Deny` explícito contra remoção ou adulteração do boundary | [`developer-boundary.json`](scenarios/03-permission-boundaries/developer-boundary.json) |

---

## Fluxo de Remediação com AWS CloudTrail

O processo detalhado de descoberta e validação está documentado em [`docs/methodology.md`](docs/methodology.md). Em resumo, o ciclo Blue Team segue 4 passos:

1. **Detecção da Exposição:** O scanner [`audit_iam_policies.py`](scripts/audit_iam_policies.py) identifica políticas com severidade `CRÍTICA` (`Action="*"` + `Resource="*"`).
2. **Descoberta Baseada em Evidência:** Com **IAM Access Advisor** e **CloudTrail** (`lookup-events` / Athena), mapeiam-se exclusivamente as APIs e os ARNs realmente utilizados pela identidade.
3. **Aplicação e Monitoramento:** A política remediada entra em vigor e o CloudTrail passa a registrar tentativas fora do escopo com `errorCode: "AccessDenied"` — como demonstrado em [`cloudtrail-sample.json`](scenarios/01-overprivileged-audit/cloudtrail-sample.json), onde uma tentativa de persistência via `iam:CreateUser` (`backdoor-admin`) é bloqueada por *explicit deny*.
4. **Validação Pré-Deploy:** Cada alteração é testada previamente no **IAM Policy Simulator** com `ContextEntries` simulando presença/ausência de MFA, tags e VPC Endpoint.

---

## Instalação e Uso do Script de Auditoria (`audit_iam_policies.py`)

### Pré-requisitos

- Python 3.10+
- Credenciais AWS configuradas (`aws configure` ou variáveis de ambiente) com permissão mínima de leitura (`iam:ListPolicies`, `iam:GetPolicyVersion`) para varredura em conta real, **ou** uso do modo `--local-dir` para testar offline contra os cenários do repositório.

### Instalação

```bash
git clone https://github.com/<seu-usuario>/aws-iam-least-privilege-lab.git
cd aws-iam-least-privilege-lab

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Exemplos de Execução

**1. Varredura em conta AWS real (`Scope='Local'`):**

```bash
python3 scripts/audit_iam_policies.py
```

**2. Especificando profile e exportando o relatório para JSON:**

```bash
python3 scripts/audit_iam_policies.py --profile secops-audit --json audit-report.json
```

**3. Modo offline sobre os arquivos do laboratório (sem necessidade de credenciais AWS):**

```bash
python3 scripts/audit_iam_policies.py --local-dir scenarios
```

**4. Saída JSON direto no terminal (`stdout`):**

```bash
python3 scripts/audit_iam_policies.py --local-dir scenarios --json
```

> **Tratamento de credenciais:** Caso não existam credenciais AWS válidas no ambiente durante a execução padrão sem `--local-dir`, o script captura `NoCredentialsError` / `PartialCredentialsError` e retorna uma orientação clara com código de saída `2`, evitando stack traces expostos.

---

## Evidências Visuais (Screenshots)

Seção reservada para anexar evidências de execução após rodar os testes em laboratório no diretório [`docs/images/`](docs/images/):

- **Execução no Terminal (`audit_iam_policies.py`):**
  > `docs/images/terminal-audit-output.png` *(adicionar após execução no ambiente alvo)*
- **Validação no AWS IAM Policy Simulator (Cenário 01 — Allow Staging + MFA vs. Explicit Deny IAM):**
  > `docs/images/policy-simulator-validation.png` *(adicionar após simulação no console AWS)*

---

## Mapeamento MITRE ATT&CK (Cloud / AWS)

As políticas e detecções deste laboratório endereçam diretamente técnicas clássicas de abuso de identidade em nuvem:

| Tática | Técnica | ID MITRE ATT&CK | Como o Laboratório Mitiga / Detecta |
| :--- | :--- | :--- | :--- |
| Defense Evasion / Persistence / Privilege Escalation / Initial Access | **Valid Accounts: Cloud Accounts** | [`T1078.004`](https://attack.mitre.org/techniques/T1078/004/) | Reduz o raio de impacto de credenciais comprometidas exigindo `aws:MultiFactorAuthPresent = "true"`, escopo estrito de ARN/prefixo (`app-logs/*`), tags de ambiente (`Staging`) e tráfego restrito a `aws:SourceVpce` + TLS (`aws:SecureTransport`). |
| Persistence / Privilege Escalation | **Account Manipulation** | [`T1098`](https://attack.mitre.org/techniques/T1098/) | Impede criação e alteração de privilégios por meio de `Deny` explícito em `iam:CreateUser`, `iam:AttachUserPolicy`, `iam:PutUserPolicy` e `iam:PassRole` (Cenário 01), além de `iam:PermissionsBoundary` obrigatório e bloqueio contra remoção do boundary (Cenário 03). Eventos bloqueados ficam auditáveis no CloudTrail via `errorCode: "AccessDenied"`. |

---

## Referências Técnicas

- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [AWS IAM Policy Evaluation Logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Permissions Boundaries for IAM Entities](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [AWS CloudTrail Log Event Reference](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html)
