# Metodologia Prática de Descoberta, Refinamento e Validação de Permissões (AWS IAM Least Privilege)

Este guia descreve o processo operacional utilizado neste laboratório para sair de políticas permissivas (`*:*`) para políticas restritivas baseadas em evidência, reduzindo a superfície de ataque sem interromper cargas de trabalho legítimas.

---

## Ciclo Contínuo de Menor Privilégio

```
1. Inventário & Triagem  -->  2. Descoberta (Access Advisor)  -->  3. Granularidade (CloudTrail)
         ^                                                                    |
         |                                                                    v
6. Monitoramento Contínuo <--  5. Aplicação Gradual (Canary)   <--  4. Simulação (Policy Simulator)
```

---

## Etapa 1: Auditoria Estática e Identificação de Riscos

Antes de analisar logs históricos, identifique políticas gerenciadas pelo cliente (`Scope='Local'`) com permissões excessivas:

1. Execute o script [`audit_iam_policies.py`](../scripts/audit_iam_policies.py) contra a conta AWS ou em modo offline.
2. Priorize a remediação seguindo a matriz de risco:
   - **CRÍTICA**: `Effect: Allow` com `Action: "*"` e `Resource: "*"`.
   - **ALTA**: Wildcard em serviços sensíveis (`iam:*`, `sts:*`, `kms:*`, `ec2:*`, `s3:*`) ou `NotAction`.
   - **MÉDIA**: `Resource: "*"` sem escopo de ARN ou ausência de bloco `Condition`.

---

## Etapa 2: Descoberta de Serviços Utilizados com o IAM Access Advisor

O **IAM Access Advisor** (ou *Last Accessed Information*) mostra quais serviços AWS foram efetivamente acessados por um usuário, role ou grupo e quando ocorreu o último acesso (janela típica de até 365 dias).

### Fluxo via Console ou AWS CLI

1. **Solicite o relatório de último acesso**:
   ```bash
   JOB_ID=$(aws iam generate-service-last-accessed-details \
     --arn arn:aws:iam::123456789012:user/ops-staging-engineer \
     --query 'JobId' --output text)
   ```
2. **Consulte os serviços utilizados**:
   ```bash
   aws iam get-service-last-accessed-details --job-id "$JOB_ID" \
     --query 'ServicesLastAccessed[?TotalAuthenticatedEntities > `0`].[ServiceNamespace,LastAuthenticated]' \
     --output table
   ```
3. **Ação de engenharia**:
   - Serviços com `LastAuthenticated: null` nos últimos 90 dias são candidatos imediatos à remoção da política.
   - Reduza o escopo de `*` apenas para os namespaces efetivamente ativos (por exemplo, `ec2` e `s3`).

> **Limitação conhecida:** O Access Advisor opera no nível de **serviço** (ou de ações para alguns serviços suportados como S3, EC2, IAM e Lambda), mas não detalha os ARNs específicos ou parâmetros de condição usados nas chamadas. Para isso, utilize o CloudTrail.

---

## Etapa 3: Mapeamento Fino de Ações e Recursos com AWS CloudTrail

O **AWS CloudTrail** registra chamadas de API de gerenciamento (*Management Events*) e de dados (*Data Events*, como S3 `GetObject`/`PutObject`), fornecendo a evidência exata do que a identidade executa em produção.

### 3.1. Levantamento de Chamadas Legítimas

Consulte eventos recentes por identidade via AWS CLI:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=ops-staging-engineer \
  --max-results 50 \
  --query 'Events[*].CloudTrailEvent' --output text | jq -r '.' | \
  jq -s '[.[] | {time: .eventTime, source: .eventSource, action: .eventName, resources: .resources, error: .errorCode}]'
```

Se utilizar **Amazon Athena** ou **CloudTrail Lake** sobre os logs históricos de 30–90 dias:

```sql
SELECT
  eventSource,
  eventName,
  COUNT(*) AS total_calls,
  COUNT_IF(errorCode = 'AccessDenied') AS denied_calls
FROM cloudtrail_logs
WHERE userIdentity.arn = 'arn:aws:iam::123456789012:user/ops-staging-engineer'
  AND eventTime >= '2026-10-01T00:00:00Z'
GROUP BY eventSource, eventName
ORDER BY total_calls DESC;
```

### 3.2. Análise de `AccessDenied` Pós-Remediação

Após aplicar uma política restritiva (como [`remediated-policy.json`](../scenarios/01-overprivileged-audit/remediated-policy.json)), monitore eventos com `errorCode: "AccessDenied"` (veja o exemplo em [`cloudtrail-sample.json`](../scenarios/01-overprivileged-audit/cloudtrail-sample.json)):

- **Bloqueio esperado (controle funcionando):** Tentativas de `iam:CreateUser` ou `iam:AttachUserPolicy` negadas pelo statement `DenyIAMPrivilegeEscalation` devem gerar alerta no SIEM/CloudWatch Alarms.
- **Bloqueio inesperado (falso positivo operacional):** Caso uma operação legítima falhe após a restrição, inspecione `requestParameters`, `awsRegion`, `sourceIPAddress` e `sessionContext.attributes.mfaAuthenticated` para ajustar a política sem reabrir wildcards.

---

## Etapa 4: Validação Pré-Produção com o IAM Policy Simulator

Nunca substitua uma política em produção sem antes simular os cenários críticos (positivos e negativos) no **AWS IAM Policy Simulator**.

### 4.1. Simulando Política Customizada antes do Attach

Teste a nova política [`remediated-policy.json`](../scenarios/01-overprivileged-audit/remediated-policy.json) diretamente contra cenários de sucesso e falha:

1. **Caso 1 — Deve PERMITIR (`allowed`)**: `ec2:StopInstances` em instância `Staging` com MFA ativo:
   ```bash
   aws iam simulate-custom-policy \
     --policy-input-list file://scenarios/01-overprivileged-audit/remediated-policy.json \
     --action-names ec2:StopInstances \
     --resource-arns arn:aws:ec2:us-east-1:123456789012:instance/i-0a1b2c3d4e5f67890 \
     --context-entries \
       ContextKeyName=aws:ResourceTag/Environment,ContextKeyValues=Staging,ContextKeyType=string \
       ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=true,ContextKeyType=boolean
   ```

2. **Caso 2 — Deve NEGAR (`implicitDeny`)**: `ec2:StopInstances` em instância de `Production` (mesmo com MFA):
   ```bash
   aws iam simulate-custom-policy \
     --policy-input-list file://scenarios/01-overprivileged-audit/remediated-policy.json \
     --action-names ec2:StopInstances \
     --resource-arns arn:aws:ec2:us-east-1:123456789012:instance/i-09999999999999999 \
     --context-entries \
       ContextKeyName=aws:ResourceTag/Environment,ContextKeyValues=Production,ContextKeyType=string \
       ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=true,ContextKeyType=boolean
   ```

3. **Caso 3 — Deve NEGAR (`explicitDeny`)**: Tentativa de escalonamento de privilégios (`iam:CreateUser`, `iam:PassRole`):
   ```bash
   aws iam simulate-custom-policy \
     --policy-input-list file://scenarios/01-overprivileged-audit/remediated-policy.json \
     --action-names iam:CreateUser iam:AttachUserPolicy iam:PassRole
   ```

4. **Caso 4 — Validação de Bucket Policy + Role S3 (Cenário 02)**:
   Simule `s3:GetObject` e `s3:PutObject` no prefixo `app-logs/*` vs. prefixo não autorizado (ex: `payroll/*`), validando `aws:SecureTransport=false` e `aws:SourceVpce` divergente.

---

## Etapa 5: Hardening e Governança Contínua

- **Permission Boundaries**: Para times que precisam criar roles/usuários de aplicação (Cenário 03), aplique [`developer-boundary.json`](../scenarios/03-permission-boundaries/developer-boundary.json) para impedir escalonamento lateral ou criação de identidades sem teto máximo.
- **IAM Access Analyzer**: Habilite geração automática de políticas baseadas em CloudTrail (*Policy Generation*) e revise periodicamente acessos externos (*External Access Findings*).
- **Automação em CI/CD**: Integre `python3 scripts/audit_iam_policies.py --local-dir scenarios --json audit-report.json` no pipeline para bloquear merges com `CRÍTICA` antes do deploy em Terraform/CloudFormation.
