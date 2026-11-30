# 🛡️ AWS Security Guard — Auditoria Automatizada de Segurança na AWS

Projeto *serverless* desenvolvido em **Python (`boto3`)** para auditar continuamente configurações críticas de segurança em **EC2 Security Groups** e **Amazon S3**, armazenando relatórios estruturados em JSON e enviando alertas em tempo real por e-mail via **Amazon SNS**.

> **Contexto do Ambiente:** Este projeto foi desenvolvido e validado no ambiente de laboratório **AWS Academy Learner Lab**, disponibilizado pela faculdade durante o semestre da disciplina de **Infraestrutura e Computação em Nuvem**. Por conta das restrições de governança desse ambiente educacional (que bloqueia a criação de novas roles personalizadas no IAM), a função Lambda utiliza o perfil de execução pré-provisionado **`LabRole`**.

---

## 🎯 1. O Problema que o Projeto Resolve
Em ambientes de nuvem (AWS), a maioria dos incidentes de segurança não acontece por invasões complexas, mas por **erros humanos de configuração** — como liberar uma porta de acesso remoto ou banco de dados para toda a internet (`0.0.0.0/0`) durante um teste e esquecer aberta, ou criar um bucket S3 sem bloqueio de acesso público. Fazer essa conferência manualmente todos os dias no console é lento e sujeito a falhas.

---

## 🏗️ 2. Arquitetura e Fluxo de Execução

```mermaid
flowchart LR
    EB[Amazon EventBridge<br/>rate 1 hour] --> L[AWS Lambda<br/>SecurityAuditor - Python 3.11]
    L -->|DescribeSecurityGroups| EC2[(EC2 Security Groups)]
    L -->|GetPublicAccessBlock & Encryption| S3Check[(Amazon S3 Buckets)]
    L -->|PutObject JSON| S3Logs[(S3 Bucket: chuisso-audit<br/>/audits/*.json)]
    L -->|Publish Alert| SNS[Amazon SNS<br/>SecurityAlertsTopic]
    SNS --> Email[E-mail do Administrador]
```

### Stack Técnica
* **Linguagem & SDK:** Python 3.11 + `boto3`
* **Computação & Agendamento:** AWS Lambda + Amazon EventBridge (`rate(1 hour)`)
* **Armazenamento & Notificação:** Amazon S3 + Amazon SNS
* **Controle de Acesso:** IAM Role (`LabRole` — AWS Academy Learner Lab)

---

## 🛠️ 3. Passo a Passo da Implementação

### 1. Criação do Tópico no Amazon SNS
Criação do tópico **`SecurityAlertsTopic`** do tipo **Padrão (Standard)** para habilitar o envio de notificações por e-mail.

![Criação do Tópico SNS](images/sns-topico.png)

### 2. Criação e Confirmação da Assinatura (E-mail)
Configuração de uma assinatura com protocolo **E-mail** vinculada ao tópico `SecurityAlertsTopic` e confirmação através do link recebido na caixa de entrada.

![Confirmação da Assinatura SNS](images/inscricao-confirmada.png)

### 3. Criação do Bucket Amazon S3
Criação do bucket **`chuisso-audit`** com bloqueio de acesso público ativo para armazenar o histórico de relatórios gerados pela auditoria.

![Bucket S3 Criado](images/bucket-do-projeto-criado.png)

### 4. Criação da Função AWS Lambda (`SecurityAuditor`)
Criação da função **`SecurityAuditor`** com runtime **Python 3.11**, associada ao perfil de execução **`LabRole`** (que fornece as permissões necessárias de leitura no EC2/S3, gravação de logs e publicação no SNS).

![Criação da Função Lambda](images/criaçao-lambda.png)

### 5. Ajuste de Timeout e Variáveis de Ambiente
* **Tempo limite (Timeout):** Alterado de `3s` para **`30s`** para garantir tempo hábil de varredura em múltiplos buckets e Security Groups.
* **Variáveis de Ambiente:** Criadas para evitar *hardcoding* de identificadores da conta diretamente no código-fonte, tornando a função flexível e reutilizável:
  * `REPORT_BUCKET`: `chuisso-audit` (destino dos arquivos `.json` de auditoria).
  * `SNS_TOPIC_ARN`: ARN do tópico `SecurityAlertsTopic` (destino dos alertas de segurança).

![Variáveis de Ambiente Configuradas](images/variaveis-de-ambiente-criadas.png)

### 6. Deploy do Código de Auditoria (`lambda_function.py`)
Implementação da lógica em `boto3` para inspecionar:
* **EC2 Security Groups:** Regras de entrada com origem `0.0.0.0/0` nas portas **22 (SSH)**, **3389 (RDP)**, **3306 (MySQL)** e **5432 (PostgreSQL)** (`Severity: HIGH`).
* **Amazon S3:** Status do *Public Access Block* (`Severity: HIGH`) e criptografia padrão SSE (`Severity: MEDIUM`).

![Deploy do Código Lambda](images/codigo-aws-lambda-deploy.png)

### 7. Agendamento Automático com Amazon EventBridge
Adição do gatilho **`AuditoriaSegurancaHoraria`** utilizando expressão de agendamento **`rate(1 hour)`**, garantindo que a auditoria execute de forma contínua e autônoma.

![Gatilho EventBridge](images/diagrama-lambda.png)

### 8. Simulação de Vulnerabilidade para Teste
Criação proposital do Security Group **`teste-vulneravel`** no EC2 expondo as portas **22 (SSH)** e **3306 (MySQL)** para `0.0.0.0/0` para validar a detecção em cenário real.

![Security Group Vulnerável de Teste](images/grupo-de-segurança-teste.png)

### 9. Execução da Auditoria
Disparo do evento de teste **`TesteManual`** na função Lambda, retornando **`Status: Succeeded` (`HTTP 200`)**.

![Resultado da Execução Lambda](images/resultado-codigo.png)

---

## 📊 4. Resultados Obtidos

* **Alerta por E-mail (Amazon SNS):** Recebimento imediato da notificação `[AWS Security Alert] 4 falha(s) de conformidade detectada(s)`, listando tanto as portas expostas no `teste-vulneravel` quanto exposições reais identificadas nos grupos `SG-Web` e `default`.

![Alerta Recebido por E-mail](images/email-outlook.png)

* **Relatório Estruturado (Amazon S3):** Geração automática do arquivo `audits/audit_20261127_225503.json` dentro do bucket `chuisso-audit` contendo o timestamp UTC, total de falhas e detalhes de cada recurso afetado.

![Conteúdo do Relatório JSON no S3](images/json-do-arquivo-criado.png)
